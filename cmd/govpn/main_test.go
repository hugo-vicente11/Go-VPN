package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/hugo-vicente11/go-vpn/internal/identity"
	"github.com/hugo-vicente11/go-vpn/internal/noise"
	"github.com/hugo-vicente11/go-vpn/internal/session"
)

func TestValidateTunnelAddr(t *testing.T) {
	tests := []struct {
		name    string
		input   netip.Prefix
		wantErr bool
	}{
		{"host address", netip.MustParsePrefix("10.0.0.1/24"), false},
		{"length 30 host address", netip.MustParsePrefix("10.0.0.1/30"), false},
		{"length 31 point-to-point", netip.MustParsePrefix("10.0.0.0/31"), false},
		{"empty", netip.Prefix{}, true},
		{"IPv6", netip.MustParsePrefix("fd00::1/64"), true},
		{"length 32", netip.MustParsePrefix("10.0.0.1/32"), true},
		{"network address", netip.MustParsePrefix("10.0.0.0/24"), true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := validateTunnelAddr(tc.input)
			if gotErr := err != nil; gotErr != tc.wantErr {
				t.Fatalf("validateTunnelAddr(%v) error = %v, wantErr %v", tc.input, err, tc.wantErr)
			}
		})
	}
}

// TestValidateTunnelAddrSuggestsHost checks that rejecting a network address
// suggests the first host address with the same prefix length, ready to copy.
func TestValidateTunnelAddrSuggestsHost(t *testing.T) {
	err := validateTunnelAddr(netip.MustParsePrefix("10.0.0.0/24"))
	if err == nil {
		t.Fatal("validateTunnelAddr(10.0.0.0/24) returned nil, want error")
	}

	const want = "such as 10.0.0.1/24"
	if msg := err.Error(); !strings.HasSuffix(msg, want) {
		t.Errorf("error = %q, want it to end with %q", msg, want)
	}
}

// testKeyFileContent is a private key file as wg genkey writes it, with a
// trailing newline. It decodes to the bytes 0 to 31.
const testKeyFileContent = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"

func TestLoadPrivateKey(t *testing.T) {
	want := strings.TrimSpace(testKeyFileContent)

	tests := []struct {
		name    string
		content string // file content; empty means the file is not created
		mode    os.FileMode
		wantErr string // substring the error must contain; empty means success
	}{
		{"valid", testKeyFileContent, 0o600, ""},
		{"group readable", testKeyFileContent, 0o640, "chmod 600"},
		{"world readable", testKeyFileContent, 0o644, "chmod 600"},
		{"missing", "", 0, "no such file"},
		{"garbage", "not a key", 0o600, "not valid base64"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "private.key")
			if tc.content != "" {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				// WriteFile's mode is reduced by the umask, so set it explicitly.
				if err := os.Chmod(path, tc.mode); err != nil {
					t.Fatal(err)
				}
			}

			got, err := loadPrivateKey(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("loadPrivateKey: %v", err)
				}
				if enc := got.Encode(); enc != want {
					t.Errorf("loadPrivateKey = %s, want %s", enc, want)
				}
				return
			}

			if err == nil {
				t.Fatalf("loadPrivateKey returned nil error, want one containing %q", tc.wantErr)
			}
			if msg := err.Error(); !strings.Contains(msg, tc.wantErr) {
				t.Errorf("loadPrivateKey error = %q, want it to contain %q", msg, tc.wantErr)
			}
			// Every error must name the file, so the user knows which one to fix.
			if msg := err.Error(); !strings.Contains(msg, path) {
				t.Errorf("loadPrivateKey error = %q, want it to name %s", msg, path)
			}
		})
	}
}

// TestLoadPrivateKeyMissingIsNotExist checks that a missing file can still be
// recognized with errors.Is after loadPrivateKey wraps the error.
func TestLoadPrivateKeyMissingIsNotExist(t *testing.T) {
	_, err := loadPrivateKey(filepath.Join(t.TempDir(), "missing.key"))
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("loadPrivateKey error = %v, want it to wrap %v", err, fs.ErrNotExist)
	}
}

// Alice's key pair from RFC 7748, section 6.1, in base64.
const (
	alicePrivate = "dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo="
	alicePublic  = "hSDwCYkwp1R0i33ctD73Wg2/Og0mOBr066SpjqqbTmo="
)

// testPSKFileContent is a preshared key file as govpn genpsk writes it: the
// bytes 0x40 to 0x5f in base64, with a trailing newline.
const testPSKFileContent = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=\n"

// TestLoadPresharedKey checks that loadPresharedKey reads a valid file, and
// that it refuses files others can read, missing files and invalid keys with
// an error that names the file.
func TestLoadPresharedKey(t *testing.T) {
	var want [32]byte
	for i := range want {
		want[i] = byte(0x40 + i)
	}
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32)) + "\n"

	tests := []struct {
		name    string
		content string // file content; empty means the file is not created
		mode    os.FileMode
		wantErr string // substring the error must contain; empty means success
	}{
		{"valid", testPSKFileContent, 0o600, ""},
		{"group readable", testPSKFileContent, 0o640, "chmod 600"},
		{"world readable", testPSKFileContent, 0o644, "chmod 600"},
		{"missing", "", 0, "no such file"},
		{"garbage", "not a key", 0o600, "not valid base64"},
		{"all zeros", zero, 0o600, "all zeros"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "preshared.key")
			if tc.content != "" {
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				// WriteFile's mode is reduced by the umask, so set it explicitly.
				if err := os.Chmod(path, tc.mode); err != nil {
					t.Fatal(err)
				}
			}

			got, err := loadPresharedKey(path)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("loadPresharedKey: %v", err)
				}
				if got != want {
					t.Errorf("loadPresharedKey = %x, want %x", got, want)
				}
				return
			}

			if err == nil {
				t.Fatalf("loadPresharedKey returned nil error, want one containing %q", tc.wantErr)
			}
			if msg := err.Error(); !strings.Contains(msg, tc.wantErr) {
				t.Errorf("loadPresharedKey error = %q, want it to contain %q", msg, tc.wantErr)
			}
			// Every error must name the file, so the user knows which one to fix.
			if msg := err.Error(); !strings.Contains(msg, path) {
				t.Errorf("loadPresharedKey error = %q, want it to name %s", msg, path)
			}
		})
	}
}

// errWrite is the error failingWriter returns.
var errWrite = errors.New("write failed")

// failingWriter is an io.Writer whose writes always fail, like stdout
// redirected to a full disk.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errWrite }

// runGenkey calls genkey and returns what it wrote, failing the test on error.
func runGenkey(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	if err := genkey(&out); err != nil {
		t.Fatalf("genkey: %v", err)
	}
	return out.String()
}

func TestGenkey(t *testing.T) {
	out := runGenkey(t)

	key, ok := strings.CutSuffix(out, "\n")
	if !ok {
		t.Fatalf("genkey wrote %q, want it to end with a newline", out)
	}
	if strings.ContainsAny(key, " \t\n") {
		t.Errorf("genkey wrote %q, want only the key and one newline", out)
	}
	if _, err := identity.ParsePrivateKey(key); err != nil {
		t.Errorf("ParsePrivateKey(genkey output): %v", err)
	}
}

func TestGenkeyIsRandom(t *testing.T) {
	if a, b := runGenkey(t), runGenkey(t); a == b {
		t.Errorf("genkey wrote %q twice", a)
	}
}

// runGenPSK calls genPSK and returns what it wrote, failing the test on
// error.
func runGenPSK(t *testing.T) string {
	t.Helper()
	var out bytes.Buffer
	if err := genPSK(&out); err != nil {
		t.Fatalf("genPSK: %v", err)
	}
	return out.String()
}

// TestGenPSK checks that genPSK writes one line: a preshared key in standard
// base64 with padding, 44 characters for 32 bytes, the same format as
// wg genpsk, which ParsePresharedKey reads back with its newline.
func TestGenPSK(t *testing.T) {
	out := runGenPSK(t)

	psk, ok := strings.CutSuffix(out, "\n")
	if !ok {
		t.Fatalf("genPSK wrote %q, want it to end with a newline", out)
	}
	if len(psk) != 44 {
		t.Errorf("genPSK wrote %d characters before the newline, want 44", len(psk))
	}
	raw, err := base64.StdEncoding.DecodeString(psk)
	if err != nil {
		t.Fatalf("genPSK wrote %q, not standard base64: %v", psk, err)
	}
	if len(raw) != 32 {
		t.Errorf("genPSK wrote %d bytes, want 32", len(raw))
	}
	if _, err := identity.ParsePresharedKey(out); err != nil {
		t.Errorf("ParsePresharedKey(genPSK output): %v", err)
	}
}

// TestGenPSKIsRandom checks that two calls give different keys, so genPSK
// does not write a fixed or zero key.
func TestGenPSKIsRandom(t *testing.T) {
	if a, b := runGenPSK(t), runGenPSK(t); a == b {
		t.Errorf("genPSK wrote %q twice", a)
	}
}

func TestPubkey(t *testing.T) {
	for _, input := range []string{alicePrivate, alicePrivate + "\n"} {
		var out bytes.Buffer
		if err := pubkey(strings.NewReader(input), &out); err != nil {
			t.Fatalf("pubkey(%q): %v", input, err)
		}
		if got, want := out.String(), alicePublic+"\n"; got != want {
			t.Errorf("pubkey(%q) wrote %q, want %q", input, got, want)
		}
	}
}

// TestPubkeyGenkey checks that pubkey reads what genkey writes, as in
// govpn genkey | govpn pubkey, and gets the same key as identity.
func TestPubkeyGenkey(t *testing.T) {
	private := runGenkey(t)

	var out bytes.Buffer
	if err := pubkey(strings.NewReader(private), &out); err != nil {
		t.Fatalf("pubkey(genkey output): %v", err)
	}

	key, err := identity.ParsePrivateKey(private)
	if err != nil {
		t.Fatalf("ParsePrivateKey(genkey output): %v", err)
	}
	if got, want := out.String(), key.PublicKey().String()+"\n"; got != want {
		t.Errorf("pubkey wrote %q, want %q", got, want)
	}
}

func TestPubkeyRejectsEmptyInput(t *testing.T) {
	for _, input := range []string{"", "\n", "  \t\n"} {
		var out bytes.Buffer
		if err := pubkey(strings.NewReader(input), &out); !errors.Is(err, errNoPrivateKey) {
			t.Errorf("pubkey(%q) error = %v, want %v", input, err, errNoPrivateKey)
		}
		if out.Len() != 0 {
			t.Errorf("pubkey(%q) wrote %q, want nothing", input, out.String())
		}
	}
}

func TestPubkeyRejectsInvalidKey(t *testing.T) {
	for _, input := range []string{"not base64!", "AAAA", alicePublic + "AAAA"} {
		var out bytes.Buffer
		err := pubkey(strings.NewReader(input), &out)
		if err == nil {
			t.Errorf("pubkey(%q) returned nil error, want one", input)
			continue
		}
		if errors.Is(err, errNoPrivateKey) {
			t.Errorf("pubkey(%q) error = %v, want an invalid key error, not %v", input, err, errNoPrivateKey)
		}
		if out.Len() != 0 {
			t.Errorf("pubkey(%q) wrote %q, want nothing", input, out.String())
		}
	}
}

// TestWriteErrors checks that genkey, genPSK and pubkey report a failed write, so a
// user does not end up with an empty key file and no error.
func TestWriteErrors(t *testing.T) {
	tests := []struct {
		name string
		run  func() error
	}{
		{"genkey", func() error { return genkey(failingWriter{}) }},
		{"genPSK", func() error { return genPSK(failingWriter{}) }},
		{"pubkey", func() error { return pubkey(strings.NewReader(alicePrivate), failingWriter{}) }},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.run(); !errors.Is(err, errWrite) {
				t.Errorf("error = %v, want it to wrap %v", err, errWrite)
			}
		})
	}
}

// testTimeout bounds every wait in the forward tests, so a bug makes a test
// fail instead of hang.
const testTimeout = 2 * time.Second

// errClosed is what fakePipe returns once it is closed.
var errClosed = errors.New("fake pipe closed")

// fakePipe stands in for both the TUN device and the UDP transport in the
// forward tests. The test puts packets on in, which Read and Recv return, and
// takes what forward writes or sends from out.
//
// Like the real device and socket, Close makes a waiting Read or Recv return
// an error. Without that, forward could never stop.
type fakePipe struct {
	in        chan []byte
	out       chan []byte
	done      chan struct{}
	closeOnce sync.Once
}

func newFakePipe() *fakePipe {
	return &fakePipe{
		in:   make(chan []byte),
		out:  make(chan []byte, 16),
		done: make(chan struct{}),
	}
}

func (p *fakePipe) Read(b []byte) (int, error) {
	select {
	case packet := <-p.in:
		return copy(b, packet), nil
	case <-p.done:
		return 0, errClosed
	}
}

// Write stores a copy, because forward reuses its buffers.
func (p *fakePipe) Write(b []byte) (int, error) {
	select {
	case p.out <- bytes.Clone(b):
		return len(b), nil
	case <-p.done:
		return 0, errClosed
	}
}

func (p *fakePipe) Recv(b []byte) (int, error) { return p.Read(b) }

func (p *fakePipe) Send(b []byte) error {
	_, err := p.Write(b)
	return err
}

func (p *fakePipe) Name() string { return "fake0" }

func (p *fakePipe) Close() error {
	p.closeOnce.Do(func() { close(p.done) })
	return nil
}

func (p *fakePipe) closed() bool {
	select {
	case <-p.done:
		return true
	default:
		return false
	}
}

// put gives packet to forward through p, failing the test if forward does not
// take it in time.
func (p *fakePipe) put(t *testing.T, packet []byte) {
	t.Helper()
	select {
	case p.in <- packet:
	case <-time.After(testTimeout):
		t.Fatalf("forward did not read %q in time", packet)
	}
}

// take returns the next packet forward wrote or sent through p, failing the
// test if none arrives in time.
func (p *fakePipe) take(t *testing.T) []byte {
	t.Helper()
	select {
	case packet := <-p.out:
		return packet
	case <-time.After(testTimeout):
		t.Fatal("forward did not write anything in time")
		return nil
	}
}

// forwardTest runs forward with fakes. It holds the peerState forward uses,
// whose session a test can replace, and the peer's Session, which uses the
// same keys the other way around.
type forwardTest struct {
	dev, conn *fakePipe
	state     *peerState
	peer      *session.Session
	cancel    context.CancelFunc
	result    chan error
}

// newSessionPair returns two Sessions that work as the two ends of a tunnel,
// with local as the initiator. Each seed gives different keys, so pairs from
// different seeds cannot open each other's messages.
func newSessionPair(t *testing.T, seed byte) (local, peer *session.Session) {
	t.Helper()
	a, b := session.Key{seed, 1}, session.Key{seed, 2}
	const localIndex, peerIndex = 1, 2
	local, err := session.New(a, b, peerIndex, localIndex, true)
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}
	peer, err = session.New(b, a, localIndex, peerIndex, false)
	if err != nil {
		t.Fatalf("session.New: %v", err)
	}
	return local, peer
}

// startForward starts forward in the background with a session already in
// place and no handshake. When the test ends, it stops forward and fails the
// test if forward does not return.
func startForward(t *testing.T) *forwardTest {
	t.Helper()
	return startForwardWith(t, nil)
}

// startForwardWith is startForward with h as the handshake, so forward
// answers handshake messages with it. A session is already in place, so
// forward sends no initiations.
func startForwardWith(t *testing.T, h *noise.Handshake) *forwardTest {
	t.Helper()
	s, peer := newSessionPair(t, 0)
	state := &peerState{handshake: h, retryInterval: time.Hour, attemptTime: time.Hour}
	state.sessions.Store(&sessionSet{current: s})
	return launchForward(t, state, peer)
}

// startHandshakingForward starts forward with h and no session, as govpn
// starts, so forward sends an initiation at once and again every interval.
func startHandshakingForward(t *testing.T, h *noise.Handshake, interval time.Duration) *forwardTest {
	t.Helper()
	return launchForward(t, &peerState{handshake: h, retryInterval: interval, attemptTime: time.Hour}, nil)
}

// launchForward runs forward with state in the background. When the test
// ends, it stops forward and fails the test if forward does not return.
func launchForward(t *testing.T, state *peerState, peer *session.Session) *forwardTest {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ft := &forwardTest{
		dev:    newFakePipe(),
		conn:   newFakePipe(),
		state:  state,
		peer:   peer,
		cancel: cancel,
		result: make(chan error, 1),
	}
	go func() { ft.result <- forward(ctx, ft.dev, ft.conn, ft.state) }()

	t.Cleanup(func() {
		cancel()
		select {
		case <-ft.result:
		case <-time.After(testTimeout):
			t.Error("forward did not return after its context was cancelled")
		}
	})
	return ft
}

// sealFromPeer returns packet sealed by the peer, ready to put on ft.conn.
func (ft *forwardTest) sealFromPeer(t *testing.T, packet []byte) []byte {
	t.Helper()
	msg, err := ft.peer.Seal(nil, packet)
	if err != nil {
		t.Fatalf("peer Seal: %v", err)
	}
	return msg
}

// checkPacket fails the test if got is not want.
func checkPacket(t *testing.T, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Errorf("device got %q, want %q", got, want)
	}
}

func TestForwardSendsPackets(t *testing.T) {
	ft := startForward(t)
	packet := []byte("packet from the tun device")

	ft.dev.put(t, packet)
	msg := ft.conn.take(t)

	got, err := ft.peer.Open(nil, msg)
	if err != nil {
		t.Fatalf("peer cannot open the sent message: %v", err)
	}
	checkPacket(t, got, packet)
}

func TestForwardReceivesPackets(t *testing.T) {
	ft := startForward(t)
	packet := []byte("packet from the peer")

	ft.conn.put(t, ft.sealFromPeer(t, packet))
	checkPacket(t, ft.dev.take(t), packet)
}

// The next tests send a valid message after the one that must be dropped.
// forward handles messages in order, so if the first thing written to the
// device is the valid packet, the earlier message was dropped.
//
// startForward gives forward a current session and no previous one, so these
// tests also check that a message the current session rejects is dropped,
// and does not crash forward, when there is no previous session to try.

func TestForwardDropsInvalidMessages(t *testing.T) {
	ft := startForward(t)
	valid := ft.sealFromPeer(t, []byte("valid"))
	tampered := bytes.Clone(valid)
	tampered[len(tampered)-1] ^= 1

	for _, msg := range [][]byte{[]byte("garbage"), {}, tampered} {
		ft.conn.put(t, msg)
	}
	ft.conn.put(t, valid)

	checkPacket(t, ft.dev.take(t), []byte("valid"))
}

func TestForwardDropsReplayedMessages(t *testing.T) {
	ft := startForward(t)
	first := ft.sealFromPeer(t, []byte("first"))
	second := ft.sealFromPeer(t, []byte("second"))

	ft.conn.put(t, first)
	ft.conn.put(t, first)
	ft.conn.put(t, second)

	checkPacket(t, ft.dev.take(t), []byte("first"))
	checkPacket(t, ft.dev.take(t), []byte("second"))
}

func TestForwardSkipsKeepalives(t *testing.T) {
	ft := startForward(t)

	ft.conn.put(t, ft.sealFromPeer(t, nil))
	ft.conn.put(t, ft.sealFromPeer(t, []byte("after keepalive")))

	checkPacket(t, ft.dev.take(t), []byte("after keepalive"))
}

func TestForwardStopsOnCancel(t *testing.T) {
	ft := startForward(t)
	ft.cancel()

	select {
	case err := <-ft.result:
		if err != nil {
			t.Errorf("forward = %v, want nil", err)
		}
		// Put the result back for the cleanup in startForward.
		ft.result <- err
	case <-time.After(testTimeout):
		t.Fatal("forward did not return after its context was cancelled")
	}

	if !ft.dev.closed() {
		t.Error("forward did not close the device")
	}
	if !ft.conn.closed() {
		t.Error("forward did not close the conn")
	}
}

// message returns a message of size bytes whose first 4 bytes hold typ, as a
// little-endian uint32.
func message(typ uint32, size int) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint32(b, typ)
	return b
}

// TestForwardRoutesByType checks that only data messages reach the session
// when there is no handshake: handshake messages, unknown types and messages
// too short to hold a type are dropped, without stopping forward.
func TestForwardRoutesByType(t *testing.T) {
	ft := startForward(t)

	for _, msg := range [][]byte{
		message(noise.InitiationType, 148),
		message(noise.ResponseType, 92),
		message(3, 64),
		{byte(session.DataMessageType), 0, 0},
	} {
		ft.conn.put(t, msg)
	}
	ft.conn.put(t, ft.sealFromPeer(t, []byte("data")))

	checkPacket(t, ft.dev.take(t), []byte("data"))
}

// openAll opens each message with s and returns the packets, failing the test
// if one does not open.
func openAll(t *testing.T, s *session.Session, msgs ...[]byte) []string {
	t.Helper()
	var packets []string
	for _, msg := range msgs {
		packet, err := s.Open(nil, msg)
		if err != nil {
			t.Fatalf("Open: %v", err)
		}
		packets = append(packets, string(packet))
	}
	return packets
}

// The next two tests start with no session, then give forward one. forward
// takes a packet only after it finished the one before, so once "dropped too"
// is taken, "dropped" was handled with no session. "dropped too" itself may
// be handled before or after the session arrives, so the tests allow both.

// TestForwardWithoutSessionDropsPackets checks that packets from the device
// are dropped while there is no session, and sent once there is one.
func TestForwardWithoutSessionDropsPackets(t *testing.T) {
	ft := startForward(t)
	ft.state.sessions.Store(nil)

	ft.dev.put(t, []byte("dropped"))
	ft.dev.put(t, []byte("dropped too"))
	s, peer := newSessionPair(t, 1)
	ft.state.sessions.Store(&sessionSet{current: s})
	ft.dev.put(t, []byte("sent"))

	got := openAll(t, peer, ft.conn.take(t))
	if got[0] == "dropped too" {
		got = openAll(t, peer, ft.conn.take(t))
	}
	if got[0] != "sent" {
		t.Errorf("first packet sent = %q, want %q", got[0], "sent")
	}
}

// TestForwardWithoutSessionDropsMessages checks that data messages are
// dropped while there is no session, and opened once there is one.
func TestForwardWithoutSessionDropsMessages(t *testing.T) {
	ft := startForward(t)
	ft.state.sessions.Store(nil)
	s, peer := newSessionPair(t, 1)
	seal := func(packet string) []byte {
		msg, err := peer.Seal(nil, []byte(packet))
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		return msg
	}

	ft.conn.put(t, seal("dropped"))
	ft.conn.put(t, seal("dropped too"))
	ft.state.sessions.Store(&sessionSet{current: s})
	ft.conn.put(t, seal("written"))

	got := ft.dev.take(t)
	if string(got) == "dropped too" {
		got = ft.dev.take(t)
	}
	checkPacket(t, got, []byte("written"))
}

// TestForwardUsesReplacedSession checks that forward loads the sessions again
// for each packet and message: once they are replaced by a pair with no
// previous session, packets are sealed for the new peer, and messages from
// the old one no longer open.
func TestForwardUsesReplacedSession(t *testing.T) {
	ft := startForward(t)

	// A round trip in each direction, so forward is waiting for the next
	// packet and message when the session changes.
	ft.dev.put(t, []byte("old"))
	openAll(t, ft.peer, ft.conn.take(t))
	ft.conn.put(t, ft.sealFromPeer(t, []byte("old")))
	checkPacket(t, ft.dev.take(t), []byte("old"))

	s, peer := newSessionPair(t, 1)
	ft.state.sessions.Store(&sessionSet{current: s})

	ft.dev.put(t, []byte("new"))
	if got := openAll(t, peer, ft.conn.take(t)); got[0] != "new" {
		t.Errorf("packet = %q, want %q", got[0], "new")
	}

	msg, err := peer.Seal(nil, []byte("new"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	ft.conn.put(t, ft.sealFromPeer(t, []byte("from the old peer")))
	ft.conn.put(t, msg)
	checkPacket(t, ft.dev.take(t), []byte("new"))
}

// newKey returns a new random private key, failing the test on error.
func newKey(t *testing.T) *identity.PrivateKey {
	t.Helper()
	key, err := identity.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	return key
}

// newHandshakePair returns two Handshakes between two new key pairs: local
// for forward, and peer for the test to play the other side.
func newHandshakePair(t *testing.T) (local, peer *noise.Handshake) {
	t.Helper()
	localKey, peerKey := newKey(t), newKey(t)
	return noise.NewHandshake(localKey, peerKey.PublicKey(), [32]byte{}), noise.NewHandshake(peerKey, localKey.PublicKey(), [32]byte{})
}

// checkTunnel fails the test unless forward and s work as the two ends of a
// tunnel: a packet sealed with s reaches the device, and a packet from the
// device opens with s.
func checkTunnel(t *testing.T, ft *forwardTest, s *session.Session) {
	t.Helper()
	msg, err := s.Seal(nil, []byte("to the device"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	ft.conn.put(t, msg)
	checkPacket(t, ft.dev.take(t), []byte("to the device"))

	ft.dev.put(t, []byte("from the device"))
	if got := openAll(t, s, ft.conn.take(t)); got[0] != "from the device" {
		t.Errorf("packet = %q, want %q", got[0], "from the device")
	}
}

// checkNothingSent fails the test if forward sent anything on ft.conn. Call
// it after taking a packet that forward handled last, so anything sent before
// is already there.
func checkNothingSent(t *testing.T, ft *forwardTest) {
	t.Helper()
	select {
	case msg := <-ft.conn.out:
		t.Errorf("forward sent %x, want nothing", msg)
	default:
	}
}

// TestForwardAnswersInitiation checks that forward, as the responder, answers
// an initiation with a response that finishes the peer's handshake, and then
// uses the new session.
func TestForwardAnswersInitiation(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)

	initiation, err := peer.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	ft.conn.put(t, initiation)

	if err := peer.ConsumeResponse(ft.conn.take(t)); err != nil {
		t.Fatalf("ConsumeResponse(forward's response): %v", err)
	}
	s, err := peer.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	checkTunnel(t, ft, s)
}

// TestForwardFinishesHandshake checks that forward, as the initiator, finishes
// the handshake when the response arrives, sends a keepalive with the new
// session, and then uses that session.
func TestForwardFinishesHandshake(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startHandshakingForward(t, local, 50*time.Millisecond)

	s := completeHandshake(t, ft, peer)
	checkTunnel(t, ft, s)
}

// TestForwardDropsInvalidHandshakeMessages checks that handshake messages
// that do not check out are dropped: forward sends nothing back, keeps its
// session, and goes on.
func TestForwardDropsInvalidHandshakeMessages(t *testing.T) {
	localKey, peerKey := newKey(t), newKey(t)
	ft := startForwardWith(t, noise.NewHandshake(localKey, peerKey.PublicKey(), [32]byte{}))

	initiation, err := noise.NewHandshake(peerKey, localKey.PublicKey(), [32]byte{}).CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	tampered := bytes.Clone(initiation)
	tampered[20] ^= 1

	// A stranger knows forward's public key, so its initiation passes mac1,
	// but its static key is not the configured peer's.
	stranger := noise.NewHandshake(newKey(t), localKey.PublicKey(), [32]byte{})
	strangerInitiation, err := stranger.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}

	for _, msg := range [][]byte{
		message(noise.InitiationType, 148),
		initiation[:len(initiation)-1],
		tampered,
		strangerInitiation,
		// forward sent no initiation, so no response can finish a handshake.
		message(noise.ResponseType, 92),
	} {
		ft.conn.put(t, msg)
	}
	ft.conn.put(t, ft.sealFromPeer(t, []byte("data")))

	checkPacket(t, ft.dev.take(t), []byte("data"))
	checkNothingSent(t, ft)
}

// TestForwardDropsReplayedInitiation checks that an initiation is answered
// only once. Answering a replay would replace the session with one the real
// peer does not have, so anyone who saw the initiation could cut the tunnel.
func TestForwardDropsReplayedInitiation(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)

	initiation, err := peer.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	ft.conn.put(t, initiation)
	if err := peer.ConsumeResponse(ft.conn.take(t)); err != nil {
		t.Fatalf("ConsumeResponse(forward's response): %v", err)
	}
	s, err := peer.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	ft.conn.put(t, initiation)
	checkTunnel(t, ft, s)
	checkNothingSent(t, ft)
}

func TestCheckPeerPublicKey(t *testing.T) {
	private, err := identity.ParsePrivateKey(alicePrivate)
	if err != nil {
		t.Fatalf("ParsePrivateKey: %v", err)
	}
	other, err := identity.GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}

	if err := checkPeerPublicKey(private, private.PublicKey()); !errors.Is(err, errOwnPublicKey) {
		t.Errorf("own public key: error = %v, want %v", err, errOwnPublicKey)
	}
	if err := checkPeerPublicKey(private, other.PublicKey()); err != nil {
		t.Errorf("other peer's public key: error = %v, want nil", err)
	}
}

func TestRetryDelay(t *testing.T) {
	for _, interval := range []time.Duration{0, 1, 2, 3, 30 * time.Millisecond, 5 * time.Second} {
		for range 100 {
			got := retryDelay(interval)
			if got < interval || got > interval+interval/3 {
				t.Fatalf("retryDelay(%v) = %v, want between %v and %v", interval, got, interval, interval+interval/3)
			}
		}
	}
}

// checkInitiation fails the test if msg is not a handshake initiation.
func checkInitiation(t *testing.T, msg []byte) {
	t.Helper()
	if len(msg) != 148 || binary.LittleEndian.Uint32(msg) != noise.InitiationType {
		t.Fatalf("message = %d bytes of type %d, want a 148-byte initiation", len(msg), binary.LittleEndian.Uint32(msg))
	}
}

// completeHandshake answers forward's initiations as the peer until forward
// sends the keepalive that ends the handshake, and returns the peer's session
// that opens it. forward may send a new initiation before a response
// arrives, which makes that response stale, so the loop answers every one.
func completeHandshake(t *testing.T, ft *forwardTest, peer *noise.Handshake) *session.Session {
	t.Helper()
	var sessions []*session.Session
	deadline := time.After(testTimeout)
	for {
		var msg []byte
		select {
		case msg = <-ft.conn.out:
		case <-deadline:
			t.Fatal("the handshake did not finish in time")
		}

		if binary.LittleEndian.Uint32(msg) == noise.InitiationType {
			if err := peer.ConsumeInitiation(msg); err != nil {
				t.Fatalf("ConsumeInitiation: %v", err)
			}
			response, err := peer.CreateResponse()
			if err != nil {
				t.Fatalf("CreateResponse: %v", err)
			}
			s, err := peer.NewSession()
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			sessions = append(sessions, s)
			ft.conn.put(t, response)
			continue
		}

		for _, s := range sessions {
			if packet, err := s.Open(nil, msg); err == nil {
				if len(packet) != 0 {
					t.Fatalf("first data message = %q, want a keepalive", packet)
				}
				return s
			}
		}
		t.Fatal("forward sent a data message no response's session can open")
	}
}

func TestForwardSendsInitiationAtStart(t *testing.T) {
	local, peer := newHandshakePair(t)
	// A long interval, so only the first initiation can arrive in time.
	ft := startHandshakingForward(t, local, time.Hour)

	msg := ft.conn.take(t)
	checkInitiation(t, msg)
	if err := peer.ConsumeInitiation(msg); err != nil {
		t.Errorf("ConsumeInitiation: %v", err)
	}
}

func TestForwardRetriesInitiation(t *testing.T) {
	local, _ := newHandshakePair(t)
	ft := startHandshakingForward(t, local, 20*time.Millisecond)

	first, second := ft.conn.take(t), ft.conn.take(t)
	checkInitiation(t, first)
	checkInitiation(t, second)
	if bytes.Equal(first, second) {
		t.Error("forward sent the same initiation twice, want a new one each time")
	}
}

// TestForwardStopsInitiatingWithSession checks that forward sends no more
// initiations once a handshake has finished.
func TestForwardStopsInitiatingWithSession(t *testing.T) {
	const interval = 10 * time.Millisecond
	local, peer := newHandshakePair(t)
	ft := startHandshakingForward(t, local, interval)

	completeHandshake(t, ft, peer)

	// The retry loop can check for a session just before the first one is
	// stored, and send one more initiation after it. forward then waits for
	// its response and keeps retrying, as it should, so the peer answers
	// every initiation that arrives for a while, as a real peer would.
	deadline := time.After(5 * interval)
	for settled := false; !settled; {
		select {
		case msg := <-ft.conn.out:
			if binary.LittleEndian.Uint32(msg) == noise.InitiationType {
				ft.conn.out <- msg
				completeHandshake(t, ft, peer)
			}
		case <-deadline:
			settled = true
		}
	}

	select {
	case msg := <-ft.conn.out:
		t.Errorf("forward sent a %d-byte message of type %d after the handshake finished", len(msg), binary.LittleEndian.Uint32(msg))
	case <-time.After(10 * interval):
	}
}

// newOrderedHandshakePair is newHandshakePair with the keys in a known order:
// local's public key is the greater one if localWins, so local wins a crossed
// handshake.
func newOrderedHandshakePair(t *testing.T, localWins bool) (local, peer *noise.Handshake) {
	t.Helper()
	a, b := newKey(t), newKey(t)
	if (bytes.Compare(a.PublicKey().Bytes(), b.PublicKey().Bytes()) > 0) != localWins {
		a, b = b, a
	}
	return noise.NewHandshake(a, b.PublicKey(), [32]byte{}), noise.NewHandshake(b, a.PublicKey(), [32]byte{})
}

// TestForwardCrossedHandshakeWinner checks that a peer waiting for the
// response to its own initiation, with the greater public key, ignores the
// peer's initiation and finishes its own handshake.
func TestForwardCrossedHandshakeWinner(t *testing.T) {
	local, peer := newOrderedHandshakePair(t, true)
	ft := startHandshakingForward(t, local, time.Hour)
	ownInitiation := ft.conn.take(t)

	// The peer starts its own handshake at the same time.
	peerInitiation, err := peer.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	ft.conn.put(t, peerInitiation)

	// The peer loses, so it gives up its own and answers forward's.
	if err := peer.ConsumeInitiation(ownInitiation); err != nil {
		t.Fatalf("ConsumeInitiation: %v", err)
	}
	response, err := peer.CreateResponse()
	if err != nil {
		t.Fatalf("CreateResponse: %v", err)
	}
	s, err := peer.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	ft.conn.put(t, response)

	// forward handles messages in order, so if it had answered the peer's
	// initiation, that response would come before the keepalive.
	msg := ft.conn.take(t)
	if typ := binary.LittleEndian.Uint32(msg); typ != session.DataMessageType {
		t.Fatalf("first message after the crossed initiation has type %d, want a keepalive", typ)
	}
	if got := openAll(t, s, msg); got[0] != "" {
		t.Errorf("first data message = %q, want a keepalive", got[0])
	}
	checkTunnel(t, ft, s)
}

// TestForwardCrossedHandshakeLoser checks that a peer waiting for the response
// to its own initiation, with the smaller public key, gives it up and answers
// the peer's initiation.
func TestForwardCrossedHandshakeLoser(t *testing.T) {
	local, peer := newOrderedHandshakePair(t, false)
	ft := startHandshakingForward(t, local, time.Hour)
	checkInitiation(t, ft.conn.take(t))

	peerInitiation, err := peer.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	ft.conn.put(t, peerInitiation)

	if err := peer.ConsumeResponse(ft.conn.take(t)); err != nil {
		t.Fatalf("ConsumeResponse(forward's response): %v", err)
	}
	s, err := peer.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	checkTunnel(t, ft, s)
}

// link delivers everything forward sends on a to b's conn, until the test
// ends, as a network between two peers would.
func link(t *testing.T, a, b *forwardTest) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		for {
			select {
			case msg := <-a.conn.out:
				select {
				case b.conn.in <- msg:
				case <-b.conn.done:
				case <-done:
					return
				}
			case <-done:
				return
			}
		}
	}()
}

// deliver puts packet on from's device until it comes out of to's device,
// because packets are dropped until the handshake finishes.
func deliver(t *testing.T, from, to *forwardTest, packet string) {
	t.Helper()
	deadline := time.After(testTimeout)
	for {
		from.dev.put(t, []byte(packet))
		select {
		case got := <-to.dev.out:
			if string(got) != packet {
				t.Fatalf("device got %q, want %q", got, packet)
			}
			return
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("%q was not delivered in time", packet)
		}
	}
}

// TestForwardTwoPeers runs two forwards linked to each other, as two govpn
// started at the same time. Both send an initiation at once, so their
// handshakes usually cross, and packets must still get through both ways.
func TestForwardTwoPeers(t *testing.T) {
	ha, hb := newHandshakePair(t)
	// A long interval, so the first initiations are the only ones: a retry
	// cannot hide a crossed handshake that went wrong.
	a := launchForward(t, &peerState{handshake: ha, retryInterval: time.Hour, attemptTime: time.Hour}, nil)
	b := launchForward(t, &peerState{handshake: hb, retryInterval: time.Hour, attemptTime: time.Hour}, nil)
	link(t, a, b)
	link(t, b, a)

	deliver(t, a, b, "from a")
	deliver(t, b, a, "from b")
}

// checkNotDelivered puts packet on from's device for a while, as deliver does,
// and fails the test if it ever comes out of to's device.
func checkNotDelivered(t *testing.T, from, to *forwardTest, packet string) {
	t.Helper()
	deadline := time.After(200 * time.Millisecond)
	for {
		from.dev.put(t, []byte(packet))
		select {
		case got := <-to.dev.out:
			t.Fatalf("device got %q, want nothing", got)
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			return
		}
	}
}

// TestForwardTwoPeersPresharedKey runs two linked forwards, as in
// TestForwardTwoPeers, with the preshared keys that run passes to
// NewHandshake. With the same key, packets get through. With different keys,
// or a key on one side only, every handshake fails, so no packet ever does.
func TestForwardTwoPeersPresharedKey(t *testing.T) {
	var psk, otherPSK [32]byte
	for i := range psk {
		psk[i] = byte(0x40 + i)
	}
	otherPSK = psk
	otherPSK[31] ^= 0x01

	tests := []struct {
		name       string
		pskA, pskB [32]byte
		wantTunnel bool
	}{
		{"same key", psk, psk, true},
		{"different keys", psk, otherPSK, false},
		{"key on one side only", psk, [32]byte{}, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			keyA, keyB := newKey(t), newKey(t)
			ha := noise.NewHandshake(keyA, keyB.PublicKey(), tc.pskA)
			hb := noise.NewHandshake(keyB, keyA.PublicKey(), tc.pskB)
			a := launchForward(t, &peerState{handshake: ha, retryInterval: time.Hour, attemptTime: time.Hour}, nil)
			b := launchForward(t, &peerState{handshake: hb, retryInterval: time.Hour, attemptTime: time.Hour}, nil)
			link(t, a, b)
			link(t, b, a)

			if tc.wantTunnel {
				deliver(t, a, b, "from a")
				deliver(t, b, a, "from b")
				return
			}
			checkNotDelivered(t, a, b, "from a")
			checkNotDelivered(t, b, a, "from b")
		})
	}
}

// TestForwardWinnerAnswersWhenNotInitiating checks that the tie rule applies
// only to crossed handshakes: a peer with the greater public key that is not
// waiting for its own response still answers the peer's initiation.
func TestForwardWinnerAnswersWhenNotInitiating(t *testing.T) {
	local, peer := newOrderedHandshakePair(t, true)
	// A session is already in place, so forward sends no initiation of its own.
	ft := startForwardWith(t, local)

	initiation, err := peer.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	ft.conn.put(t, initiation)

	if err := peer.ConsumeResponse(ft.conn.take(t)); err != nil {
		t.Fatalf("ConsumeResponse(forward's response): %v", err)
	}
}

// rekeyAsInitiator runs a new handshake with forward as the initiator, while
// forward already has a session, and returns the peer's new session. The
// test creates the initiation with forward's handshake, holding its mutex as
// forward does, and peer answers it. It skips the limit of initiateIfDue on
// purpose, so a test can rekey several times without waiting for
// retryInterval, but records the time as initiateIfDue does: otherwise the
// retry loop, which sees forward waiting for a response, would send a new
// initiation that replaces this one. It checks that forward sends the
// keepalive with the new session.
func rekeyAsInitiator(t *testing.T, ft *forwardTest, peer *noise.Handshake) *session.Session {
	t.Helper()
	ft.state.mu.Lock()
	initiation, err := ft.state.handshake.CreateInitiation()
	ft.state.lastInitiation = time.Now()
	ft.state.mu.Unlock()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	if err := peer.ConsumeInitiation(initiation); err != nil {
		t.Fatalf("ConsumeInitiation: %v", err)
	}
	response, err := peer.CreateResponse()
	if err != nil {
		t.Fatalf("CreateResponse: %v", err)
	}
	s, err := peer.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	ft.conn.put(t, response)

	if got := openAll(t, s, ft.conn.take(t)); got[0] != "" {
		t.Fatalf("first data message after the response = %q, want a keepalive", got[0])
	}
	return s
}

// TestForwardKeepsPreviousSessionAsInitiator checks that after forward, as
// the initiator, finishes a new handshake, a message the peer sealed with the
// old session still reaches the device, and the new session works both ways.
func TestForwardKeepsPreviousSessionAsInitiator(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)
	old := ft.sealFromPeer(t, []byte("sealed before the rekey"))

	s := rekeyAsInitiator(t, ft, peer)

	ft.conn.put(t, old)
	checkPacket(t, ft.dev.take(t), []byte("sealed before the rekey"))
	checkTunnel(t, ft, s)
}

// TestForwardKeepsPreviousSessionAsResponder checks the same as
// TestForwardKeepsPreviousSessionAsInitiator, with forward as the responder.
func TestForwardKeepsPreviousSessionAsResponder(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)
	old := ft.sealFromPeer(t, []byte("sealed before the rekey"))

	initiation, err := peer.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	ft.conn.put(t, initiation)
	if err := peer.ConsumeResponse(ft.conn.take(t)); err != nil {
		t.Fatalf("ConsumeResponse(forward's response): %v", err)
	}
	s, err := peer.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	ft.conn.put(t, old)
	checkPacket(t, ft.dev.take(t), []byte("sealed before the rekey"))
	checkTunnel(t, ft, s)
}

// TestForwardKeepsOnlyOnePreviousSession checks that after two new
// handshakes, the session from before both is dropped: its messages no
// longer open, while the two newer sessions still work.
func TestForwardKeepsOnlyOnePreviousSession(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)
	first := ft.sealFromPeer(t, []byte("first session"))

	second := rekeyAsInitiator(t, ft, peer)
	third := rekeyAsInitiator(t, ft, peer)

	ft.conn.put(t, first)
	ft.conn.put(t, sealWith(t, second, "second session"))
	ft.conn.put(t, sealWith(t, third, "third session"))

	checkPacket(t, ft.dev.take(t), []byte("second session"))
	checkPacket(t, ft.dev.take(t), []byte("third session"))
}

// TestForwardDropsReplayedPreviousMessage checks that a message opened with
// the previous session is accepted only once, like one opened with the
// current session.
func TestForwardDropsReplayedPreviousMessage(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)
	old := ft.sealFromPeer(t, []byte("old"))

	s := rekeyAsInitiator(t, ft, peer)

	ft.conn.put(t, old)
	ft.conn.put(t, old)
	ft.conn.put(t, sealWith(t, s, "new"))

	checkPacket(t, ft.dev.take(t), []byte("old"))
	checkPacket(t, ft.dev.take(t), []byte("new"))
}

// TestForwardPreviousSessionExpires checks that the previous session stops
// opening messages once it is RejectAfterTime old, while the current one,
// which is younger, still works. It runs in a synctest bubble, so time is
// fake and the test does not wait three minutes.
func TestForwardPreviousSessionExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := newHandshakePair(t)
		ft := startForwardWith(t, local)
		old := ft.sealFromPeer(t, []byte("old"))

		time.Sleep(session.RejectAfterTime / 2)
		s := rekeyAsInitiator(t, ft, peer)
		time.Sleep(session.RejectAfterTime / 2)

		ft.conn.put(t, old)
		ft.conn.put(t, sealWith(t, s, "new"))
		checkPacket(t, ft.dev.take(t), []byte("new"))
	})
}

// sealWith returns packet sealed with s, failing the test on error.
func sealWith(t *testing.T, s *session.Session, packet string) []byte {
	t.Helper()
	msg, err := s.Seal(nil, []byte(packet))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	return msg
}

// answerAsPeer sends forward an initiation from peer, and returns the peer's
// session once forward's response finishes the handshake. forward is the
// responder, so its new session is only the next one until the peer sends
// a data message with it.
func answerAsPeer(t *testing.T, ft *forwardTest, peer *noise.Handshake) *session.Session {
	t.Helper()
	initiation, err := peer.CreateInitiation()
	if err != nil {
		t.Fatalf("CreateInitiation: %v", err)
	}
	ft.conn.put(t, initiation)
	if err := peer.ConsumeResponse(ft.conn.take(t)); err != nil {
		t.Fatalf("ConsumeResponse(forward's response): %v", err)
	}
	s, err := peer.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return s
}

// checkSentWith puts packet on forward's device and fails the test unless
// the message forward sends opens with s.
func checkSentWith(t *testing.T, ft *forwardTest, s *session.Session, packet string) {
	t.Helper()
	ft.dev.put(t, []byte(packet))
	msg := ft.conn.take(t)
	got, err := s.Open(nil, msg)
	if err != nil {
		t.Fatalf("%q was not sealed with the expected session: %v", packet, err)
	}
	if string(got) != packet {
		t.Errorf("packet = %q, want %q", got, packet)
	}
}

// TestForwardResponderWaitsForConfirmation checks that forward, as the
// responder, goes on sealing with its current session after it answers an
// initiation, and switches to the new session once the initiator's
// keepalive arrives. The old session then still opens messages, as the
// previous one.
func TestForwardResponderWaitsForConfirmation(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)
	old := ft.sealFromPeer(t, []byte("sealed before the rekey"))

	s := answerAsPeer(t, ft, peer)
	checkSentWith(t, ft, ft.peer, "before the keepalive")

	// forward handles messages in order, so once "after the keepalive"
	// reaches the device, the keepalive before it was handled.
	ft.conn.put(t, sealWith(t, s, ""))
	ft.conn.put(t, sealWith(t, s, "after the keepalive"))
	checkPacket(t, ft.dev.take(t), []byte("after the keepalive"))

	checkSentWith(t, ft, s, "after the confirmation")
	ft.conn.put(t, old)
	checkPacket(t, ft.dev.take(t), []byte("sealed before the rekey"))
}

// TestForwardResponderFirstHandshake checks that forward, as the responder
// of its first handshake, sends no packets until the initiator confirms the
// session, and then uses it both ways.
func TestForwardResponderFirstHandshake(t *testing.T) {
	// local loses crossed handshakes, so it answers the peer's initiation
	// even though it sent its own when it started.
	local, peer := newOrderedHandshakePair(t, false)
	ft := launchForward(t, &peerState{handshake: local, retryInterval: time.Hour, attemptTime: time.Hour}, nil)
	checkInitiation(t, ft.conn.take(t))

	s := answerAsPeer(t, ft, peer)

	// forward reads a packet only after it handled the one before, so once
	// the second is taken, the first was handled with no current session.
	ft.dev.put(t, []byte("dropped"))
	ft.dev.put(t, []byte("dropped too"))
	checkNothingSent(t, ft)

	checkTunnel(t, ft, s)
}

// TestForwardReplacesUnconfirmedNext checks that when a second initiation is
// answered before the first was confirmed, the first one's session is
// dropped: its messages no longer open, and the second one's do.
func TestForwardReplacesUnconfirmedNext(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)

	first := answerAsPeer(t, ft, peer)
	second := answerAsPeer(t, ft, peer)

	ft.conn.put(t, sealWith(t, first, "first"))
	ft.conn.put(t, sealWith(t, second, "second"))
	checkPacket(t, ft.dev.take(t), []byte("second"))
	checkSentWith(t, ft, second, "after the confirmation")
}

// TestForwardInitiatorUsesNewSessionAtOnce checks that forward, as the
// initiator, seals with the new session as soon as it consumed the response,
// without waiting for a message from the responder.
func TestForwardInitiatorUsesNewSessionAtOnce(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)

	s := rekeyAsInitiator(t, ft, peer)
	checkSentWith(t, ft, s, "right after the response")
}

// TestForwardInitiatorDropsUnconfirmedNext checks that a handshake forward
// finishes as the initiator drops a next session still waiting for
// confirmation. Otherwise a late message with that older session would
// promote it over the newer one.
func TestForwardInitiatorDropsUnconfirmedNext(t *testing.T) {
	local, peer := newHandshakePair(t)
	ft := startForwardWith(t, local)

	unconfirmed := answerAsPeer(t, ft, peer)
	s := rekeyAsInitiator(t, ft, peer)

	ft.conn.put(t, sealWith(t, unconfirmed, "unconfirmed"))
	ft.conn.put(t, sealWith(t, s, "new"))
	checkPacket(t, ft.dev.take(t), []byte("new"))
	checkSentWith(t, ft, s, "still the new session")
}

// The rekey tests below run in a synctest bubble, where time is fake. They
// call synctest.Wait after giving forward a packet: it returns once every
// goroutine in the bubble is blocked, so forward has finished with the
// packet and everything it sends is already on ft.conn.out.

// rekeyInterval is the retryInterval of the rekey tests, the same as
// govpn's.
const rekeyInterval = handshakeRetryInterval

// startRekeyingForward starts forward with h, rekeyInterval, and a current
// session in which forward is the initiator, so the session needs a rekey
// once it is RekeyAfterTime old.
func startRekeyingForward(t *testing.T, h *noise.Handshake) *forwardTest {
	t.Helper()
	s, peer := newSessionPair(t, 0)
	state := &peerState{handshake: h, retryInterval: rekeyInterval, attemptTime: time.Hour}
	state.sessions.Store(&sessionSet{current: s})
	return launchForward(t, state, peer)
}

// sent returns everything forward has sent so far, without waiting.
func sent(ft *forwardTest) [][]byte {
	var msgs [][]byte
	for {
		select {
		case msg := <-ft.conn.out:
			msgs = append(msgs, msg)
		default:
			return msgs
		}
	}
}

// initiations returns the handshake initiations in msgs.
func initiations(msgs [][]byte) [][]byte {
	var found [][]byte
	for _, msg := range msgs {
		if len(msg) >= 4 && binary.LittleEndian.Uint32(msg) == noise.InitiationType {
			found = append(found, msg)
		}
	}
	return found
}

// sendPackets puts n packets on forward's device, waits until forward has
// handled them, and returns everything forward sent.
func sendPackets(t *testing.T, ft *forwardTest, n int) [][]byte {
	t.Helper()
	for range n {
		ft.dev.put(t, []byte("packet"))
	}
	synctest.Wait()
	return sent(ft)
}

// TestForwardRekeysAfterTime checks that a packet sent with a session that
// is RekeyAfterTime old makes forward send an initiation after it, and that
// a packet sent 1ns earlier does not. The packet itself is still sent.
func TestForwardRekeysAfterTime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _ := newHandshakePair(t)
		ft := startRekeyingForward(t, local)

		time.Sleep(session.RekeyAfterTime - time.Nanosecond)
		msgs := sendPackets(t, ft, 1)
		if len(msgs) != 1 || len(initiations(msgs)) != 0 {
			t.Fatalf("1ns before RekeyAfterTime: forward sent %d messages, %d of them initiations; want only the packet", len(msgs), len(initiations(msgs)))
		}

		time.Sleep(time.Nanosecond)
		msgs = sendPackets(t, ft, 1)
		if len(msgs) != 2 || len(initiations(msgs)) != 1 {
			t.Fatalf("at RekeyAfterTime: forward sent %d messages, %d of them initiations; want the packet and one initiation", len(msgs), len(initiations(msgs)))
		}
		if got := openAll(t, ft.peer, msgs[0]); got[0] != "packet" {
			t.Errorf("first message = %q, want the packet, sealed with the old session", got[0])
		}
	})
}

// TestForwardLimitsRekeyInitiations checks that once a rekey is due, many
// packets give one initiation, and that the next one comes only after
// retryInterval. The retry loop can send that one too, so the test only
// counts initiations, whoever sent them.
func TestForwardLimitsRekeyInitiations(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _ := newHandshakePair(t)
		ft := startRekeyingForward(t, local)

		time.Sleep(session.RekeyAfterTime)
		if n := len(initiations(sendPackets(t, ft, 10))); n != 1 {
			t.Errorf("10 packets once a rekey is due: %d initiations, want 1", n)
		}

		time.Sleep(rekeyInterval - time.Nanosecond)
		if n := len(initiations(sendPackets(t, ft, 10))); n != 0 {
			t.Errorf("1ns before retryInterval: %d initiations, want 0", n)
		}

		time.Sleep(time.Nanosecond)
		if n := len(initiations(sendPackets(t, ft, 10))); n != 1 {
			t.Errorf("at retryInterval: %d initiations, want 1", n)
		}
	})
}

// TestForwardRekeysExpiredSession checks that a packet that cannot be sealed,
// because the session expired, is dropped and makes forward send an
// initiation, and that forward goes on: the handshake finishes and the new
// session works both ways.
func TestForwardRekeysExpiredSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := newHandshakePair(t)
		ft := startRekeyingForward(t, local)

		// No packet is sent before, so no rekey was started in time.
		time.Sleep(session.RejectAfterTime)
		msgs := sendPackets(t, ft, 1)
		if len(msgs) != 1 || len(initiations(msgs)) != 1 {
			t.Fatalf("with an expired session: forward sent %d messages, %d of them initiations; want only an initiation", len(msgs), len(initiations(msgs)))
		}
		select {
		case err := <-ft.result:
			t.Fatalf("forward returned %v, want it to go on", err)
		default:
		}

		ft.conn.out <- msgs[0]
		checkTunnel(t, ft, completeHandshake(t, ft, peer))
	})
}

// TestForwardRetriesRekeyInitiation checks that when nobody answers the
// initiation of a rekey, forward sends a new one every retryInterval, even
// though it still has a current session, and stops once a response arrives.
func TestForwardRetriesRekeyInitiation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := newHandshakePair(t)
		ft := startRekeyingForward(t, local)

		time.Sleep(session.RekeyAfterTime)
		first := initiations(sendPackets(t, ft, 1))
		if len(first) != 1 {
			t.Fatalf("%d initiations when the rekey is due, want 1", len(first))
		}

		// The initiation is lost. The retry loop wakes every retryInterval
		// plus up to a third of it, on its own schedule. It may wake just
		// before the limit allows a new initiation, and then sends one at
		// its next wake, so three intervals are enough.
		time.Sleep(3 * rekeyInterval)
		synctest.Wait()
		retries := initiations(sent(ft))
		if len(retries) == 0 {
			t.Fatal("no new initiation after the first one was lost")
		}
		if bytes.Equal(retries[0], first[0]) {
			t.Error("forward sent the same initiation again, want a new one")
		}

		ft.conn.out <- retries[len(retries)-1]
		completeHandshake(t, ft, peer)

		time.Sleep(3 * rekeyInterval)
		synctest.Wait()
		if n := len(sent(ft)); n != 0 {
			t.Errorf("forward sent %d messages after the rekey finished, want none", n)
		}
	})
}

// TestForwardTwoPeersRekey runs two linked forwards, as govpn runs them, for
// ten minutes of fake time, with a packet each way every ten seconds. The
// sessions are replaced several times along the way, and every packet must
// get through at once: a rekey must not lose any.
func TestForwardTwoPeersRekey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ha, hb := newHandshakePair(t)
		a := launchForward(t, &peerState{handshake: ha, retryInterval: rekeyInterval, attemptTime: time.Hour}, nil)
		b := launchForward(t, &peerState{handshake: hb, retryInterval: rekeyInterval, attemptTime: time.Hour}, nil)
		link(t, a, b)
		link(t, b, a)
		deliver(t, a, b, "first")
		deliver(t, b, a, "first")

		seen := map[*session.Session]bool{}
		for i := range 60 {
			time.Sleep(10 * time.Second)
			for _, dir := range []struct {
				name     string
				from, to *forwardTest
			}{{"a to b", a, b}, {"b to a", b, a}} {
				packet := fmt.Sprintf("%s %d", dir.name, i)
				dir.from.dev.put(t, []byte(packet))
				synctest.Wait()
				select {
				case got := <-dir.to.dev.out:
					if string(got) != packet {
						t.Fatalf("device got %q, want %q", got, packet)
					}
				default:
					t.Fatalf("%q was not delivered at %v", packet, time.Duration(i+1)*10*time.Second)
				}
			}
			seen[a.state.currentSession()] = true
		}

		// Ten minutes is five times RekeyAfterTime.
		if len(seen) < 4 {
			t.Errorf("a used %d sessions in ten minutes, want a new one at least every RejectAfterTime", len(seen))
		}
	})
}

// startRespondingForward is startRekeyingForward with forward as the
// responder of its current session, so the session never asks forward for a
// rekey by time.
func startRespondingForward(t *testing.T, h *noise.Handshake) *forwardTest {
	t.Helper()
	initiator, responder := newSessionPair(t, 0)
	state := &peerState{handshake: h, retryInterval: rekeyInterval, attemptTime: time.Hour}
	state.sessions.Store(&sessionSet{current: responder})
	return launchForward(t, state, initiator)
}

// receive puts msg on forward's conn, waits until forward has handled it,
// and returns everything forward sent and wrote to its device meanwhile.
func receive(t *testing.T, ft *forwardTest, msg []byte) (sentMsgs, written [][]byte) {
	t.Helper()
	ft.conn.put(t, msg)
	synctest.Wait()
	for {
		select {
		case packet := <-ft.dev.out:
			written = append(written, packet)
		default:
			return sent(ft), written
		}
	}
}

// TestForwardRekeysOnReceive checks that when forward, as the initiator of
// its current session, only receives, a data message that opens with a
// session RekeyOnReceiveAfter old makes it send an initiation, and one 1ns
// earlier does not. The packet still reaches the device. A keepalive counts
// too, though it writes nothing to the device.
func TestForwardRekeysOnReceive(t *testing.T) {
	for _, tc := range []struct {
		name   string
		packet string
	}{
		{"packet", "from the peer"},
		{"keepalive", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				local, _ := newHandshakePair(t)
				ft := startRekeyingForward(t, local)
				wantWritten := 1
				if tc.packet == "" {
					wantWritten = 0
				}

				time.Sleep(session.RekeyOnReceiveAfter - time.Nanosecond)
				msgs, written := receive(t, ft, ft.sealFromPeer(t, []byte(tc.packet)))
				if len(msgs) != 0 || len(written) != wantWritten {
					t.Fatalf("1ns before RekeyOnReceiveAfter: forward sent %d messages and wrote %d packets, want 0 and %d", len(msgs), len(written), wantWritten)
				}

				time.Sleep(time.Nanosecond)
				msgs, written = receive(t, ft, ft.sealFromPeer(t, []byte(tc.packet)))
				if len(msgs) != 1 || len(initiations(msgs)) != 1 || len(written) != wantWritten {
					t.Fatalf("at RekeyOnReceiveAfter: forward sent %d messages, %d of them initiations, and wrote %d packets; want one initiation and %d", len(msgs), len(initiations(msgs)), len(written), wantWritten)
				}
			})
		})
	}
}

// TestForwardResponderDoesNotRekeyOnReceive checks that forward, as the
// responder of its current session, does not start a handshake on receive,
// even just before the session expires: that is the initiator's job.
func TestForwardResponderDoesNotRekeyOnReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, _ := newHandshakePair(t)
		ft := startRespondingForward(t, local)

		time.Sleep(session.RejectAfterTime - time.Nanosecond)
		msgs, written := receive(t, ft, ft.sealFromPeer(t, []byte("from the peer")))
		if len(msgs) != 0 || len(written) != 1 {
			t.Fatalf("forward sent %d messages and wrote %d packets, want 0 and 1", len(msgs), len(written))
		}
	})
}

// TestForwardPreviousSessionDoesNotRekeyOnReceive checks that a message that
// opens with the previous session does not start a handshake, even when that
// session is RekeyOnReceiveAfter old: it was already replaced, and the
// current session is young.
func TestForwardPreviousSessionDoesNotRekeyOnReceive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		local, peer := newHandshakePair(t)
		ft := startRekeyingForward(t, local)

		time.Sleep(session.RekeyOnReceiveAfter - session.RekeyAfterTime/2)
		rekeyAsInitiator(t, ft, peer)
		time.Sleep(session.RekeyAfterTime / 2)

		msgs, written := receive(t, ft, ft.sealFromPeer(t, []byte("old")))
		if len(msgs) != 0 || len(written) != 1 {
			t.Fatalf("forward sent %d messages and wrote %d packets, want 0 and 1", len(msgs), len(written))
		}
	})
}

// TestForwardTwoPeersRekeyOneWay runs two linked forwards for ten minutes of
// fake time, as in TestForwardTwoPeersRekey, but with packets going one way
// only, then the other way only. In one of the two, the side that only
// receives is the initiator, which only a rekey on receive renews in time.
// Every packet must get through at once.
func TestForwardTwoPeersRekeyOneWay(t *testing.T) {
	for _, tc := range []struct {
		name      string
		aSendsToB bool
	}{
		{"a to b", true},
		{"b to a", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ha, hb := newHandshakePair(t)
				a := launchForward(t, &peerState{handshake: ha, retryInterval: rekeyInterval, attemptTime: time.Hour}, nil)
				b := launchForward(t, &peerState{handshake: hb, retryInterval: rekeyInterval, attemptTime: time.Hour}, nil)
				link(t, a, b)
				link(t, b, a)
				from, to := a, b
				if !tc.aSendsToB {
					from, to = b, a
				}
				deliver(t, from, to, "first")

				for i := range 60 {
					time.Sleep(10 * time.Second)
					packet := fmt.Sprintf("packet %d", i)
					from.dev.put(t, []byte(packet))
					synctest.Wait()
					select {
					case got := <-to.dev.out:
						if string(got) != packet {
							t.Fatalf("device got %q, want %q", got, packet)
						}
					default:
						t.Fatalf("%q was not delivered at %v", packet, time.Duration(i+1)*10*time.Second)
					}
				}
			})
		})
	}
}

// startGivingUpForward starts forward as govpn starts it, with h, no session,
// and govpn's retryInterval and attemptTime, so the retry loop gives up once
// the first attempt is session.RekeyAttemptTime old. Run it in a synctest
// bubble.
func startGivingUpForward(t *testing.T, h *noise.Handshake) *forwardTest {
	t.Helper()
	return launchForward(t, &peerState{handshake: h, retryInterval: rekeyInterval, attemptTime: session.RekeyAttemptTime}, nil)
}

// sleepAndCollect sleeps for d in steps of 30s, and returns everything
// forward sent meanwhile. Taking the messages at each step keeps ft.conn.out
// from filling up, which would block the retry loop.
func sleepAndCollect(ft *forwardTest, d time.Duration) [][]byte {
	const step = 30 * time.Second
	var msgs [][]byte
	for d > 0 {
		s := min(d, step)
		time.Sleep(s)
		synctest.Wait()
		msgs = append(msgs, sent(ft)...)
		d -= s
	}
	return msgs
}

// captureStderr sends os.Stderr to a temporary file until the test ends, and
// returns a function that reads what was written so far.
func captureStderr(t *testing.T) func() string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = f
	t.Cleanup(func() {
		os.Stderr = saved
		f.Close()
	})
	return func() string {
		b, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
}

// giveUpLine is the start of the line forward logs when it gives up.
const giveUpLine = "peer did not answer handshake for"

// TestForwardGivesUpHandshake checks that forward retries an unanswered
// handshake until it is RekeyAttemptTime old, then stops sending initiations
// and logs it once, however long it then waits.
func TestForwardGivesUpHandshake(t *testing.T) {
	stderr := captureStderr(t)
	synctest.Test(t, func(t *testing.T) {
		local, _ := newHandshakePair(t)
		ft := startGivingUpForward(t, local)

		// The retry loop wakes every retryInterval plus up to a third of it,
		// so it sees the attempt is old within two intervals of
		// RekeyAttemptTime.
		msgs := sleepAndCollect(ft, session.RekeyAttemptTime+2*rekeyInterval)
		// One at the start, then one about every 5 to 6.7 seconds.
		if n := len(initiations(msgs)); n < 10 {
			t.Errorf("%d initiations before giving up, want at least 10", n)
		}
		if n := strings.Count(stderr(), giveUpLine); n != 1 {
			t.Fatalf("logged giving up %d times, want 1", n)
		}

		if n := len(sleepAndCollect(ft, 10*time.Minute)); n != 0 {
			t.Errorf("forward sent %d messages in the 10 minutes after giving up, want none", n)
		}
		if n := strings.Count(stderr(), giveUpLine); n != 1 {
			t.Errorf("logged giving up %d times after 10 more minutes, want 1", n)
		}
		if got := stderr(); !strings.Contains(got, giveUpLine+" 1m30s, giving up\n") {
			t.Errorf("stderr = %q, want the give-up line with 1m30s", got)
		}
	})
}

// TestForwardRestartsHandshakeAfterGivingUp checks that after forward gives
// up, packets start a new attempt with one initiation, however many there
// are, that the retry loop then retries it, and that the new attempt gives up
// and logs it again on its own schedule.
func TestForwardRestartsHandshakeAfterGivingUp(t *testing.T) {
	stderr := captureStderr(t)
	synctest.Test(t, func(t *testing.T) {
		local, _ := newHandshakePair(t)
		ft := startGivingUpForward(t, local)
		sleepAndCollect(ft, session.RekeyAttemptTime+2*rekeyInterval)

		if n := len(initiations(sendPackets(t, ft, 10))); n != 1 {
			t.Fatalf("10 packets after giving up: %d initiations, want 1", n)
		}
		if n := len(initiations(sleepAndCollect(ft, 3*rekeyInterval))); n == 0 {
			t.Fatal("no retry after a packet started a new attempt")
		}
		if n := strings.Count(stderr(), giveUpLine); n != 1 {
			t.Errorf("logged giving up %d times during the new attempt, want 1", n)
		}

		// The new attempt started when the packets were sent, three
		// intervals ago, so it gives up RekeyAttemptTime after that.
		sleepAndCollect(ft, session.RekeyAttemptTime)
		if n := strings.Count(stderr(), giveUpLine); n != 2 {
			t.Errorf("logged giving up %d times after the new attempt, want 2", n)
		}
		if n := len(sleepAndCollect(ft, 10*time.Minute)); n != 0 {
			t.Errorf("forward sent %d messages after giving up again, want none", n)
		}
	})
}

// TestForwardHandshakeAfterGivingUp checks that the tunnel comes back when
// the peer does: after forward gives up, a packet starts a new attempt, the
// peer answers it, and the retries stop.
func TestForwardHandshakeAfterGivingUp(t *testing.T) {
	stderr := captureStderr(t)
	synctest.Test(t, func(t *testing.T) {
		local, peer := newHandshakePair(t)
		ft := startGivingUpForward(t, local)
		sleepAndCollect(ft, session.RekeyAttemptTime+2*rekeyInterval)

		ft.dev.put(t, []byte("packet"))
		s := completeHandshake(t, ft, peer)
		checkTunnel(t, ft, s)

		if n := len(sleepAndCollect(ft, 10*time.Minute)); n != 0 {
			t.Errorf("forward sent %d messages after the handshake finished, want none", n)
		}
		if n := strings.Count(stderr(), giveUpLine); n != 1 {
			t.Errorf("logged giving up %d times, want 1: the second attempt finished", n)
		}
	})
}

// TestPeerStateAttempt checks when initiateIfDue starts an attempt: at the
// first initiation, not at a retry within attemptTime, and again at the
// first initiation once the attempt is attemptTime old.
func TestPeerStateAttempt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const attemptTime = time.Minute
		local, _ := newHandshakePair(t)
		p := &peerState{handshake: local, retryInterval: time.Second, attemptTime: attemptTime}

		if p.isAttemptOld() {
			t.Error("isAttemptOld = true with no attempt, want false")
		}

		initiate := func() {
			t.Helper()
			if msg, err := p.initiateIfDue(); err != nil || msg == nil {
				t.Fatalf("initiateIfDue = %x, %v; want an initiation", msg, err)
			}
		}

		initiate()
		start := p.attemptStart
		if !start.Equal(time.Now()) {
			t.Fatalf("attemptStart = %v, want now, %v", start, time.Now())
		}

		time.Sleep(attemptTime - time.Nanosecond)
		initiate()
		if !p.attemptStart.Equal(start) {
			t.Error("a retry within attemptTime moved attemptStart, want it kept")
		}
		if p.isAttemptOld() {
			t.Error("isAttemptOld = true 1ns before attemptTime, want false")
		}

		time.Sleep(time.Nanosecond)
		if !p.isAttemptOld() {
			t.Error("isAttemptOld = false at attemptTime, want true")
		}
		time.Sleep(time.Second)
		initiate()
		if !p.attemptStart.Equal(time.Now()) {
			t.Error("an initiation after attemptTime kept the old attemptStart, want a new attempt")
		}
		if p.isAttemptOld() {
			t.Error("isAttemptOld = true right after a new attempt started, want false")
		}
	})
}

// TestPeerStateFinishedHandshakeEndsAttempt checks that a finished handshake
// ends the attempt, whichever side this peer was.
func TestPeerStateFinishedHandshakeEndsAttempt(t *testing.T) {
	t.Run("initiator", func(t *testing.T) {
		local, peer := newHandshakePair(t)
		p := &peerState{handshake: local, attemptTime: time.Hour}

		initiation, err := p.initiateIfDue()
		if err != nil {
			t.Fatalf("initiateIfDue: %v", err)
		}
		if err := peer.ConsumeInitiation(initiation); err != nil {
			t.Fatalf("ConsumeInitiation: %v", err)
		}
		response, err := peer.CreateResponse()
		if err != nil {
			t.Fatalf("CreateResponse: %v", err)
		}
		if _, err := p.finishHandshake(response); err != nil {
			t.Fatalf("finishHandshake: %v", err)
		}
		if !p.attemptStart.IsZero() {
			t.Errorf("attemptStart = %v after finishHandshake, want zero", p.attemptStart)
		}
	})

	t.Run("responder", func(t *testing.T) {
		local, peer := newHandshakePair(t)
		// An attempt this side started earlier, whose initiation was lost.
		p := &peerState{handshake: local, attemptTime: time.Hour, attemptStart: time.Now()}

		initiation, err := peer.CreateInitiation()
		if err != nil {
			t.Fatalf("CreateInitiation: %v", err)
		}
		if _, _, err := p.answerInitiation(initiation); err != nil {
			t.Fatalf("answerInitiation: %v", err)
		}
		if !p.attemptStart.IsZero() {
			t.Errorf("attemptStart = %v after answerInitiation, want zero", p.attemptStart)
		}
	})

	t.Run("invalid response", func(t *testing.T) {
		local, _ := newHandshakePair(t)
		p := &peerState{handshake: local, attemptTime: time.Hour}

		if _, err := p.initiateIfDue(); err != nil {
			t.Fatalf("initiateIfDue: %v", err)
		}
		start := p.attemptStart
		if _, err := p.finishHandshake(make([]byte, 92)); err == nil {
			t.Fatal("finishHandshake accepted a zero response")
		}
		if !p.attemptStart.Equal(start) {
			t.Error("a rejected response changed attemptStart, want the attempt kept")
		}
	})
}
