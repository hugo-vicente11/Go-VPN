package main

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/hugo-vicente11/go-vpn/internal/identity"
	"github.com/hugo-vicente11/go-vpn/internal/noise"
	"github.com/hugo-vicente11/go-vpn/internal/session"
	"github.com/hugo-vicente11/go-vpn/internal/transport"
	"github.com/hugo-vicente11/go-vpn/internal/tun"
)

const (
	ethernetMTU    = 1500
	ipv6Size       = 40
	udpOverhead    = 8
	cryptoOverhead = session.Overhead
	tunnelMTU      = ethernetMTU - ipv6Size - udpOverhead - cryptoOverhead
	udpPayloadSize = ethernetMTU - ipv6Size - udpOverhead
)

// errCrossedHandshake means both peers started a handshake at the same time
// and this peer keeps its own, so it does not answer the peer's initiation.
var errCrossedHandshake = errors.New("both peers started a handshake; ignoring the peer's, this peer's goes ahead")

// handshakeRetryInterval is how long to wait for a handshake response before
// sending a new initiation. It is REKEY_TIMEOUT in the whitepaper.
const handshakeRetryInterval = session.RekeyTimeout

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "genkey":
			checkNoArgs("genkey", "genkey")
			if err := genkey(os.Stdout); err != nil {
				log.Fatal(err)
			}
			return

		case "pubkey":
			checkNoArgs("pubkey", "pubkey < private.key")
			if err := pubkey(os.Stdin, os.Stdout); err != nil {
				log.Fatal(err)
			}
			return

		case "genpsk":
			checkNoArgs("genpsk", "genpsk")
			if err := genPSK(os.Stdout); err != nil {
				log.Fatal(err)
			}
			return
		}
	}

	// Parsing command line arguments
	var peer netip.AddrPort
	var address netip.Prefix
	flag.TextVar(&peer, "peer", netip.AddrPort{}, "peer to exchange messages with, as `ip:port`")
	port := flag.Int("port", 9000, "local UDP `port` to listen on, must be between 1 and 65535")
	flag.TextVar(&address, "address", netip.Prefix{}, "tunnel address of this peer, as `ip/len` (e.g. 10.0.0.1/24)")
	peerPublicKey := flag.String("peer-public-key", "", "the peer's public `key`, in base64, as govpn pubkey writes it")
	privateKeyPath := flag.String("private-key-file", "", "`path` to the base64 private key file, readable only by its owner")
	presharedKeyPath := flag.String("preshared-key-file", "", "optional `path` to the base64 preshared key file, as govpn genpsk writes it, readable only by its owner; both peers need the same key")

	flag.Usage = func() {
		w := flag.CommandLine.Output()
		fmt.Fprint(w, `govpn creates a Virtual Private Network so you can safely communicate with
other peers.

Usage:
  govpn -peer ip:port -address ip/len -private-key-file path -peer-public-key key [-preshared-key-file path] [-port port]
  (umask 077; govpn genkey > private.key)
  govpn pubkey < private.key > public.key
  (umask 077; govpn genpsk > preshared.key)

genkey writes a new private key; pubkey reads one and writes its public key.
genpsk writes a new preshared key, which both peers must be given.

Example (two-namespace lab, see scripts/lab-up.sh):
  (umask 077; ./bin/govpn genkey > a.key; ./bin/govpn genkey > b.key)
  ./bin/govpn pubkey < a.key > a.pub; ./bin/govpn pubkey < b.key > b.pub
  sudo ip netns exec A ./bin/govpn -peer 192.168.50.2:9000 -address 10.0.0.1/24 -private-key-file a.key -peer-public-key "$(cat b.pub)"
  sudo ip netns exec B ./bin/govpn -peer 192.168.50.1:9000 -address 10.0.0.2/24 -private-key-file b.key -peer-public-key "$(cat a.pub)"
  sudo ip netns exec A ping 10.0.0.2

Flags:
`)
		flag.PrintDefaults()
	}
	flag.Parse()

	// Validate command line arguments
	if flag.NArg() > 0 {
		flagErrorf("unexpected arguments: %q", flag.Args())
	}

	if !peer.IsValid() {
		flagErrorf("-peer is required")
	}

	if *peerPublicKey == "" {
		flagErrorf("-peer-public-key is required")
	}
	peerPublic, err := identity.ParsePublicKey(*peerPublicKey)
	if err != nil {
		flagErrorf("-peer-public-key %v", err)
	}

	if *privateKeyPath == "" {
		flagErrorf("-private-key-file is required")
	}

	if err := validateTunnelAddr(address); err != nil {
		flagErrorf("-address %v", err)
	}

	if *port < 1 || *port > 65535 {
		flagErrorf("-port must be between 1 and 65535, got %d", *port)
	}

	if err := run(*port, peer, address, *privateKeyPath, *presharedKeyPath, peerPublic); err != nil {
		log.Fatal(err)
	}

}

// checkNoArgs exits with status 2 if the command cmd was given any arguments.
// It prints a short usage line instead of the tunnel's flags, which cmd does
// not use. Everything goes to stderr, because stdout carries the command's
// output, such as a key redirected into a file.
func checkNoArgs(cmd, usage string) {
	if len(os.Args) <= 2 {
		return
	}
	fmt.Fprintf(os.Stderr, "govpn %s: unexpected arguments: %q\n", cmd, os.Args[2:])
	fmt.Fprintf(os.Stderr, "Usage: govpn %s\n", usage)
	os.Exit(2)
}

// flagErrorf reports a command-line usage error, prints usage, and exits with
// status 2, matching how the flag package handles its own parse errors.
func flagErrorf(format string, args ...any) {
	w := flag.CommandLine.Output()
	fmt.Fprintf(w, "govpn: "+format+"\n\n", args...)
	flag.Usage()
	os.Exit(2)
}

func run(port int, peer netip.AddrPort, addr netip.Prefix, privateKeyFile, presharedKeyFile string, peerPublic *identity.PublicKey) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	key, err := loadPrivateKey(privateKeyFile)
	if err != nil {
		return err
	}

	if err := checkPeerPublicKey(key, peerPublic); err != nil {
		return err
	}

	var psk [32]byte
	if presharedKeyFile != "" {
		psk, err = loadPresharedKey(presharedKeyFile)
		if err != nil {
			return err
		}
	}

	handshake := noise.NewHandshake(key, peerPublic, psk)

	// Create TUN interface
	dev, err := tun.New()
	if err != nil {
		return fmt.Errorf("creating tun device: %w", err)
	}
	defer dev.Close()

	if err = dev.Configure(addr, tunnelMTU); err != nil {
		return fmt.Errorf("configuring tun device: %w", err)
	}

	fmt.Printf("TUN device created: %s\n", dev.Name())

	t, err := transport.New(port, peer)
	if err != nil {
		return fmt.Errorf("creating UDP transport layer: %w", err)
	}
	defer t.Close()

	var pState peerState
	pState.handshake = handshake
	pState.retryInterval = handshakeRetryInterval
	pState.attemptTime = session.RekeyAttemptTime
	return forward(ctx, dev, t, &pState)
}

// validateTunnelAddr reports an error if p cannot be used as this peer's tunnel address.
func validateTunnelAddr(p netip.Prefix) error {
	if !p.IsValid() {
		return fmt.Errorf("is required")
	}

	if !p.Addr().Is4() {
		return fmt.Errorf("must be IPv4, got %s", p.Addr())
	}

	if p.Bits() == 32 {
		return fmt.Errorf("/32 leaves no room for the peer")
	}

	if p.Bits() <= 30 && p.Masked() == p {
		return fmt.Errorf("%s is a network address, use a host address such as %s", p, netip.PrefixFrom(p.Addr().Next(), p.Bits()))
	}

	return nil
}

// errOwnPublicKey means -peer-public-key is this peer's own public key, so the
// peer would try to handshake with itself.
var errOwnPublicKey = errors.New("-peer-public-key is this peer's own public key; pass the other peer's key")

// checkPeerPublicKey returns errOwnPublicKey if peer is the public key of
// private, a likely mix-up of the two peers' keys.
func checkPeerPublicKey(private *identity.PrivateKey, peer *identity.PublicKey) error {
	if private.PublicKey().String() == peer.String() {
		return errOwnPublicKey
	}
	return nil
}

// readSecretFile returns the contents of the file at path, which holds a
// secret such as a key, without parsing them. It refuses files that group or
// others can access, because anyone who can read the secret can use it. Every
// error names the file, so the user knows which one to fix.
func readSecretFile(path string) ([]byte, error) {
	// Check and read the same open file, so it cannot be swapped in between.
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening key file: %w", err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("checking key file: %w", err)
	}

	perms := info.Mode().Perm()
	if perms&0o077 != 0 {
		return nil, fmt.Errorf("key file %s is accessible by other users (mode %#o); run: chmod 600 %s", path, perms, path)
	}

	fileContents, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("reading key file: %w", err)
	}

	return fileContents, nil
}

// loadPrivateKey reads this peer's private key from the file at path. It
// refuses files that group or others can access, because anyone who can read
// the key can pretend to be this peer.
func loadPrivateKey(path string) (*identity.PrivateKey, error) {
	fileContents, err := readSecretFile(path)
	if err != nil {
		return nil, err
	}

	key, err := identity.ParsePrivateKey(string(fileContents))
	if err != nil {
		return nil, fmt.Errorf("key file %s: %w", path, err)
	}

	return key, nil
}

// loadPresharedKey reads the preshared key from the file at path, in the
// format govpn genpsk writes. Like loadPrivateKey, it refuses files that group
// or others can access. It also refuses a key of all zeros, which would mean
// no preshared key at all.
func loadPresharedKey(path string) ([32]byte, error) {
	fileContents, err := readSecretFile(path)
	if err != nil {
		return [32]byte{}, err
	}

	psk, err := identity.ParsePresharedKey(string(fileContents))
	if err != nil {
		return [32]byte{}, fmt.Errorf("preshared key file %s: %w", path, err)
	}

	return psk, nil
}

// genkey writes a new private key to w, in base64 followed by a newline,
// the same format as wg genkey.
func genkey(w io.Writer) error {
	key, err := identity.GeneratePrivateKey()
	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(w, key.Encode())
	if err != nil {
		return fmt.Errorf("writing private key: %w", err)
	}

	return nil
}

// genPSK writes a new preshared key to w, in base64 followed by a newline.
func genPSK(w io.Writer) error {
	var psk [32]byte
	_, err := crand.Read(psk[:])
	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(w, base64.StdEncoding.EncodeToString(psk[:]))
	if err != nil {
		return fmt.Errorf("writing preshared key: %w", err)
	}
	return nil
}

// errNoPrivateKey means pubkey's input was empty or only whitespace.
var errNoPrivateKey = errors.New("no private key in input")

// pubkey reads a private key from r and writes its public key to w, in base64
// followed by a newline, the same format as wg pubkey. It returns
// errNoPrivateKey if r is empty or holds only whitespace.
func pubkey(r io.Reader, w io.Writer) error {
	privKeyBytes, err := io.ReadAll(r)
	if err != nil {
		return fmt.Errorf("reading private key: %w", err)
	}

	privKeyString := strings.TrimSpace(string(privKeyBytes))
	if privKeyString == "" {
		return errNoPrivateKey
	}

	privKey, err := identity.ParsePrivateKey(privKeyString)
	if err != nil {
		return err
	}

	_, err = fmt.Fprintln(w, privKey.PublicKey())
	if err != nil {
		return fmt.Errorf("writing public key: %w", err)
	}

	return nil
}

// device is what forward needs from the TUN device. *tun.Device satisfies
// it, and the tests use a fake.
type device interface {
	Read(p []byte) (int, error)
	Write(p []byte) (int, error)
	Name() string
	Close() error
}

// conn is what forward needs from the UDP transport. *transport.Transport
// satisfies it, and the tests use a fake.
type conn interface {
	Send(payload []byte) error
	Recv(buf []byte) (int, error)
	Close() error
}

// sessionSet holds the sessions forward can use. A sessionSet is never
// changed once stored in peerState.sessions: each change stores a new one,
// so a goroutine that loaded it always sees sessions that belong together.
// Any of the three can be nil.
type sessionSet struct {
	previous *session.Session // the session before current, only to open messages still on the way
	current  *session.Session // the session to seal with, and the first to try when opening
	next     *session.Session // the responder's new session, used only to open until the initiator confirms it
}

// peerState is what forward keeps about the peer: the handshake with it and
// the sessions the handshakes gave.
//
// mu guards handshake, which is not safe for concurrent use. It is held only
// while handshake runs, never while sending, so a slow send cannot hold up
// another goroutine that needs the handshake. sessions needs no lock: forward
// loads it for every packet and message, and a finished handshake replaces it
// with a new sessionSet. It is nil until the first handshake finishes. A
// peerState must not be copied, because it holds a mutex and an atomic
// pointer.
type peerState struct {
	mu             sync.Mutex
	handshake      *noise.Handshake // nil means this peer does not handshake
	sessions       atomic.Pointer[sessionSet]
	retryInterval  time.Duration // the shortest time between two initiations
	attemptTime    time.Duration // how long an attempt may go unanswered before the retry loop gives up
	lastInitiation time.Time     // when the last initiation was created; guarded by mu
	attemptStart   time.Time     // when the current attempt sent its first initiation, zero if none; guarded by mu
}

// initiateIfDue creates a new initiation message, as the initiator, unless
// the last one was created less than retryInterval ago. Then, and when there
// is no handshake, it returns nil and no error, and there is nothing to send.
// The retry loop and every packet sent after a rekey is due call it, so the
// limit keeps them to one initiation per retryInterval between them. It
// holds mu because the receive loop uses the same handshake.
//
// An initiation starts a new attempt when there is none, or when the current
// one is attemptTime old, because the retry loop has then given up and only
// new traffic calls it. A finished handshake ends the attempt.
func (p *peerState) initiateIfDue() ([]byte, error) {
	if p.handshake == nil {
		return nil, nil
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.lastInitiation) < p.retryInterval {
		return nil, nil
	}
	msg, err := p.handshake.CreateInitiation()
	if err != nil {
		return nil, err
	}

	p.lastInitiation = time.Now()
	if p.attemptStart.IsZero() || time.Since(p.attemptStart) >= p.attemptTime {
		p.attemptStart = time.Now()
	}

	return msg, nil
}

// sendInitiationIfDue sends the initiation initiateIfDue creates, if any, on
// c. Errors are only logged: the next packet or retry tries again.
func sendInitiationIfDue(p *peerState, c conn) {
	msg, err := p.initiateIfDue()
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error while creating handshake initiation: %v\n", err)
		return
	}

	if msg == nil {
		return
	}

	err = c.Send(msg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error while sending handshake initiation: %v\n", err)
	}
}

// currentSession returns the session to seal with, or nil if no handshake
// has finished yet.
func (p *peerState) currentSession() *session.Session {
	s := p.sessions.Load()
	if s == nil {
		return nil
	}

	return s.current
}

// rotateSession makes s the current session, and the current one the
// previous, when this side finished a handshake as the initiator. The
// session that was previous is dropped, and so is next: a session still
// waiting for confirmation is older than s.
//
// Only the receive goroutine in forward changes the sessions, here, in
// setNext and in promoteNext. With a single writer, a Load followed by a
// Store cannot lose a change; a second writer would need CompareAndSwap.
func (p *peerState) rotateSession(s *session.Session) {
	cur := p.currentSession()
	p.sessions.Store(&sessionSet{current: s, previous: cur, next: nil})
}

// winsCrossedHandshake reports whether this peer keeps its own initiation
// when both peers start a handshake at the same time: it does when its public
// key is the greater one. Both peers compare the same two keys, so exactly
// one of them wins.
func (p *peerState) winsCrossedHandshake() bool {
	return bytes.Compare(p.handshake.LocalPublicKey().Bytes(), p.handshake.PeerPublicKey().Bytes()) > 0
}

// setNext keeps s, the session this side got as the responder, as the next
// session, and leaves the current and the previous as they are. Sealing
// goes on with the current session until promoteNext, because until the
// initiator sends a data message with s, this side cannot tell that the
// initiator has s too, or that the initiation came from the real peer. A
// next session that was never confirmed is replaced.
func (p *peerState) setNext(next *session.Session) {
	set := p.sessions.Load()
	if set != nil {
		p.sessions.Store(&sessionSet{current: set.current, previous: set.previous, next: next})
	} else {
		p.sessions.Store(&sessionSet{next: next})
	}
}

// promoteNext makes the next session the current one, and the current one
// the previous, once a data message opened with the next session. Call it
// only when there is a next session.
func (p *peerState) promoteNext() {
	set := p.sessions.Load()
	p.sessions.Store(&sessionSet{previous: set.current, current: set.next, next: nil})
}

// answerInitiation consumes an initiation message as the responder and
// returns the response to send and the new session. It returns an error if
// msg is not a valid initiation, and then the handshake is left as it was.
// It returns errCrossedHandshake if this peer is waiting for the response to
// its own initiation and wins the tie (see winsCrossedHandshake).
func (p *peerState) answerInitiation(msg []byte) ([]byte, *session.Session, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	// Both peers started a handshake. The winner keeps its own initiation and
	// ignores the peer's; the other gives up its own and answers. Otherwise
	// each would answer the other and lose its own initiation, and the two
	// would end with different sessions.
	if p.handshake.Initiating() && p.winsCrossedHandshake() {
		return nil, nil, errCrossedHandshake
	}

	err := p.handshake.ConsumeInitiation(msg)
	if err != nil {
		return nil, nil, err
	}

	resp, err := p.handshake.CreateResponse()
	if err != nil {
		return nil, nil, err
	}

	s, err := p.handshake.NewSession()
	if err != nil {
		return nil, nil, err
	}

	p.attemptStart = time.Time{}

	return resp, s, nil
}

// finishHandshake consumes a response message as the initiator and returns
// the new session. It returns an error if msg is not a valid response to the
// initiation this side sent, or if this side sent none.
func (p *peerState) finishHandshake(msg []byte) (*session.Session, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	err := p.handshake.ConsumeResponse(msg)
	if err != nil {
		return nil, err
	}

	s, err := p.handshake.NewSession()
	if err != nil {
		return nil, err
	}

	p.attemptStart = time.Time{}

	return s, nil
}

// retryDelay returns interval plus up to a third of it at random, so two
// peers that start together do not keep sending initiations at the same time.
func retryDelay(interval time.Duration) time.Duration {
	if interval/3 <= 0 {
		return interval
	}

	return interval + rand.N(interval/3)
}

// tryOpen opens msg with s, appending the packet to dst, and reports whether
// it opened. A nil s opens nothing, so callers can try each session of a
// sessionSet without checking it first.
func tryOpen(s *session.Session, dst, msg []byte) ([]byte, bool) {
	if s == nil {
		return nil, false
	}

	packet, err := s.Open(dst, msg)

	return packet, err == nil
}

// initiating reports whether this side sent an initiation and is waiting for
// its response. It holds mu because the receive loop uses the same
// handshake.
func (p *peerState) initiating() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handshake == nil || !p.handshake.Initiating() {
		return false
	}

	return true
}

// isAttemptOld reports whether the current attempt started attemptTime ago
// or more without a finished handshake, so the retry loop should give up. It
// reports false when there is no attempt. It holds mu because the receive
// loop ends attempts.
func (p *peerState) isAttemptOld() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.attemptStart.IsZero() && time.Since(p.attemptStart) >= p.attemptTime {
		return true
	}

	return false
}

// forward moves packets in both directions until ctx is cancelled: it reads
// packets from dev, seals them with the current session and sends them on c,
// and it receives messages from c, opens them with one of the sessions and
// writes the packets to dev. It closes dev and c before it returns.
//
// The sessions are the ones pState.sessions holds when each packet or
// message is handled, so a finished handshake can replace them at any time.
// While there is no current session, because no handshake has finished,
// packets and data messages are dropped.
//
// Received messages are routed by their type. A response is answered with a
// keepalive, and its session becomes the current one at once, because the
// response proves the responder has it. An initiation is answered with a
// response, and its session becomes the next one: it is promoted to current
// when a data message opens with it, which the initiator's keepalive does.
// Data messages are tried with the current, the next and then the previous
// session, so messages sealed just before a new handshake still arrive.
// Handshake messages are dropped if pState has no handshake or if they are
// invalid, and any other type is dropped.
//
// If pState has a handshake, forward sends an initiation when it starts, and
// again every pState.retryInterval, plus some jitter, while there is no
// current session or while it waits for the response to its initiation. It
// gives up, and logs it once, when an attempt goes pState.attemptTime without
// a finished handshake. It also sends one after a packet when there is no
// session, which starts a new attempt after giving up, after a packet when
// the current session needs a rekey, and
// when the current session can no longer seal, because it expired or its
// counter is exhausted; that packet is dropped. And it sends one when a data
// message opens with the current session and that session needs a rekey on
// receive, so a side that only receives still renews it in time. All of
// these share one limit: at most one initiation per pState.retryInterval.
//
// It returns nil when ctx is cancelled.
func forward(ctx context.Context, dev device, c conn, pState *peerState) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	go func() {
		<-ctx.Done()
		dev.Close()
		c.Close()
	}()

	if pState.handshake != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			loggedGiveUp := false
			for {
				old := pState.isAttemptOld()
				if (pState.currentSession() == nil || pState.initiating()) && !old {
					sendInitiationIfDue(pState, c)
					loggedGiveUp = false
				}

				if !loggedGiveUp && old {
					fmt.Fprintf(os.Stderr, "peer did not answer handshake for %s, giving up\n", pState.attemptTime)
					loggedGiveUp = true
				}

				select {
				case <-ctx.Done():
					return
				case <-time.After(retryDelay(pState.retryInterval)):
				}
			}
		}()
	}

	recvBuf := make([]byte, udpPayloadSize)
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			nRecv, err := c.Recv(recvBuf)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				fmt.Fprintf(os.Stderr, "Error while reading UDP payload: %v\n", err)
				continue
			}

			// Too short to hold a message type, so it is not a message.
			if nRecv < 4 {
				continue
			}

			messageType := binary.LittleEndian.Uint32(recvBuf)

			switch messageType {
			case noise.InitiationType:
				if pState.handshake == nil {
					// This peer does not handshake, so the message
					// cannot be answered.
					continue
				}

				resp, s, err := pState.answerInitiation(recvBuf[:nRecv])
				if err != nil {
					// Drop invalid initiations silently, like invalid
					// data messages: anyone can send them.
					continue
				}
				// Keep the session before sending, so it is in place
				// when the initiator's keepalive arrives.
				pState.setNext(s)
				err = c.Send(resp)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error while sending handshake response: %v\n", err)
				}
			case noise.ResponseType:
				if pState.handshake == nil {
					// This peer does not handshake, so it sent no
					// initiation for this to answer.
					continue
				}

				s, err := pState.finishHandshake(recvBuf[:nRecv])
				if err != nil {
					// Drop invalid responses silently: anyone can send
					// them.
					continue
				}

				pState.rotateSession(s)
				// The keepalive is the first data message with the new
				// session. It shows the responder that this side has the
				// session too, even when there is no packet to send.
				keepalive, err := s.Seal(nil, nil)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error while creating handshake keepalive: %v\n", err)
					continue
				}
				err = c.Send(keepalive)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error while sending handshake keepalive: %v\n", err)
				}
			case session.DataMessageType:
				s := pState.sessions.Load()
				if s == nil {
					// No handshake has finished, so there is no key to open
					// the message with.
					continue
				}

				dst, msg := recvBuf[session.HeaderSize:session.HeaderSize], recvBuf[:nRecv]
				packet, ok := tryOpen(s.current, dst, msg)
				if !ok {
					packet, ok = tryOpen(s.next, dst, msg)
					if ok {
						pState.promoteNext()
					}
				} else if s.current.NeedsRekeyOnReceive() {
					sendInitiationIfDue(pState, c)
				}

				if !ok {
					packet, ok = tryOpen(s.previous, dst, msg)
				}

				if !ok {
					// Drop invalid messages silently. Anyone can send datagrams to
					// this port, so logging each one would let them flood the logs.
					continue
				}

				if len(packet) == 0 {
					// An empty packet is a keepalive: it only shows the peer is alive,
					// so there is nothing to write to the TUN device.
					continue
				}
				nWrite, err := dev.Write(packet)
				if err != nil {
					fmt.Fprintf(os.Stderr, "Error while writing into %s: %v\n", dev.Name(), err)
					continue
				}
				if len(packet) != nWrite {
					fmt.Fprintf(os.Stderr, "Did not write everything! wrote: %d expected %d\n", nWrite, len(packet))
				}
			}
		}
	}()

	readBuf := make([]byte, udpPayloadSize)
	for {
		nRead, err := dev.Read(readBuf[session.HeaderSize:])
		if err != nil {
			if ctx.Err() != nil {
				wg.Wait()
				return nil
			}
			fmt.Fprintf(os.Stderr, "Error while reading from %s: %v\n", dev.Name(), err)
			continue
		}
		s := pState.currentSession()
		if s == nil {
			// No handshake has finished, so there is no key to seal the
			// packet with. Drop the packet, as a network with no route
			// would, but ask for a handshake, so that traffic starts a
			// new one even after the retry loop has given up.
			sendInitiationIfDue(pState, c)
			continue
		}
		msg, err := s.Seal(readBuf[:0], readBuf[session.HeaderSize:session.HeaderSize+nRead])
		if err != nil {
			sendInitiationIfDue(pState, c)
			continue
		}
		err = c.Send(msg)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error while sending UDP payload: %v\n", err)
		}

		if s.NeedsRekey() {
			sendInitiationIfDue(pState, c)
		}
	}
}
