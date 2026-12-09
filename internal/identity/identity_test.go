package identity

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// rfc7748 holds the X25519 test vectors from RFC 7748, section 6.1, in hex.
var rfc7748 = struct {
	alicePrivate, alicePublic string
	bobPrivate, bobPublic     string
	shared                    string
}{
	alicePrivate: "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
	alicePublic:  "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
	bobPrivate:   "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
	bobPublic:    "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
	shared:       "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
}

// hexToBase64 converts a key written in hex, as RFC 7748 does, to the base64
// format the Parse functions read.
func hexToBase64(t *testing.T, s string) string {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decoding %q: %v", s, err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// privateKeyFromHex returns the private key that s encodes in hex, failing
// the test if ParsePrivateKey rejects it.
func privateKeyFromHex(t *testing.T, s string) *PrivateKey {
	t.Helper()
	k, err := ParsePrivateKey(hexToBase64(t, s))
	if err != nil {
		t.Fatalf("ParsePrivateKey(%s): %v", s, err)
	}
	return k
}

// publicKeyFromHex returns the public key that s encodes in hex, failing the
// test if ParsePublicKey rejects it.
func publicKeyFromHex(t *testing.T, s string) *PublicKey {
	t.Helper()
	k, err := ParsePublicKey(hexToBase64(t, s))
	if err != nil {
		t.Fatalf("ParsePublicKey(%s): %v", s, err)
	}
	return k
}

// generate returns a new private key, failing the test on error.
func generate(t *testing.T) *PrivateKey {
	t.Helper()
	k, err := GeneratePrivateKey()
	if err != nil {
		t.Fatalf("GeneratePrivateKey: %v", err)
	}
	return k
}

// TestPublicKeyKnownAnswer checks PrivateKey.PublicKey against the public keys
// that RFC 7748 gives for Alice's and Bob's private keys.
func TestPublicKeyKnownAnswer(t *testing.T) {
	tests := []struct {
		name          string
		private, want string
	}{
		{"Alice", rfc7748.alicePrivate, rfc7748.alicePublic},
		{"Bob", rfc7748.bobPrivate, rfc7748.bobPublic},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pub := privateKeyFromHex(t, tc.private).PublicKey()
			if got := hex.EncodeToString(pub.key.Bytes()); got != tc.want {
				t.Errorf("PublicKey = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestGeneratePrivateKeyIsRandom(t *testing.T) {
	a, b := generate(t), generate(t)
	if bytes.Equal(a.key.Bytes(), b.key.Bytes()) {
		t.Error("two generated private keys are equal")
	}
}

func TestPrivateKeyRoundTrip(t *testing.T) {
	k := generate(t)

	got, err := ParsePrivateKey(k.Encode())
	if err != nil {
		t.Fatalf("ParsePrivateKey(Encode()): %v", err)
	}
	if !bytes.Equal(got.key.Bytes(), k.key.Bytes()) {
		t.Error("ParsePrivateKey(Encode()) returned a different key")
	}
}

func TestPublicKeyRoundTrip(t *testing.T) {
	k := generate(t).PublicKey()

	got, err := ParsePublicKey(k.String())
	if err != nil {
		t.Fatalf("ParsePublicKey(String()): %v", err)
	}
	if !bytes.Equal(got.key.Bytes(), k.key.Bytes()) {
		t.Error("ParsePublicKey(String()) returned a different key")
	}
}

// TestPublicKeyBytes checks that Bytes returns the raw key from RFC 7748, and
// that it is the same key String encodes in base64.
func TestPublicKeyBytes(t *testing.T) {
	k := publicKeyFromHex(t, rfc7748.alicePublic)

	if got := hex.EncodeToString(k.Bytes()); got != rfc7748.alicePublic {
		t.Errorf("Bytes = %s, want %s", got, rfc7748.alicePublic)
	}
	if got := base64.StdEncoding.EncodeToString(k.Bytes()); got != k.String() {
		t.Errorf("Bytes in base64 = %s, want String() = %s", got, k.String())
	}
}

// TestNewPublicKeyRoundTrip checks that NewPublicKey reverses Bytes, with the
// RFC 7748 key and a generated one.
func TestNewPublicKeyRoundTrip(t *testing.T) {
	keys := []struct {
		name string
		key  *PublicKey
	}{
		{"RFC 7748", publicKeyFromHex(t, rfc7748.alicePublic)},
		{"generated", generate(t).PublicKey()},
	}

	for _, tc := range keys {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NewPublicKey(tc.key.Bytes())
			if err != nil {
				t.Fatalf("NewPublicKey(Bytes()): %v", err)
			}
			if !bytes.Equal(got.Bytes(), tc.key.Bytes()) {
				t.Errorf("NewPublicKey(Bytes()) = %x, want %x", got.Bytes(), tc.key.Bytes())
			}
		})
	}
}

// TestNewPublicKeyCopies checks that changing the slice after NewPublicKey
// does not change the key.
func TestNewPublicKeyCopies(t *testing.T) {
	b, err := hex.DecodeString(rfc7748.alicePublic)
	if err != nil {
		t.Fatal(err)
	}

	k, err := NewPublicKey(b)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}
	b[0] ^= 0xff

	if got := hex.EncodeToString(k.Bytes()); got != rfc7748.alicePublic {
		t.Errorf("after changing the slice, Bytes = %s, want %s", got, rfc7748.alicePublic)
	}
}

func TestNewPublicKeyRejectsLength(t *testing.T) {
	for _, n := range []int{0, 31, 33, 64} {
		if _, err := NewPublicKey(make([]byte, n)); err == nil {
			t.Errorf("NewPublicKey accepted %d bytes", n)
		}
	}
}

// TestParsePublicKeyErrorIsNotRepeated checks that an invalid key gives an
// error with the identity prefix only once.
func TestParsePublicKeyErrorIsNotRepeated(t *testing.T) {
	_, err := ParsePublicKey(base64.StdEncoding.EncodeToString(make([]byte, 31)))
	if err == nil {
		t.Fatal("ParsePublicKey accepted a 31-byte key")
	}
	if n := strings.Count(err.Error(), "identity:"); n != 1 {
		t.Errorf("error %q has the identity prefix %d times, want 1", err, n)
	}
}

// TestPublicKeyBytesIsCopy checks that changing the slice Bytes returns does
// not change the key.
func TestPublicKeyBytesIsCopy(t *testing.T) {
	k := publicKeyFromHex(t, rfc7748.alicePublic)

	b := k.Bytes()
	b[0] ^= 0xff

	if got := hex.EncodeToString(k.Bytes()); got != rfc7748.alicePublic {
		t.Errorf("after changing the returned slice, Bytes = %s, want %s", got, rfc7748.alicePublic)
	}
}

// parsers runs a test against the three Parse functions, which accept the
// same format.
var parsers = []struct {
	name  string
	parse func(string) error
}{
	{"ParsePrivateKey", func(s string) error { _, err := ParsePrivateKey(s); return err }},
	{"ParsePublicKey", func(s string) error { _, err := ParsePublicKey(s); return err }},
	{"ParsePresharedKey", func(s string) error { _, err := ParsePresharedKey(s); return err }},
}

func TestParseIgnoresWhitespace(t *testing.T) {
	key := hexToBase64(t, rfc7748.alicePrivate)

	for _, p := range parsers {
		for _, s := range []string{key + "\n", "  " + key + "\t\n"} {
			if err := p.parse(s); err != nil {
				t.Errorf("%s(%q): %v", p.name, s, err)
			}
		}
	}
}

func TestParseRejectsInvalid(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString
	valid := make([]byte, 32)
	valid[0] = 1

	tests := []struct {
		name, input string
	}{
		{"empty", ""},
		{"not base64", "not base64!"},
		{"no padding", base64.RawStdEncoding.EncodeToString(valid)},
		{"31 bytes", b64(valid[:31])},
		{"33 bytes", b64(append(valid, 0))},
	}

	for _, p := range parsers {
		for _, tc := range tests {
			if err := p.parse(tc.input); err == nil {
				t.Errorf("%s(%s): no error", p.name, tc.name)
			}
		}
	}
}

// TestParsePrivateKeyErrorHidesKey checks that when a private key is almost
// valid, the error does not repeat it, so it cannot end up in a log.
func TestParsePrivateKeyErrorHidesKey(t *testing.T) {
	key := hexToBase64(t, rfc7748.alicePrivate)

	for _, s := range []string{key + "!", key + "AAAA"} {
		_, err := ParsePrivateKey(s)
		if err == nil {
			t.Fatalf("ParsePrivateKey(%q): no error", s)
		}
		if strings.Contains(err.Error(), key[:8]) {
			t.Errorf("ParsePrivateKey error %q contains the key", err)
		}
	}
}

// testPresharedKey is the bytes 0x40 to 0x5f in base64, the same preshared
// key as the noise tests use.
const testPresharedKey = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8="

// TestParsePresharedKey checks that ParsePresharedKey returns the bytes that
// the base64 encodes, in order.
func TestParsePresharedKey(t *testing.T) {
	var want [32]byte
	for i := range want {
		want[i] = byte(0x40 + i)
	}

	got, err := ParsePresharedKey(testPresharedKey)
	if err != nil {
		t.Fatalf("ParsePresharedKey: %v", err)
	}
	if got != want {
		t.Errorf("ParsePresharedKey = %x, want %x", got, want)
	}
}

// TestParsePresharedKeyRejectsZero checks that a key of zeros, which the
// handshake treats as no key at all, is rejected, also with a trailing
// newline as a key file has.
func TestParsePresharedKeyRejectsZero(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, 32))

	for _, s := range []string{zero, zero + "\n"} {
		if _, err := ParsePresharedKey(s); !errors.Is(err, errZeroPresharedKey) {
			t.Errorf("ParsePresharedKey(%q) error = %v, want %v", s, err, errZeroPresharedKey)
		}
	}
}

// TestParsePresharedKeyErrorHidesKey checks that when a preshared key is
// almost valid, the error does not repeat it, so it cannot end up in a log.
func TestParsePresharedKeyErrorHidesKey(t *testing.T) {
	for _, s := range []string{testPresharedKey + "!", testPresharedKey[:40]} {
		_, err := ParsePresharedKey(s)
		if err == nil {
			t.Fatalf("ParsePresharedKey(%q): no error", s)
		}
		if strings.Contains(err.Error(), testPresharedKey[:8]) {
			t.Errorf("ParsePresharedKey error %q contains the key", err)
		}
	}
}

// sharedSecret calls k.SharedSecret, failing the test on error.
func sharedSecret(t *testing.T, k *PrivateKey, peer *PublicKey) [32]byte {
	t.Helper()
	secret, err := k.SharedSecret(peer)
	if err != nil {
		t.Fatalf("SharedSecret: %v", err)
	}
	return secret
}

// TestSharedSecretKnownAnswer checks SharedSecret against the shared secret
// that RFC 7748 gives for Alice's and Bob's keys, computed from both sides.
func TestSharedSecretKnownAnswer(t *testing.T) {
	tests := []struct {
		name          string
		private, peer string
	}{
		{"Alice with Bob's public key", rfc7748.alicePrivate, rfc7748.bobPublic},
		{"Bob with Alice's public key", rfc7748.bobPrivate, rfc7748.alicePublic},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			secret := sharedSecret(t, privateKeyFromHex(t, tc.private), publicKeyFromHex(t, tc.peer))
			if got := hex.EncodeToString(secret[:]); got != rfc7748.shared {
				t.Errorf("SharedSecret = %s, want %s", got, rfc7748.shared)
			}
		})
	}
}

// TestSharedSecretSymmetric checks that two generated key pairs agree on the
// same secret, and that a third key pair gets a different one.
func TestSharedSecretSymmetric(t *testing.T) {
	a, b, c := generate(t), generate(t), generate(t)

	ab := sharedSecret(t, a, b.PublicKey())
	ba := sharedSecret(t, b, a.PublicKey())
	if ab != ba {
		t.Errorf("a with b = %x, b with a = %x, want them equal", ab, ba)
	}

	if ac := sharedSecret(t, a, c.PublicKey()); ac == ab {
		t.Error("a got the same secret with b and with c")
	}
}

// TestSharedSecretRejectsLowOrder checks that SharedSecret refuses public keys
// that are low-order points. Each one would give an all-zero secret, so a
// peer sending one could force a secret it knows. ParsePublicKey accepts
// them, because they are 32 valid bytes.
func TestSharedSecretRejectsLowOrder(t *testing.T) {
	k := privateKeyFromHex(t, rfc7748.alicePrivate)

	tests := []struct {
		name, peer string
	}{
		{"zero", "0000000000000000000000000000000000000000000000000000000000000000"},
		{"one", "0100000000000000000000000000000000000000000000000000000000000000"},
		{"order 8", "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			secret, err := k.SharedSecret(publicKeyFromHex(t, tc.peer))
			if err == nil {
				t.Fatalf("SharedSecret = %x, want an error", secret)
			}
			if !strings.HasPrefix(err.Error(), "identity: ") {
				t.Errorf("error = %q, want it to start with %q", err, "identity: ")
			}
			if errors.Unwrap(err) == nil {
				t.Errorf("error = %q, want it to wrap the cause", err)
			}
		})
	}
}
