package session

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"math"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// Session seals messages with one key and opens them with another, one for
// each direction of a tunnel. Open accepts each message at most once. It is
// safe for concurrent use.
type Session struct {
	sendAEAD     cipher.AEAD
	recvAEAD     cipher.AEAD
	sendCounter  atomic.Uint64
	replayWindow replayWindow
	localIndex   uint32    // this side's index, which Open expects
	remoteIndex  uint32    // the peer's index, which Seal writes
	createdAt    time.Time // when New created the session, for RejectAfterTime
	isInitiator  bool      // whether this side sent the initiation, for RekeyAfterTime
}

// Key is a symmetric key for sealing and opening transport data messages.
type Key [chacha20poly1305.KeySize]byte

const (
	// DataMessageType is the type of a transport data message, in its first 4
	// bytes as a little-endian uint32, like the handshake message types.
	DataMessageType = 4
	// HeaderSize is the size of a transport data message header.
	HeaderSize     = 16
	receiverOffset = 4
	counterOffset  = 8
	// Overhead is the number of bytes Seal adds to a packet: the header and the tag.
	Overhead     = HeaderSize + chacha20poly1305.Overhead
	counterLimit = math.MaxUint64 - (1 << 13)
)

const (
	// RejectAfterTime is how long a session can be used, Reject-After-Time in
	// the whitepaper. From then on, Seal and Open return ErrExpired, and a new
	// handshake must give a new session.
	RejectAfterTime = 180 * time.Second
	// KeepaliveTimeout is how long a peer may take to answer with a data
	// message, Keepalive-Timeout in the whitepaper.
	KeepaliveTimeout = 10 * time.Second
	// RekeyTimeout is how long a handshake may take before a new initiation
	// is sent, Rekey-Timeout in the whitepaper.
	RekeyTimeout = 5 * time.Second
	// RekeyOnReceiveAfter is the age at which NeedsRekeyOnReceive asks the
	// initiator for a new handshake. It leaves KeepaliveTimeout and
	// RekeyTimeout before RejectAfterTime, so the new session is ready before
	// this one expires.
	RekeyOnReceiveAfter = RejectAfterTime - KeepaliveTimeout - RekeyTimeout
	// RekeyAfterMessages is how many messages a session can seal before
	// NeedsRekey asks for a new handshake, Rekey-After-Messages in the
	// whitepaper. It is far below the counter limit, so the new session is
	// ready long before Seal returns ErrCounterExhausted.
	RekeyAfterMessages = 1 << 60
	// RekeyAfterTime is the age at which NeedsRekey asks the initiator for a
	// new handshake, Rekey-After-Time in the whitepaper. It leaves time for
	// the handshake to finish before RejectAfterTime.
	RekeyAfterTime = 120 * time.Second
	// RekeyAttemptTime is how long a peer keeps sending initiations without
	// an answer before it gives up, Rekey-Attempt-Time in the whitepaper.
	// New traffic starts a new attempt.
	RekeyAttemptTime = 90 * time.Second
)

// Errors returned by Open and Seal.
var (
	// ErrShort means the message is shorter than a header and tag.
	ErrShort = errors.New("session: message too short")
	// ErrType means the message is not a transport data message.
	ErrType = errors.New("session: invalid message type")
	// ErrAuth means the message failed authentication: it was modified,
	// corrupted, or sealed with a different key.
	ErrAuth = errors.New("session: message authentication failed")
	// ErrCounterExhausted means the session has sealed too many messages
	// and must not be used to send again.
	ErrCounterExhausted = errors.New("session: reached counter limit")
	// ErrReplay means the message was already opened, or is too old for the
	// replay window to tell whether it was.
	ErrReplay = errors.New("session: replayed or too old message")
	// ErrWrongIndex means the message is for another receiver index, so it
	// belongs to another session.
	ErrWrongIndex = errors.New("session: message is for another receiver index")
	// ErrExpired means the session is RejectAfterTime old or older, so it
	// must not be used to send or receive again.
	ErrExpired = errors.New("session: session is too old")
)

// New returns a Session that seals messages with send and opens them with
// recv. The peer's Session must use the same keys the other way around.
//
// remoteIndex is the index the peer chose in the handshake: Seal writes it in
// the receiver field of every message, so the peer can tell which of its
// sessions the message is for. localIndex is the index this side chose: Open
// rejects messages that do not carry it. Each index sits in the same position
// as the key it goes with, and the peer's Session takes the same two indices
// the other way around.
//
// isInitiator tells whether this side sent the initiation of the handshake
// that gave the keys. NeedsRekey uses it.
//
// Nonces are unique only within one Session: a new Session with the same
// send key starts its counter at 0 again and reuses nonces.
func New(send, recv Key, remoteIndex, localIndex uint32, isInitiator bool) (*Session, error) {
	sendAEAD, err := chacha20poly1305.New(send[:])
	if err != nil {
		return nil, err
	}

	recvAEAD, err := chacha20poly1305.New(recv[:])
	if err != nil {
		return nil, err
	}

	session := Session{
		sendAEAD: sendAEAD, recvAEAD: recvAEAD, localIndex: localIndex, remoteIndex: remoteIndex,
		createdAt: time.Now(), isInitiator: isInitiator,
	}
	return &session, nil
}

// makeNonce returns the nonce for counter: 4 zero bytes followed by the
// counter in little-endian order.
func makeNonce(counter uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	return nonce
}

// Seal encrypts packet into a transport data message and appends it to dst,
// returning the updated slice. dst may be nil.
//
// Each call uses the next counter value as the nonce. Once Seal returns
// ErrCounterExhausted or ErrExpired, the caller must stop sending with this
// Session.
func (s *Session) Seal(dst, packet []byte) ([]byte, error) {
	if time.Since(s.createdAt) >= RejectAfterTime {
		return nil, ErrExpired
	}

	count := s.sendCounter.Add(1) - 1
	if count >= counterLimit {
		return nil, ErrCounterExhausted
	}

	nonce := makeNonce(count)
	dst = binary.LittleEndian.AppendUint32(dst, DataMessageType)
	dst = binary.LittleEndian.AppendUint32(dst, s.remoteIndex)
	dst = binary.LittleEndian.AppendUint64(dst, count)
	return s.sendAEAD.Seal(dst, nonce[:], packet, nil), nil
}

// Open authenticates and decrypts a transport data message, appends the
// packet to dst, and returns the updated slice. dst may be nil.
//
// It returns ErrShort, ErrType, ErrWrongIndex, or ErrAuth if msg is invalid,
// ErrReplay if msg was already opened or is too old to tell, and ErrExpired
// if the session is RejectAfterTime old. The index and the age are checked
// before decrypting, so a message for another session or an expired one
// costs no decryption. Callers should drop invalid messages without
// replying.
func (s *Session) Open(dst, msg []byte) ([]byte, error) {
	if len(msg) < Overhead {
		return nil, ErrShort
	}

	if binary.LittleEndian.Uint32(msg[:receiverOffset]) != DataMessageType {
		return nil, ErrType
	}

	if binary.LittleEndian.Uint32(msg[receiverOffset:counterOffset]) != s.localIndex {
		return nil, ErrWrongIndex
	}

	if time.Since(s.createdAt) >= RejectAfterTime {
		return nil, ErrExpired
	}

	counter := binary.LittleEndian.Uint64(msg[counterOffset:HeaderSize])
	nonce := makeNonce(counter)

	res, err := s.recvAEAD.Open(dst, nonce[:], msg[HeaderSize:], nil)
	if err != nil {
		return nil, ErrAuth
	}

	if s.replayWindow.accept(counter) != nil {
		return nil, ErrReplay
	}

	return res, nil
}

// NeedsRekey reports whether it is time for a new handshake: the session has
// sealed RekeyAfterMessages messages, or this side was the initiator and the
// session is RekeyAfterTime old. Only the initiator rekeys by time, so the
// two peers do not both start a handshake at the same moment.
func (s *Session) NeedsRekey() bool {
	if s.isInitiator && time.Since(s.createdAt) >= RekeyAfterTime {
		return true
	}

	return s.sendCounter.Load() >= RekeyAfterMessages
}

// NeedsRekeyOnReceive reports whether a data message received with this
// session should start a new handshake: this side was the initiator and the
// session is RekeyOnReceiveAfter old. NeedsRekey only fires when this side
// sends, so without this rule a session that only receives would never be
// renewed before it expires. Like NeedsRekey, it is for the initiator only.
func (s *Session) NeedsRekeyOnReceive() bool {
	return s.isInitiator && (time.Since(s.createdAt) >= RekeyOnReceiveAfter)
}
