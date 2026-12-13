// Package mux implements the SiaMux protocol, a stream multiplexer that
// encrypts and authenticates the underlying connection.
package mux

import (
	"crypto"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"time"

	"filippo.io/mldsa"
	imux "go.sia.tech/mux/internal/mux"
	muxv3 "go.sia.tech/mux/v3"
	muxv4 "go.sia.tech/mux/v4"
	muxv5 "go.sia.tech/mux/v5"
)

// Supported protocol versions.
const (
	version3 = 3 // X25519 key exchange, Ed25519 signature
	version4 = 4 // X-Wing key exchange, Ed25519 signature
	version5 = 5 // X-Wing key exchange, ML-DSA-44 signature
)

// A handshakeFn performs the handshake for a particular protocol version.
type handshakeFn func() (*imux.Mux, error)

// A Mux multiplexes multiple duplex Streams onto a single net.Conn.
type Mux struct {
	m *imux.Mux
}

// Close closes the underlying net.Conn.
func (m *Mux) Close() error {
	return m.m.Close()
}

// AcceptStream waits for and returns the next peer-initiated Stream.
func (m *Mux) AcceptStream() (*Stream, error) {
	s, err := m.m.AcceptStream()
	return &Stream{s: s}, err
}

// DialStream creates a new Stream.
//
// Unlike e.g. net.Dial, this does not perform any I/O; the peer will not be
// aware of the new Stream until Write is called.
func (m *Mux) DialStream() *Stream {
	return &Stream{s: m.m.DialStream()}
}

// Dial initiates a mux protocol handshake on the provided conn. The type of
// theirKey determines which protocol versions may be used:
//
//   - ed25519.PublicKey, or the equivalent []byte (version 4, falling back to
//     version 3 if the peer does not support it)
//   - *mldsa.PublicKey, using ML-DSA-44 (version 5)
//
// Versions 4 and 5 use a post-quantum key exchange, and version 5 additionally
// uses post-quantum signatures. The version exchange is not authenticated, so an
// active attacker can force an Ed25519 handshake to fall back to version 3.
func Dial(conn net.Conn, theirKey crypto.PublicKey) (*Mux, error) {
	var ourVersion uint8
	var handshakes map[uint8]handshakeFn
	switch theirKey := theirKey.(type) {
	case []byte:
		return Dial(conn, ed25519.PublicKey(theirKey))
	case ed25519.PublicKey:
		if len(theirKey) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid Ed25519 public key length (%d)", len(theirKey))
		}
		ourVersion = version4
		handshakes = map[uint8]handshakeFn{
			version3: func() (*imux.Mux, error) { return muxv3.Dial(conn, theirKey) },
			version4: func() (*imux.Mux, error) { return muxv4.Dial(conn, theirKey) },
		}
	case *mldsa.PublicKey:
		ourVersion = version5
		handshakes = map[uint8]handshakeFn{
			version5: func() (*imux.Mux, error) { return muxv5.Dial(conn, theirKey) },
		}
	default:
		return nil, fmt.Errorf("unsupported public key type %T", theirKey)
	}

	// exchange versions
	var theirVersion [1]byte
	if _, err := conn.Write([]byte{ourVersion}); err != nil {
		return nil, fmt.Errorf("could not write our version: %w", err)
	} else if _, err := io.ReadFull(conn, theirVersion[:]); err != nil {
		return nil, fmt.Errorf("could not read peer version: %w", err)
	} else if theirVersion[0] == 0 {
		return nil, errors.New("peer sent invalid version")
	}
	if theirVersion[0] < 3 {
		return nil, errors.New("versions 1 and 2 are no longer supported")
	}
	// the peer selects the version
	handshake, ok := handshakes[theirVersion[0]]
	if !ok {
		return nil, fmt.Errorf("peer selected version %d, which cannot be used with a key of type %T", theirVersion[0], theirKey)
	}
	m, err := handshake()
	return &Mux{m: m}, err
}

// Accept reciprocates a mux protocol handshake on the provided conn. Each of
// ourKeys enables the protocol versions that use its type:
//
//   - ed25519.PrivateKey, or the equivalent []byte (versions 3 and 4)
//   - *mldsa.PrivateKey, using ML-DSA-44 (version 5)
//
// At most one key of each type may be provided. The handshake uses the highest
// enabled version that does not exceed the dialing peer's version.
func Accept(conn net.Conn, ourKeys ...crypto.PrivateKey) (*Mux, error) {
	handshakes := make(map[uint8]handshakeFn)
	for _, ourKey := range ourKeys {
		if b, ok := ourKey.([]byte); ok {
			ourKey = ed25519.PrivateKey(b)
		}
		switch ourKey := ourKey.(type) {
		case ed25519.PrivateKey:
			if len(ourKey) != ed25519.PrivateKeySize {
				return nil, fmt.Errorf("invalid Ed25519 private key length (%d)", len(ourKey))
			} else if handshakes[version4] != nil {
				return nil, errors.New("multiple Ed25519 keys provided")
			}
			handshakes[version3] = func() (*imux.Mux, error) { return muxv3.Accept(conn, ourKey) }
			handshakes[version4] = func() (*imux.Mux, error) { return muxv4.Accept(conn, ourKey) }
		case *mldsa.PrivateKey:
			if handshakes[version5] != nil {
				return nil, errors.New("multiple ML-DSA keys provided")
			}
			handshakes[version5] = func() (*imux.Mux, error) { return muxv5.Accept(conn, ourKey) }
		default:
			return nil, fmt.Errorf("unsupported private key type %T", ourKey)
		}
	}
	if len(handshakes) == 0 {
		return nil, errors.New("no private keys provided")
	}

	// exchange versions
	var theirVersion [1]byte
	if _, err := io.ReadFull(conn, theirVersion[:]); err != nil {
		return nil, fmt.Errorf("could not read peer version: %w", err)
	}
	// select the highest version supported by both peers; if there isn't one,
	// tell the peer the lowest version we support
	var ourVersion uint8
	for v := range handshakes {
		if v <= theirVersion[0] {
			ourVersion = max(ourVersion, v)
		}
	}
	supported := ourVersion != 0
	if !supported {
		ourVersion = slices.Min(slices.Collect(maps.Keys(handshakes)))
	}
	if _, err := conn.Write([]byte{ourVersion}); err != nil {
		return nil, fmt.Errorf("could not write our version: %w", err)
	} else if theirVersion[0] == 0 {
		return nil, errors.New("peer sent invalid version")
	}
	if theirVersion[0] < 3 {
		return nil, errors.New("versions 1 and 2 are no longer supported")
	} else if !supported {
		return nil, fmt.Errorf("no key provided for peer version %d", theirVersion[0])
	}
	m, err := handshakes[ourVersion]()
	return &Mux{m: m}, err
}

var anonPrivkey = ed25519.NewKeyFromSeed(make([]byte, 32))
var anonPubkey = anonPrivkey.Public().(ed25519.PublicKey)

// DialAnonymous initiates a mux protocol handshake to a party without a
// pre-established identity. The counterparty must reciprocate the handshake with
// AcceptAnonymous.
func DialAnonymous(conn net.Conn) (*Mux, error) { return Dial(conn, anonPubkey) }

// AcceptAnonymous reciprocates a mux protocol handshake without a
// pre-established identity. The counterparty must initiate the handshake with
// DialAnonymous.
func AcceptAnonymous(conn net.Conn) (*Mux, error) { return Accept(conn, anonPrivkey) }

// A Stream is a duplex connection multiplexed over a net.Conn. It implements
// the net.Conn interface.
type Stream struct {
	s *imux.Stream
}

// LocalAddr returns the underlying connection's LocalAddr.
func (s *Stream) LocalAddr() net.Addr {
	return s.s.LocalAddr()
}

// RemoteAddr returns the underlying connection's RemoteAddr.
func (s *Stream) RemoteAddr() net.Addr {
	return s.s.RemoteAddr()
}

// SetDeadline sets the deadline for pending and future reads and writes.
// A zero value for t means reads and writes will not time out. It is
// equivalent to calling both SetReadDeadline and SetWriteDeadline.
func (s *Stream) SetDeadline(t time.Time) error {
	return s.s.SetDeadline(t)
}

// SetReadDeadline sets the deadline for pending and future reads.
// A zero value for t means reads will not time out.
func (s *Stream) SetReadDeadline(t time.Time) error {
	return s.s.SetReadDeadline(t)
}

// SetWriteDeadline sets the deadline for pending and future writes.
// A zero value for t means writes will not time out.
func (s *Stream) SetWriteDeadline(t time.Time) error {
	return s.s.SetWriteDeadline(t)
}

// Read reads data from the Stream.
func (s *Stream) Read(p []byte) (int, error) {
	return s.s.Read(p)
}

// Write writes data to the Stream.
func (s *Stream) Write(p []byte) (int, error) {
	return s.s.Write(p)
}

// Close closes the Stream. The underlying connection is not closed.
func (s *Stream) Close() error {
	return s.s.Close()
}
