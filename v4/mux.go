// Package mux implements version 4 of the SiaMux protocol, which uses
// X-Wing (X25519 + ML-KEM-768) for key exchange and Ed25519 for
// authentication.
package mux

import (
	"crypto/ed25519"
	"errors"
	"net"

	"go.sia.tech/mux/internal/mux"
)

// A Mux multiplexes multiple duplex Streams onto a single net.Conn.
type Mux = mux.Mux

// A Stream is a duplex connection multiplexed over a net.Conn. It implements
// the net.Conn interface.
type Stream = mux.Stream

// Errors relating to stream or mux shutdown.
var (
	ErrClosedConn       = mux.ErrClosedConn
	ErrClosedStream     = mux.ErrClosedStream
	ErrPeerClosedStream = mux.ErrPeerClosedStream
	ErrPeerClosedConn   = mux.ErrPeerClosedConn
	ErrStreamFlood      = mux.ErrStreamFlood
	ErrUnknownStream    = mux.ErrUnknownStream
	ErrInactiveConn     = mux.ErrInactiveConn
	ErrWriteBacklog     = mux.ErrWriteBacklog
	ErrAcceptBacklog    = mux.ErrAcceptBacklog
)

// context is the context string used for signatures and key derivation.
const context = "SiaMux v4"

// signedMessage prefixes msg with the context string. Ed25519 has no widely
// supported equivalent of the context parameter of ML-DSA.
func signedMessage(msg []byte) []byte {
	return append([]byte(context), msg...)
}

// Dial initiates a mux protocol handshake on the provided conn.
func Dial(conn net.Conn, theirKey ed25519.PublicKey) (*Mux, error) {
	if len(theirKey) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 public key length")
	}
	return mux.Dial(conn, mux.XWing, context, ed25519.SignatureSize, func(msg, sig []byte) bool {
		return ed25519.Verify(theirKey, signedMessage(msg), sig)
	})
}

// Accept reciprocates a mux protocol handshake on the provided conn.
func Accept(conn net.Conn, ourKey ed25519.PrivateKey) (*Mux, error) {
	if len(ourKey) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid Ed25519 private key length")
	}
	return mux.Accept(conn, mux.XWing, context, ed25519.SignatureSize, func(msg []byte) ([]byte, error) {
		return ed25519.Sign(ourKey, signedMessage(msg)), nil
	})
}
