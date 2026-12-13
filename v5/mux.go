// Package mux implements version 5 of the SiaMux protocol, which uses
// X-Wing (X25519 + ML-KEM-768) for key exchange and ML-DSA-44 for
// authentication.
package mux

import (
	"errors"
	"net"

	"filippo.io/mldsa"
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
const context = "SiaMux v5"

// Dial initiates a mux protocol handshake on the provided conn. theirKey must
// be an ML-DSA-44 key.
func Dial(conn net.Conn, theirKey *mldsa.PublicKey) (*Mux, error) {
	if theirKey == nil || theirKey.Parameters() != mldsa.MLDSA44() {
		return nil, errors.New("public key must be an ML-DSA-44 key")
	}
	return mux.Dial(conn, mux.XWing, context, mldsa.MLDSA44SignatureSize, func(msg, sig []byte) bool {
		return mldsa.Verify(theirKey, msg, sig, &mldsa.Options{Context: context}) == nil
	})
}

// Accept reciprocates a mux protocol handshake on the provided conn. ourKey
// must be an ML-DSA-44 key.
func Accept(conn net.Conn, ourKey *mldsa.PrivateKey) (*Mux, error) {
	if ourKey == nil || ourKey.PublicKey().Parameters() != mldsa.MLDSA44() {
		return nil, errors.New("private key must be an ML-DSA-44 key")
	}
	return mux.Accept(conn, mux.XWing, context, mldsa.MLDSA44SignatureSize, func(msg []byte) ([]byte, error) {
		return ourKey.Sign(nil, msg, &mldsa.Options{Context: context})
	})
}
