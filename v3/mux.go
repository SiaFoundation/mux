// Package mux implements version 3 of the SiaMux protocol, which uses X25519
// for key exchange and Ed25519 for authentication.
package mux

import (
	"crypto/ed25519"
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

// Dial initiates a mux protocol handshake on the provided conn.
func Dial(conn net.Conn, theirKey ed25519.PublicKey) (*Mux, error) {
	return mux.Dial(conn, mux.X25519, "", ed25519.SignatureSize, func(msg, sig []byte) bool {
		return ed25519.Verify(theirKey, msg, sig)
	})
}

// Accept reciprocates a mux protocol handshake on the provided conn.
func Accept(conn net.Conn, ourKey ed25519.PrivateKey) (*Mux, error) {
	return mux.Accept(conn, mux.X25519, "", ed25519.SignatureSize, func(msg []byte) ([]byte, error) {
		return ed25519.Sign(ourKey, msg), nil
	})
}

var anonPrivkey = ed25519.NewKeyFromSeed(make([]byte, 32))
var anonPubkey = anonPrivkey.Public().(ed25519.PublicKey)

// DialAnonymous initiates a mux protocol handshake to a party without a
// pre-established identity. The counterparty must reciprocate the handshake with
// AcceptAnonymous.
func DialAnonymous(conn net.Conn) (*Mux, error) {
	return Dial(conn, anonPubkey)
}

// AcceptAnonymous reciprocates a mux protocol handshake without a
// pre-established identity. The counterparty must initiate the handshake with
// DialAnonymous.
func AcceptAnonymous(conn net.Conn, theirVersion uint8) (*Mux, error) {
	return Accept(conn, anonPrivkey)
}
