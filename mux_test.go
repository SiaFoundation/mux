package mux

import (
	"crypto"
	"crypto/ed25519"
	"io"
	"net"
	"testing"

	"filippo.io/mldsa"
	muxv3 "go.sia.tech/mux/v3"
	muxv4 "go.sia.tech/mux/v4"
)

func TestVersions(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	serverKeys := []crypto.PrivateKey{edKey, mldsaKey}

	// handshake performs a handshake and echoes a message over a stream
	handshake := func(theirKey crypto.PublicKey, ourKeys ...crypto.PrivateKey) error {
		dialConn, acceptConn := net.Pipe()
		defer dialConn.Close()
		defer acceptConn.Close()
		errCh := make(chan error, 1)
		go func() {
			errCh <- func() error {
				m, err := Accept(acceptConn, ourKeys...)
				if err != nil {
					acceptConn.Close()
					return err
				}
				defer m.Close()
				s, err := m.AcceptStream()
				if err != nil {
					return err
				}
				defer s.Close()
				buf := make([]byte, 12)
				if _, err := io.ReadFull(s, buf); err != nil {
					return err
				} else if _, err := s.Write(buf); err != nil {
					return err
				}
				io.Copy(io.Discard, s) // wait for the dialer to close
				return nil
			}()
		}()
		err := func() error {
			m, err := Dial(dialConn, theirKey)
			if err != nil {
				dialConn.Close()
				return err
			}
			defer m.Close()
			s := m.DialStream()
			defer s.Close()
			buf := []byte("hello, world")
			if _, err := s.Write(buf); err != nil {
				return err
			} else if _, err := io.ReadFull(s, buf); err != nil {
				return err
			} else if string(buf) != "hello, world" {
				t.Fatalf("unexpected echo %q", buf)
			}
			return s.Close()
		}()
		if acceptErr := <-errCh; err == nil {
			err = acceptErr
		}
		return err
	}

	pubkeys := map[string]crypto.PublicKey{
		"ed25519": edKey.Public(),
		"[]byte":  []byte(edKey.Public().(ed25519.PublicKey)),
		"mldsa":   mldsaKey.PublicKey(),
	}
	for name, pubkey := range pubkeys {
		t.Run(name, func(t *testing.T) {
			if err := handshake(pubkey, serverKeys...); err != nil {
				t.Fatal(err)
			}
		})
	}

	t.Run("[]byte private key", func(t *testing.T) {
		if err := handshake(edKey.Public(), []byte(edKey)); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("wrong key", func(t *testing.T) {
		otherKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
		if err != nil {
			t.Fatal(err)
		} else if err := handshake(otherKey.PublicKey(), serverKeys...); err == nil {
			t.Fatal("expected handshake to fail")
		}
	})
	t.Run("unsupported version", func(t *testing.T) {
		if err := handshake(mldsaKey.PublicKey(), edKey); err == nil {
			t.Fatal("expected handshake to fail")
		}
	})
}

// TestNegotiation checks that Ed25519 peers use version 4 when both support it,
// and version 3 when the other peer predates version 4.
func TestNegotiation(t *testing.T) {
	_, privkey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	pubkey := privkey.Public().(ed25519.PublicKey)

	// exchange writes ours and returns the peer's version
	exchange := func(conn net.Conn, ours uint8, writeFirst bool) (theirs [1]byte) {
		if writeFirst {
			conn.Write([]byte{ours})
		}
		io.ReadFull(conn, theirs[:])
		if !writeFirst {
			conn.Write([]byte{ours})
		}
		return
	}

	tests := []struct {
		name         string
		dial, accept func(conn net.Conn) (io.Closer, error)
	}{
		{
			name: "both new",
			dial: func(conn net.Conn) (io.Closer, error) { return Dial(conn, pubkey) },
			accept: func(conn net.Conn) (io.Closer, error) {
				if v := exchange(conn, 4, false); v[0] != 4 {
					t.Errorf("expected dialer to send version 4, got %d", v[0])
				}
				return muxv4.Accept(conn, privkey)
			},
		},
		{
			name: "old accepter",
			dial: func(conn net.Conn) (io.Closer, error) { return Dial(conn, pubkey) },
			accept: func(conn net.Conn) (io.Closer, error) {
				exchange(conn, 3, false)
				return muxv3.Accept(conn, privkey)
			},
		},
		{
			name: "old dialer",
			dial: func(conn net.Conn) (io.Closer, error) {
				if v := exchange(conn, 3, true); v[0] != 3 {
					t.Errorf("expected accepter to select version 3, got %d", v[0])
				}
				return muxv3.Dial(conn, pubkey)
			},
			accept: func(conn net.Conn) (io.Closer, error) { return Accept(conn, privkey) },
		},
		{
			name: "future dialer",
			dial: func(conn net.Conn) (io.Closer, error) {
				if v := exchange(conn, 100, true); v[0] != 4 {
					t.Errorf("expected accepter to select version 4, got %d", v[0])
				}
				return muxv4.Dial(conn, pubkey)
			},
			accept: func(conn net.Conn) (io.Closer, error) { return Accept(conn, privkey) },
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dialConn, acceptConn := net.Pipe()
			defer dialConn.Close()
			defer acceptConn.Close()
			errCh := make(chan error, 1)
			go func() {
				m, err := tt.accept(acceptConn)
				if err != nil {
					acceptConn.Close()
				} else {
					defer m.Close()
				}
				errCh <- err
			}()
			m, err := tt.dial(dialConn)
			if err != nil {
				dialConn.Close()
			} else {
				defer m.Close()
			}
			if acceptErr := <-errCh; err != nil || acceptErr != nil {
				t.Fatal(err, acceptErr)
			}
		})
	}
}
