package mux

import (
	"bytes"
	"errors"
	"io"
	"testing"
)

func TestNextFramePayloadBuffer(t *testing.T) {
	settings := defaultConnSettings
	for _, tt := range []struct {
		name        string
		payloadSize int
		bufSize     int
		wantErr     bool
		shortBuffer bool
	}{
		{"full payload", settings.maxPayloadSize(), settings.maxPayloadSize(), false, false},
		{"over packet limit", settings.maxPayloadSize() + 1, settings.maxPayloadSize() + 1, true, false},
		{"short destination for payload", frameHeaderSize + 1, frameHeaderSize, true, true},
		{"short destination for header", 0, frameHeaderSize - 1, true, true},
		{"empty payload", 0, frameHeaderSize, false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			payload := bytes.Repeat([]byte{1}, tt.payloadSize)
			pr := packetReader{
				packetSize: settings.PacketSize,
				decrypted:  encodeFrame(idLowestStream, flagFirst, payload...),
			}
			_, got, covert, err := pr.nextFrame(make([]byte, tt.bufSize))
			if tt.wantErr {
				if err == nil || errors.Is(err, io.ErrShortBuffer) != tt.shortBuffer {
					t.Fatalf("unexpected size error: %v", err)
				}
			} else if err != nil || covert || !bytes.Equal(got, payload) {
				t.Fatalf("unexpected frame: length=%d, covert=%v, err=%v", len(got), covert, err)
			}
		})
	}
}
