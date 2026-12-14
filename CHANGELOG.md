## 1.6.0 (2026-12-14)

### Features

- Drop support for covert streams.

### Fixes

#### Bound pending stream accepts and validate incoming frames

`AcceptStream` now returns peer-initiated streams in opening-frame order without scanning the stream map. If the peer opens another stream while 1,024 streams are waiting for acceptance, the mux closes with `ErrAcceptBacklog`.

The mux also rejects oversized regular frames and peer-initiated streams that use IDs reserved for the local endpoint.

## 1.5.5 (2026-12-08)

### Fixes

- Fix concurrent first Writes on a dialed Stream both setting flagFirst
- Fix data race on the write deadline in Stream.Write

#### Allow Stream deadlines to unblock pending Read and Write calls

SetDeadline, SetReadDeadline and SetWriteDeadline now apply to pending Read and Write calls as well as future ones, as the net.Conn interface requires.

#### Fix ErrUnknownStream for frames delayed past a stream close

Frames for a recently closed Stream are now discarded however late they arrive, instead of closing the Mux after a minute.

#### Fix Stream.Close blocking when writeBuf is full

Close appends the flagLast frame without waiting for buffer space, so it is sent after any frames already buffered for the Stream. Close no longer returns os.ErrDeadlineExceeded. If 2^16 flagLast frames are already waiting beyond the usual buffer size, because the peer has stopped reading, Close instead closes the Mux and returns the new ErrWriteBacklog.

#### Include frame details in ErrUnknownStream

ErrUnknownStream is now wrapped with the frame's ID, length, flags, and whether it was covert, so it must be compared with errors.Is.

#### Keep the peer's error in Stream.Close if the peer closed the Stream first

Close returns nil and sends no flagLast frame. Previously, an error sent by the peer was replaced with ErrClosedStream.

## 1.5.3 (2026-07-17)

### Fixes

- Fix Stream.Write not getting unblocked by Stream.Close if writeBuf is full.
- Short-circuits readLoop if an error occurs before Stream creation

## 1.5.2 (2026-06-09)

### Fixes

- Fix NDFs
- Prevent Stream.Write from sending a frame on an already closed Stream.

## 1.5.1 (2026-05-13)

### Fixes

- Fix Close failing after write deadline is reached.
- Fix goroutine leak in readLoop.
- Update Go version to v1.26.0.

#### Fix Close hanging indefinitely when conn.Write is blocked due to TCP backpressure

Close no longer attempts to flush the write buffer and closes the underlying connection immediately.
