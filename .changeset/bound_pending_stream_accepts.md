---
default: patch
---

# Bound pending stream accepts and validate incoming frames

`AcceptStream` now returns peer-initiated streams in opening-frame order without scanning the stream map. If the peer opens another stream while 1,024 streams are waiting for acceptance, the mux closes with `ErrAcceptBacklog`.

The mux also rejects oversized regular frames and peer-initiated streams that use IDs reserved for the local endpoint.
