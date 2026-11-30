---
default: patch
---

# Fix ErrUnknownStream for frames delayed past a stream close

Frames for a closed Stream are now discarded even if readLoop was blocked for more than a minute before reading them, or if the peer keeps sending them for more than a minute because it has not yet read the close. The peer's own flagLast frame is discarded however late it arrives. Frames that peers running older versions of this package send after their flagLast frame are also discarded.
