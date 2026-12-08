---
default: patch
---

# Fix ErrUnknownStream for frames delayed past a stream close

Frames for a recently closed Stream are now discarded however late they arrive, instead of closing the Mux after a minute.
