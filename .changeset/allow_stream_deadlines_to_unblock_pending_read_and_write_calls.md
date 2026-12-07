---
default: patch
---

# Allow Stream deadlines to unblock pending Read and Write calls

SetDeadline, SetReadDeadline and SetWriteDeadline now apply to pending Read and Write calls as well as future ones, as the net.Conn interface requires.
