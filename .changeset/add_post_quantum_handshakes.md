---
default: minor
---

# Add post-quantum handshakes

Added two new protocol versions that replace X25519 with X-Wing (a hybrid of X25519 and ML-KEM-768) for key exchange. Version 4 continues to authenticate the accepting peer with Ed25519, while version 5 uses ML-DSA-44. They are available via the new `v4` and `v5` packages, and via `mux.Dial` and `mux.Accept`, which now select the protocol version based on the type of key provided.

Existing callers that use Ed25519 keys (or anonymous handshakes) will automatically use version 4 if their peer supports it, and version 3 otherwise. `mux.Accept` also accepts multiple keys, allowing a single listener to serve both Ed25519 and ML-DSA peers.

The implementation shared by all versions now lives in an internal package; the `v3` package's API is unchanged.
