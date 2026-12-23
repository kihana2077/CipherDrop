<h1 align="center"><img src="qml/icons/shield_lock.svg" width="32" height="32" alt=""> CipherDrop</h1>

<p align="center"><strong>Lightweight peer-to-peer file transfer with end-to-end hybrid encryption.</strong></p>
<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

[Rust v0.5 for Windows](rust/README.md) supports resumable transfers and optional trusted devices. Turn off resume and use temporary mode to transfer files with the Python version below.

## Features

- **Zero setup** — Discover devices on your LAN via multicast, compare a six-digit pairing code, and send files directly. No account or central server required.
- **End-to-end encryption** — Protects both filenames and file contents with AES-256-GCM or ChaCha20-Poly1305 and per-transfer RSA-2048-OAEP key wrapping.
- **MITM-resistant pairing** — Establishes temporary trust sessions through X25519 key exchange with a SHA-256 commit-reveal step and optional offline public-key pinning.
- **Chunked streaming** — Streams large files in 1 MiB AEAD chunks with index-bound nonces, AAD verification, and atomic temporary-file saving.
- **Replay & duplicate defense** — Authenticates requests with RSA-PSS signatures, bounded timestamps, and SQLite idempotent deduplication.
- **Local-first & cross-platform** — Optional PKCS#8 passphrase-encrypted private keys stored locally; available for macOS and Windows with desktop GUI and CLI.

## Tech Stack

| Component | Technology |
| --- | --- |
| Core | Python 3.12 |
| Encryption | AES-256-GCM, ChaCha20-Poly1305, RSA-2048 (OAEP / PSS), X25519, HKDF-SHA256 |
| Networking | HTTP/1.1 Binary Streaming, TCP Pairing, RFC 2365 IPv4 Multicast |
| Storage | SQLite, PKCS#8 PEM |
| Interface | Qt 6 Quick / QML (PySide6 Material Design 3), CLI |
