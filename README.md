# Post-Quantum E2EE Messaging with Sealed Sender

Zero-knowledge Go/PostgreSQL WebSocket relay + Dart CLI client (`libsignal` v9.0.1) with hybrid **PQXDH (Curve25519 + Kyber)**, **Double Ratchet**, **Sealed Sender (`from_device = NULL`)**, **Ed25519 challenge-response auth**, and **durable JSON keystore persistence**.

## Quickstart
1. Server: `cd server && docker.exe compose up -d && CGO_ENABLED=0 go run .`
2. Client: `cd client && dart build cli --target=bin/client.dart -o build_out && ./build_out/bundle/bin/client alice +911111111111 ./alice.json`
