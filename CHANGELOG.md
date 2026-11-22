# Changelog

All notable changes to CetusPQC are documented here.

## [0.1.1] — 2026-11-22

### Fixed
- **F-2: memory leak in CA lifecycle** — `cetus_ca_free_cert` path was leaking
  `CRYPTO_malloc` allocations when freeing CA certificate objects. Complete
  leak-free implementation verified (commit `ff48ca2`).

### Verified
- Fuzzing v2: 6.79M executions, 0 crashes (rss 8192, fork=4)
- Wireshark on-wire capture: X25519MLKEM768 hybrid TLS handshake verified
  (group code 0x11ec, 1216B KEM / 1120B sig payloads)
- Test suite: 7/7 PASS (FFI crate)

## [0.1.0-experimental] — 2026-09-01

### Added
- Modular PQC core in C: KEM (X25519+ML-KEM hybrid), Signatures (ML-DSA+ECDSA),
  key rotation, hybrid CA (draft), TLS hooks
- Rust FFI: `cetuspqccore-sys` (raw bindings) + `cetuspqccore` (safe wrapper)
- C test suite: CA lifecycle lifecycle tests
