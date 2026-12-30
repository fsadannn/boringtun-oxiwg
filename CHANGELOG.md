# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0-oxiwg.4]

### Added
- random delay of 0-333 ms before each handshake retry, as the whitepaper (6.1), Linux and
  wireguard-go do (upstream PR #509)

### Fixed
- persistent keepalive keeps trying after a peer didn't answer for REKEY_ATTEMPT_TIME (90 s): it
  starts a new round of handshake attempts when next due, like Linux. Before, the tunnel stayed
  silent until there was a packet to send
- handshake timestamps use the same offset as Linux, WireGuardNT and wireguard-go (10 s, not 37).
  Switching from this implementation to one of those with the same key left the tunnel without
  traffic for up to 27 s: the server took the new handshake for a replay

## [0.8.0-oxiwg.3]

### Security
- x25519-dalek 3 / curve25519-dalek 5 (fixes RUSTSEC-2026-0620 in curve25519-dalek 4's AVX-512
  backend; x25519 itself was not affected)

### Added
- parallel encryption: `Tunn::sending_session` / `Tunn::receiving_session` hand out
  `Arc<noise::Session>`; `Session::seal` and `Session::open` take `&self` and can run on many
  threads; `Tunn::note_sent` / `Tunn::note_received` update timers and byte counters once per
  batch. A handed-out session refuses to work after REJECT_AFTER_TIME
- `Tunn::set_mtu`: once the MTU is known, outgoing packets are padded with zeros to a multiple of
  16 bytes without going over it (whitepaper 5.4.6, like Linux and wireguard-go). Off by default
- `Tunn::set_preshared_key`: change the PSK without dropping sessions; the next handshake uses
  it, an initiation in flight finishes with the old one, the old key is wiped (upstream PR #505)
- `Tunn::time_since_last_received`: time since the last authenticated packet from the peer
  (upstream PR #392)
- `Debug` for `Tunn` and `Handshake` without key material; `NoiseParams` no longer prints the
  PSK (upstream PR #505)

### Changed
- this repository's builds use curve25519-dalek's `fiat` backend (`.cargo/config.toml`)
- `rand_core` replaced by `getrandom` 0.4 for the system RNG; secrets use x25519-dalek's
  `random()`. The re-exported `x25519` types are now x25519-dalek 3's
- regression test for upstream issue #495 (one-way deaf sessions after a handshake); not
  reproduced, see FORK.md

## [0.8.0-oxiwg.2]

### Security
- reject identity and small-order peer ephemeral public keys (upstream PR #503, issue #502)
- enforce REJECT_AFTER_MESSAGES (2^64 - 2^13 - 1) on send and receive, and start a new handshake
  after REKEY_AFTER_MESSAGES (2^60) packets (upstream PR #478, issue #64)
- constant-time comparisons with `subtle` instead of ring's deprecated helper (upstream PR #479)
- round the handshake timestamp down to 2^24 ns, like Linux and wireguard-go (upstream issue #53)

### Fixed
- send the first persistent keepalive without waiting a full interval (upstream PR #506, issue #493)

### Added
- `WireGuardError::InvalidPublicKey`

## [0.8.0-oxiwg.1] - fork of cloudflare/boringtun

### Removed
- `boringtun-cli`, the `device`, `ffi-bindings` and `jni-bindings` features and their code
- `staticlib` and `cdylib` crate types
- dependencies used only by the removed code

### Changed
- edition 2021; not published to crates.io (`publish = false`)

## [0.7.1] - 2026-05-01

### Security
- use a 64-bit nonce counter on 32-bit platforms to avoid the possibility of nonce re-use with large REKEY_AFTER_TIME
- CLI only: remove vulnerable dependency: `atty`

### Fixed
- use portable-atomic to support targets without native 64-bit atomics

## [0.7.0] - 2026-01-09

### Changes

- Breaking: make `noise::Tunn::new` infallible
- Upgrade vulnerable dependencies: ring, x25519-dalek
- Fix a compilation error on freebsd
- Fix incorrect socket type in `device::Peer::connect_endpoint`