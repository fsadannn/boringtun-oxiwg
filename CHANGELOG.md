# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0-oxiwg.6]

Nothing changes on the network.

### Added
- `Tunn::authentic_messages`: counts what only the peer could have sent, so the owner of the socket
  knows when a message may change the peer's endpoint
- `Tunn::unanswered_since`: when the first handshake initiation without an answer was sent. Time
  asleep doesn't count as waiting
- public constants for what users of the crate had to copy: `DATA_OVERHEAD_SZ`, `MAX_PADDING`,
  `HANDSHAKE_INIT_SZ`, `COOKIE_REPLY_SZ`, `REJECT_AFTER_TIME` and `REPLAY_WINDOW`

## [0.8.0-oxiwg.5]

### Security
- identifiers of handshakes and sessions are random, as the whitepaper says (5.4.2). They were the
  peer number and a counter, which made it easier to follow a device from one network to another

### Added
- `IndexTable` and `Tunn::with_index_table`: tells which tunnel an incoming identifier belongs to

### Changed
- **breaking:** an identifier no longer carries the peer number (`receiver_idx >> 8`). With several
  tunnels on a socket, share an `IndexTable` among them and use `IndexTable::peer`. The code still
  compiles without this change, but packets don't find their tunnel
- `Handshake::receive_handshake_initialization` has upstream's signature again
- the persistent keepalive counts from the last packet sent, so there are none while sending

### Fixed
- one packet sent after a quiet period could start a handshake that wasn't needed, if its answer took
  longer than the next timer call; one received could be answered with a keepalive at once instead of
  after 10 s
- an idle tunnel renewed its session once more for data sent long before
- an idle tunnel with a persistent keepalive was without a session about 10% of the time: the initiator
  now renews it with the first keepalive due after 120 s
- packets waiting for a handshake: when the queue is full the oldest is dropped, not the newest
- after the current session expired, one that the peer had not confirmed could be used to send

## [0.8.0-oxiwg.4]

### Security
Found in a review of the whole fork with tests, fuzzing, Miri and ThreadSanitizer. None of them
exposes keys or traffic with a normal configuration.
- a peer configured with a small-order public key (such as all zeros) is refused; anyone could log
  in as that peer, unless it had a preshared key
- a `RateLimiter` shared by several tunnels resets by itself every second. If its owner never called
  `reset_count`, after `limit` handshake messages it asked for cookies forever
- cookie replies, which anyone who sees a handshake can forge, no longer count as hearing from the
  peer, and only one is accepted per message sent
- a handshake flood can no longer make a waiting packet's handshake go to the attacker's address
- inner IPv4 packets whose length field is shorter than the header are rejected
- `REJECT_AFTER_TIME` is checked on every packet, not only when `update_timers` runs
- the preshared key and the handshake's chaining key are wiped from memory when dropped; the crate
  now forbids `unsafe` code
- the nonce counter stays at its limit instead of moving on towards 2^64 (not reachable in practice)

### Added
- `Tunn::handle_verified_packet` is public, to check a packet with `RateLimiter::verify_packet`
  before spending a Diffie-Hellman on finding out which peer sent it
- fuzz targets in `fuzz/`
- random delay of 0-333 ms before each handshake retry, as the whitepaper (6.1) and
  wireguard-go do (upstream PR #509)

### Fixed
- a handshake started long after the last `update_timers` call (a phone waking up) was given up on
  at once and its packet lost; sessions accepted then were dropped at once too
- a handshake response that arrives more than 15 s after its initiation is refused: the peer's
  session is about to expire, or already has
- two sides starting a handshake at the same time discarded each other's, and could keep doing it
- a session the peer has not confirmed yet no longer replaces the one in use
- `note_received` for a session that expired meanwhile no longer stops the current one
- creating a tunnel with the clock set before 1970 no longer panics
- persistent keepalive keeps trying after a peer didn't answer for REKEY_ATTEMPT_TIME (90 s): it
  starts a new round of handshake attempts when next due. Before, the tunnel stayed
  silent until there was a packet to send
- handshake timestamps use the same offset as the other implementations (10 s, not 37).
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
  16 bytes without going over it (whitepaper 5.4.6, like wireguard-go). Off by default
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
- round the handshake timestamp down to 2^24 ns, like wireguard-go (upstream issue #53)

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