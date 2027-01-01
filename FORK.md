# Fork notes

Fork of [cloudflare/boringtun](https://github.com/cloudflare/boringtun), branched from upstream
`master` at `6dcc889` ("Add support for NetBSD (#386)", 2026-06-15; after release 0.7.1).

## Removed

| What | Why |
| --- | --- |
| `boringtun-cli` | OxiWG has its own service and CLI. |
| `boringtun/src/device` (feature `device`) | OxiWG has its own engine, TUN/TAP and socket code. |
| `boringtun/src/ffi`, `jni.rs`, `wireguard_ffi.h`, `serialization.rs` (features `ffi-bindings`, `jni-bindings`) | Rust-only consumer. |
| `staticlib` / `cdylib` crate types | Only the `rlib` is needed; the others cost build and link time. |
| Dependencies only those parts used: `base64`, `hex`, `untrusted`, `libc`, `ip_network`, `ip_network_table`, `socket2`, `thiserror`, `jni`, `tracing-subscriber` (now dev-only), nix `user` feature | Smaller dependency tree to audit. |
| `.cargo/config.toml` (`sudo -E` runner), Semgrep workflow, Dependabot | Only needed by the device tests, or Cloudflare's own tooling. Semgrep stays out until its Rust support improves (few rules, no cross-function data flow). |

## Changed

- Edition 2021, `publish = false`, version `0.8.0-oxiwg.N`. Releases are git tags `v<version>`.
- The "Checks" workflow runs only when started by hand.
- `.cargo/config.toml` builds curve25519-dalek with its formally verified `fiat` backend
  (`--cfg curve25519_dalek_backend="fiat"`), the one OxiWG ships, so tests and benchmarks here
  use it too. It is a compiler flag, not a Cargo feature: a library cannot turn it on for its
  users, so OxiWG sets it itself. About 12% slower per X25519 operation (≈48 µs instead of
  ≈42 µs on x86-64), a few tens of µs per handshake.
- Added an OSV-Scanner workflow (official image `ghcr.io/google/osv-scanner`, pinned) that runs
  on pushes to `master`, on pull requests and weekly. Accepted advisories live in
  `osv-scanner.toml`, like in OxiWG.
- Added a Gitleaks workflow (official image `ghcr.io/gitleaks/gitleaks`, pinned) over the whole
  history, on pushes to `master` and pull requests. `.gitleaks.toml` allowlists the RFC 7539 test
  vectors in an old upstream file.

## Added

- `noise/parallel.rs`: an API to encrypt and decrypt data packets on many threads (sessions are
  `Arc<Session>` with `seal`/`open` on `&self`; timers are fed once per batch with
  `note_sent`/`note_received`). Handshakes and timers still go through `Tunn`.
- Padding of data packets to 16 bytes, capped by the MTU given to `Tunn::set_mtu` (upstream
  left it as a TODO).
- `noise/index_table.rs`: random identifiers, and the table that says which tunnel each belongs to.
- `noise/status.rs`: whether a message really came from the peer, and since when it owes an answer.
- `noise/security_tests.rs`: one test per problem found in the security review of 2026-12-30.
- `fuzz/`: two `cargo-fuzz` targets, in a workspace of their own. `tunnel` runs two tunnels over a
  hostile network and checks that nothing is accepted twice, altered or forged, and that they
  recover; `raw_packet` feeds arbitrary bytes to a busy tunnel.

## Checking for bugs

```sh
cargo +nightly fuzz run --fuzz-dir fuzz tunnel -- -max_total_time=600
cargo +nightly fuzz run --fuzz-dir fuzz raw_packet -- -max_total_time=600
# Only the parts without ring, whose assembly Miri can't run
MIRIFLAGS=-Zmiri-disable-isolation cargo +nightly miri test -p boringtun --lib \
  --features mock-instant -- replay_ padding_ many_threads_get
```

Known limit: the session keys inside `ring` are not wiped from memory when a session ends (`ring`
has no way to do it).

## Rules for following upstream

1. Never move or reformat files under `boringtun/src/noise/`, so upstream patches still apply.
2. Remote `upstream` = `https://github.com/cloudflare/boringtun.git`. Merge `upstream/master` on a
   separate branch; a conflict on a file deleted here is resolved by keeping it deleted.
3. A change taken from an upstream pull request is its own commit and names it, e.g.
   `noise: reject small-order ephemeral keys (upstream #503)`. Pull request heads can be fetched
   with `git fetch upstream pull/503/head`.
4. List every upstream pull request taken, and every API change, in the table below and in
   `CHANGELOG.md`.

## Upstream pull requests taken

| Upstream | What | Version |
| --- | --- | --- |
| PR #479 | Constant-time MAC and key comparisons with `subtle` (ring's helper is deprecated) | 0.8.0-oxiwg.2 |
| PR #503 (issue #502) | Reject identity and small-order peer ephemeral keys (non-contributory DH) | 0.8.0-oxiwg.2 |
| PR #478 (issue #64) | Enforce REJECT_AFTER_MESSAGES; here with the spec value 2^64 - 2^13 - 1 and REKEY_AFTER_MESSAGES added | 0.8.0-oxiwg.2 |
| PR #506 (issue #493) | First persistent keepalive without waiting a full interval | 0.8.0-oxiwg.2 |
| issue #53 (own fix) | Handshake timestamp rounded down to 2^24 ns | 0.8.0-oxiwg.2 |
| PR #392 | `Tunn::time_since_last_received` | 0.8.0-oxiwg.3 |
| PR #505 | `Tunn::set_preshared_key` (PSK rotation without dropping sessions); PSK redacted in `Debug`. Tests sleep past the 2^24 ns timestamp rounding | 0.8.0-oxiwg.3 |
| PR #509 | Random 0-333 ms delay before each handshake retry | 0.8.0-oxiwg.4 |
| own fix (not reported upstream) | Persistent keepalive starts a new handshake after REKEY_ATTEMPT_TIME without an answer, instead of going silent | 0.8.0-oxiwg.4 |
| own fix (not reported upstream) | Handshake timestamps offset by 10 s like every other implementation, not 37 | 0.8.0-oxiwg.4 |
| own fixes (not reported upstream) | Security review of 2026-12-30, see `CHANGELOG.md` | 0.8.0-oxiwg.4 |
| PR #454 (closed there) | `Tunn::handle_verified_packet` is public | 0.8.0-oxiwg.4 |
| own changes (not reported upstream) | Handshake and keepalive waits start at the packet that causes them; keepalives renew an old session; a full queue drops the oldest packet; random identifiers with `IndexTable` | 0.8.0-oxiwg.5 |
| own additions (not reported upstream) | `Tunn::authentic_messages`, `Tunn::unanswered_since`, public protocol constants | 0.8.0-oxiwg.6 |

## Upstream issues looked at

| Upstream | Finding |
| --- | --- |
| issue #495 (0.7.1 one-way deaf sessions ~15-30 s after a handshake, 0.6.0 fine) | Not reproduced. Between 0.6.0 and 0.7.1 `noise/` only changed in signatures (`Tunn::new` infallible) and the nonce counter type (`AtomicUsize` to `AtomicU64`); timer and session logic is identical. The rest is dependency bumps (ring 0.17, x25519-dalek 2, nix 0.31). The test `no_one_way_deaf_windows_across_rekeys` runs the reported pattern (keepalive 25 s, timers every 250 ms, steady traffic) for 10 minutes of mocked time over 5 handshakes with no loss and no quiet tick. Likely server- or integration-side; revisit if upstream finds a cause. |
