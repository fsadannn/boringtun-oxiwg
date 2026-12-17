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
- Added an OSV-Scanner workflow (official image `ghcr.io/google/osv-scanner`, pinned) that runs
  on pushes to `master`, on pull requests and weekly. Accepted advisories live in
  `osv-scanner.toml`, like in OxiWG.
- Added a Gitleaks workflow (official image `ghcr.io/gitleaks/gitleaks`, pinned) over the whole
  history, on pushes to `master` and pull requests. `.gitleaks.toml` allowlists the RFC 7539 test
  vectors in an old upstream file.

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
| — | — | — |
