# boringtun-oxiwg

The WireGuard<sup>®</sup> protocol core of [BoringTun](https://github.com/cloudflare/boringtun)
(noise handshake, sessions, timers, rate limiter), trimmed for
[OxiWG](https://github.com/fsadannn/OxiWG).

This is a fork. It keeps only the `boringtun` library's protocol core: no TUN device, no
`boringtun-cli`, no C/JNI bindings. The crate is still called `boringtun`, so code written
against upstream's `noise` API keeps working. See [FORK.md](FORK.md) for what changed and how
the fork follows upstream.

## Using it

```toml
[dependencies]
boringtun = { git = "https://github.com/fsadannn/boringtun-oxiwg", tag = "v0.8.0-oxiwg.2" }
```

The crate is not published to crates.io.

## Checks

There is no automatic CI. Before pushing, run:

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features
cargo test
cargo test --features mock-instant
```

The "Checks" workflow runs the same on Linux, macOS and Windows when started by hand.
"Vulnerabilities (OSV-Scanner)" checks `Cargo.lock` against osv.dev automatically (pushes to
`master`, pull requests, and every Monday); accepted
advisories, each with its reason, live in `osv-scanner.toml`.
"Secrets (Gitleaks)" scans the whole git history for committed secrets on pushes to `master`
and pull requests; allowlisted false positives live in `.gitleaks.toml`.

## Releasing

1. Bump `version` in `boringtun/Cargo.toml` and add a `## [<version>]` section to `CHANGELOG.md`.
2. After the merge, run the "Release" workflow (Actions tab) on the merge commit. It creates the
   tag `v<version>` and a GitHub release with that CHANGELOG section as notes.

## License

BSD 3-Clause, like upstream. See [LICENSE.md](LICENSE.md); the Cloudflare copyright notice
must stay with every copy.

---
<sub>WireGuard is a registered trademark of Jason A. Donenfeld. BoringTun is a project of
Cloudflare, Inc. Neither Jason A. Donenfeld nor Cloudflare sponsors or endorses this fork.</sub>
