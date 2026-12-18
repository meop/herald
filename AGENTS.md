# AGENTS.md

## After every code change

```sh
cargo build --release
cargo test
cargo fmt
dprint fmt
cargo clippy --all-targets -- -D warnings
```

## Trying it on a host

A test on a real host stops whatever else answers these queries there (Bonjour's `Bonjour Service`), lets `herald.exe`
in on 5353/udp with a temporary firewall rule, and puts both back afterwards. A one-shot query is any plain DNS query
sent to `224.0.0.251:5353` from a port other than 5353. `dig` drops the unicast reply, since it comes from the host's
address rather than the group's, so use a client that takes a reply from any address.

CI uses `ubuntu-latest`, `macos-latest` and `windows-latest` for the native x64/Apple Silicon jobs. Linux ARM64 uses
`ubuntu-26.04-arm`, and Windows ARM64 uses `windows-11-arm`, because these architectures have no standard floating
latest label. Linux releases remain statically linked against musl, so the runner does not establish a glibc runtime
requirement.

## Publishing

Releases follow the `git` skill: the version bump goes in the commit with the change, CI tags and publishes a version
that has no tag yet, a stable version from `main` and a pre-release version only from its `rc-<version>` branch.

CI's Validate job runs the tests on Linux, and a Target job on a runner of each target runs clippy and the tests.
Publish signs `SHA256SUMS`, creates a GPG-signed tag `v<version>` and publishes the archives to a public GitHub release.
