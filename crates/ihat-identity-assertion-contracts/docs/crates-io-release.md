# Crates.io distribution and release gates

The crate includes Rust sources, contract schemas, tests and synthetic fixtures,
documentation, license and notices. It does not include CI configuration or
operational stores. Use the published crates.io version and checksum; an
unpublished source checkout or local archive is not registry evidence.

## Verify before release

Run `cargo test --locked --all-targets` and `cargo test --locked --doc`.
Inspect `cargo package --locked --all-features --registry crates-io --list`,
then run `cargo package --locked --all-features --registry crates-io` to build
and compile the packaged crate from public registry dependencies.

## Publish through GitHub Actions

The [repository release procedure](https://github.com/hathq/ihat-identity-contracts/blob/main/docs/registry-release.md)
defines tag selection and the required default-branch checks. A version tag
must match the manifest version and point to a commit accepted on `main`.
The prepare job builds and binds an archive to the selected source and
records its SHA-256 without publication credentials.

Publication requires `REGISTRY_PUBLISH_ENABLED=true` and the verified
crates.io Trusted Publisher for `publish-cargo.yml` and the
`crates-io-public` environment. Keep tag and environment protections in
place. The publish job verifies the prepared archive and checks that a
rebuilt archive matches before obtaining short-lived credentials through
OIDC. After publishing, it verifies the official registry checksum.
Never reuse a published version or move its tag.

Update exact downstream pins only after the new version and checksum are
confirmed in crates.io. This procedure does not enable Python publication.
