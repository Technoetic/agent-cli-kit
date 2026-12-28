# Releasing CLI Kit

Version changes are reviewed in a pull request and require the repository owner's approval to publish. Keep `package.json` and the three host manifests synchronized, and write version-specific notes at `docs/releases/vX.Y.Z.md`. The notes must describe changes, migration boundaries, and what was actually measured.

The **Verify CLI Kit** workflow runs the test manifest and parity checks on the PR and main. Its successful **main push** triggers **Publish CLI Kit** for the same verified commit. The publisher refuses stale commits, builds the Git archive twice, checks SHA-256 and signs build provenance. Only the repository-owned workflow token creates the tag, uploads and checks draft assets, and publishes. A public release is not overwritten. No personal token or device authorization is needed. If a release fails, inspect the workflow and re-run the failed job after resolving the actual blocker; do not skip the tests or signature checks.

The ZIP is the exact Git tree of the tagged source. Set the timezone to UTC to match the ZIP timestamps on the release runner. Rebuild from a clean detached checkout of the annotated tag with:

```sh
TZ=UTC0 node scripts/build-release.mjs /path/to/empty-directory
cd /path/to/empty-directory
sha256sum -c SHA256SUMS
```

A source-built ZIP and a digest do not prove production service behavior. Test coverage and limitations belong in the release notes.
