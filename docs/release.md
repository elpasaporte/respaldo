# Release

This page says how to release respaldo. The [README](../README.md) has the install and the use.

Push a tag `vX.Y.Z` from `main`:

```bash
git tag -a v0.1.0 -m "respaldo v0.1.0"
git push origin v0.1.0
```

The `release` workflow runs [GoReleaser](https://goreleaser.com/), which publishes a GitHub release with:

- `respaldo_<os>_<arch>.tar.gz` for macOS and Linux on amd64 and arm64, each with the binary, the license and the README;
- `respaldo_<os>_<arch>.tar.gz.sbom.json`, an SPDX SBOM of each archive made by [syft](https://github.com/anchore/syft);
- `checksums.txt`, the SHA-256 of every file above;
- a changelog from the commits since the last tag, without `chore`, `ci`, `docs` and `test` commits.

The workflow then signs a build provenance attestation (with [actions/attest](https://github.com/actions/attest)) for every file in `checksums.txt`. Check a download with:

```bash
gh attestation verify respaldo_darwin_arm64.tar.gz --repo elpasaporte/respaldo
```

GoReleaser also commits `Casks/respaldo.rb` to [elpasaporte/homebrew-tap](https://github.com/elpasaporte/homebrew-tap), so `brew upgrade` finds the new version. A pre-release tag such as `v0.2.0-rc.1` makes the GitHub release but leaves the cask alone.

The cask commit needs the repository secret `HOMEBREW_TAP_GITHUB_TOKEN`: a fine-grained GitHub token with "Contents: read and write" on `elpasaporte/homebrew-tap` only. Keep it in gopass at `token/github/elpasaporte-homebrew-tap`, and set the same token on respaldo and revisor. Without it the release job fails.

`just snapshot` builds the whole release into `dist/` without publishing; it needs `syft` on `PATH`, or add `--skip=sbom`.
