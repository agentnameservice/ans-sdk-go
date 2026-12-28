# Releasing `ans-sdk-go` and `ans-cli`

This repository maintains two distinct release channels:

| Channel | Tag format | Trigger | GitHub Release | Homebrew / Scoop | `go get @latest` |
| --- | --- | --- | --- | --- | --- |
| **Stable** | `vX.Y.Z` | `release-please` PR merge on `main` (`.github/workflows/release.yml`) | Latest release | Updated automatically | Included |
| **Alpha (opt-in)** | `vX.Y.Z-alpha.N` | Manual workflow dispatch or signed alpha tag push (`.github/workflows/release-alpha.yml`) | Pre-release (`--latest=false`) | Skipped (`skip_upload: auto`, no tap token) | Excluded by Go SemVer rules |

## Stable releases

Stable releases are managed automatically by `.github/workflows/release.yml`:

1. Conventional commits merged to `main` update the open `release-please` pull request (`CHANGELOG.md` and `.release-please-manifest.json`).
2. Merging the `release-please` PR tags `vX.Y.Z`, creates the stable GitHub Release, builds `ans-cli` binaries with GoReleaser, uploads `checksums.txt`, and updates `agentnameservice/homebrew-ans` and `agentnameservice/scoop-ans`.

## Alpha prereleases

Use the alpha channel to ship early previews of new SDK packages or `ans-cli` commands from `main` for external integration testing before cutting a stable release.

### Option 1: GitHub Actions manual dispatch (recommended)

1. Confirm all changes to include are reviewed and merged on `main` (the workflow refuses to tag commits not reachable from `origin/main`).
2. Open **Actions → Release Alpha → Run workflow**:
   - **`version`**: leave `auto` to compute the next sequential `v<next-minor>.0-alpha.N` from `.release-please-manifest.json` and existing tags, or enter an explicit `vX.Y.Z-alpha.N` tag.
   - **`ref`**: `main` (or a specific commit SHA on `main`).
   - **`dry_run`**: run once with `true` (default) to verify tests and GoReleaser snapshot builds without creating a tag or release; then run with `false` to publish.

You can also trigger a dry run or live release with the GitHub CLI:

```sh
# Preview without publishing
gh workflow run release-alpha.yml --repo agentnameservice/ans-sdk-go -f version=auto -f dry_run=true

# Publish next sequential alpha prerelease
gh workflow run release-alpha.yml --repo agentnameservice/ans-sdk-go -f version=auto -f dry_run=false
```

### Option 2: Push a signed alpha tag directly

```sh
TAG="$(bash scripts/alpha-version.sh next)"
git tag -s "${TAG}" origin/main -m "Alpha prerelease ${TAG}"
git push origin "refs/tags/${TAG}"
```

The `Release Alpha` workflow validates the tag format, verifies the commit is on `origin/main`, runs `go test -race -count=1 ./...`, creates the GitHub Pre-release (`--prerelease --latest=false`), and uploads all six platform archives (`ans-cli_<version>_<os>_<arch>.tar.gz`/`.zip`) plus `checksums.txt`.

### Promoting to stable

Alpha tags do not modify `.release-please-manifest.json` or `CHANGELOG.md`. When ready for a stable release, merge the existing `release-please` PR as usual.

### Handling a defective alpha release

Never overwrite or move a published tag (Go's module proxy and checksum database cache immutable tags). Instead:

1. Mark the GitHub Release notes as superseded/broken (or delete the GitHub Pre-release if needed).
2. Fix the issue on `main` and publish the next sequential tag (`vX.Y.Z-alpha.(N+1)`).
