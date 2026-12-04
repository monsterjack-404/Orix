# CI workflow templates

These files are **inactive**. GitHub only runs workflows under `.github/workflows/`. They live here because the automated tooling that prepared them cannot write workflow files, so a maintainer activates each one deliberately.

To activate a template on GitHub: open the file, click the pencil icon, change the file name to `.github/workflows/<name>.yml`, and commit through a pull request.

| Template | Purpose | Status |
| --- | --- | --- |
| `pr-title.yml` | Fails a pull request whose title is not a Conventional Commit (ORIX squash-merges, so the title becomes the commit message on `main`). | Implemented, not yet run. |
| `release.yml` | On a `v*` tag: re-runs checks and tests, then publishes a source archive, a CycloneDX SBOM from ORIX's own `project` command, and SHA-256 checksums. | Implemented, not yet run. Checksums only: **not signed**, no provenance attestation. |

Both templates use only the repository's already-pinned `actions/checkout` and `actions/setup-node` commits (copied from `ci.yml`) and no other third-party action.

After activating a template, run it once and check the result before relying on it. For `release.yml`, try a throwaway tag such as `v0.0.0-test.1` on a branch you can delete, and confirm the release contains the three files.

Not covered yet: a coverage gate (the current coverage level has not been measured, so a threshold would be a guess), signing or attestation, and reproducibility checks across runners.
