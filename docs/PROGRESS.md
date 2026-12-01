# Progress record

A running, honest record of upgrade work. Status labels: Implemented, Tested, Verified, Partially verified, Blocked, Not implemented.

## 2026-12-01: community health and governance baseline

Branch: `chore/community-health-and-progress-record` (from `main` at `6ea6555`).

| Item | Status | Note |
| --- | --- | --- |
| CODE_OF_CONDUCT.md | Implemented | Not run through any automated check. |
| Issue templates (bug, feature, question) and config | Implemented | YAML not yet rendered on GitHub; confirm after merge. |
| Pull request template | Implemented | |
| .env.example | Implemented | Documents that core ORIX needs no env vars. |
| ADR folder and ADR 0001 | Implemented | |
| CLAUDE.md | Implemented | |
| Secret-scan workflow | Blocked | The push token lacks the GitHub `workflows` permission, so the workflow file was not added. |

Not yet verified: whether `scripts/check-docs.mjs` and existing CI stay green with these additions. The CI run on the pull request is the evidence.

## Not implemented yet

- Secret-scan workflow (see Blocked above)
- Conventional Commits enforcement in CI
- Coverage threshold gate (currently a summary only)
- Signed, reproducible releases and a published SBOM artifact
- Pre-commit hooks
- Roadmap link from the README
- Claude for Open Source eligibility review from official sources
- Agent, skills and provider features: blocked on the decision about PR #120
