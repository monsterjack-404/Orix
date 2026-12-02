# Progress record

A running, honest record of upgrade work. Status labels: Implemented, Tested, Verified, Partially verified, Blocked, Not implemented.

## 2026-12-01: community health and governance baseline

Merged as PR #121 (squash, `a791640`). All 15 CI checks passed on the final head before merge.

| Item | Status | Note |
| --- | --- | --- |
| CODE_OF_CONDUCT.md | Verified (merged, CI green) | Documentation only. |
| Issue templates (bug, feature, question) and config | Implemented | YAML not yet seen rendered on GitHub; confirm by opening the New issue page. |
| Pull request template | Implemented | Confirm by opening a new PR. |
| .env.example | Implemented | Documents that core ORIX needs no env vars. |
| ADR folder and ADR 0001 | Implemented | |
| CLAUDE.md | Implemented | |
| Open PR triage map (`docs/PR_TRIAGE.md`) | Implemented | Based on titles and draft flags only; no PR code was reviewed. |
| Roadmap link from README | Verified (already present) | README's Roadmap section links `docs/ROADMAP.md`. |

## 2026-12-02: secret pattern gate

Branch: `ci/secret-scan-and-commit-lint`.

| Item | Status | Note |
| --- | --- | --- |
| `scripts/check-secrets.mjs` wired into `npm run check` | Implemented | Status becomes Tested/Verified only after CI on the pull request passes on the final head. |
| `tests/check-secrets.test.mjs` | Implemented | Not run locally; CI is the evidence. |
| Standalone secret-scan workflow file | Blocked | The push token lacks the GitHub `workflows` permission. The gate runs inside the existing CI `npm run check` step instead. |

## Dependabot PRs #118 and #119

Not merged. The `CodeQL / JavaScript` check failed on both. Each bumps only one of `codeql-action/init` or `codeql-action/analyze`, so merging them separately likely leaves mismatched versions (the failure log was not inspected, so this is an inference). A combined bump edits a workflow file, which is Blocked for the same permission reason.

## Claude for Open Source review (2026-12-01)

Sources read: [Terms and Conditions](https://www.anthropic.com/claude-for-oss-terms) and [program page](https://claude.com/contact-sales/claude-for-oss). Terms can change at any time, so re-check before applying.

What the program offers: six months of Claude Ultra at no charge (overage at standard pricing), at Anthropic's sole discretion, no appeal.

Requirements checked against current public facts:

| Requirement | Current state | Result |
| --- | --- | --- |
| GitHub account at least two years old | Maintainer account was created 2026-11-01 | Not met |
| OSI-approved license | Apache-2.0 | Met |
| Public open-source activity in the last 90 days | Active commits and PRs | Met |
| One qualifying Maintainer Track signal (500+ dependents, 200k monthly downloads, 100+ merged external PRs, 20+ external contributors, OpenSSF criticality 0.4+, foundation role) | 1 star, 0 forks, no registry downloads or external contributors observed | Not met |

Conclusion: ORIX does not currently qualify, mainly because of the two-year account requirement, which time alone resolves. The discretionary Ecosystem Impact Track has no star or download threshold but still sits under the general requirements. The terms disqualify inflated metrics (bots, fake stars, contribution padding), so no activity will be manufactured to qualify.

## Not implemented yet

- Conventional Commits enforcement in CI (needs a workflow file)
- Coverage threshold gate (currently a summary only; the current coverage level has not been measured)
- Signed, reproducible releases and a published SBOM artifact (needs workflow files)
- Pre-commit hooks (git hooks need an executable bit that the GitHub contents API cannot set)
- Agent, skills and provider features: blocked on the decision about PR #120
- Resolution of the open PR backlog (see `docs/PR_TRIAGE.md`; needs maintainer decisions)
