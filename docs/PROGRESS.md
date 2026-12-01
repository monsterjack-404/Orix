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
| Roadmap link from README | Verified (already present) | README's Roadmap section already links `docs/ROADMAP.md`. No change needed. |
| Secret-scan workflow | Blocked | The push token lacks the GitHub `workflows` permission, so the workflow file was not added. |

Not yet verified: whether `scripts/check-docs.mjs` and existing CI stay green with these additions. The CI run on the pull request is the evidence.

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

- Secret-scan workflow (see Blocked above)
- Conventional Commits enforcement in CI (needs a workflow file)
- Coverage threshold gate (currently a summary only)
- Signed, reproducible releases and a published SBOM artifact (needs workflow files)
- Pre-commit hooks
- Agent, skills and provider features: blocked on the decision about PR #120
