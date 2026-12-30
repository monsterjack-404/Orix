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
| Open PR triage map (`docs/PR_TRIAGE.md`) | Implemented | Verification addendum added 2026-12-04. |
| Roadmap link from README | Verified (already present) | README's Roadmap section links `docs/ROADMAP.md`. |

## 2026-12-02: secret pattern gate

Merged as PR #122 (squash, `027ac9e`).

| Item | Status | Note |
| --- | --- | --- |
| `scripts/check-secrets.mjs` wired into `npm run check` | Verified (merged, CI green incl. CodeQL) | Pattern-based only (GitHub, AWS, Slack, Anthropic keys and private-key blocks). It does not find every possible secret and reports rule and line, never the value. Lines can opt out with the allow marker. |
| `tests/check-secrets.test.mjs` | Verified (6 tests, CI green) | Fake credentials are built at runtime. |
| Standalone secret-scan workflow file | Blocked | The push token lacks the GitHub `workflows` permission. The gate runs inside the existing CI `npm run check` step instead. |

## 2026-12-04: agent system merged (PR #120)

Merged as PR #120 (squash, `970decb`) on the maintainer's instruction. Every check on the merged head passed: Node 20/22/24, Linux Bubblewrap, Windows, macOS, `CodeQL / JavaScript` and the `CodeQL` alert check. The review was done by reading code with an AI assistant. It is not an independent security audit, and the agent system makes network calls to the model provider you configure, so a human security review is still advisable. It is optional and does nothing until an agent command or MCP tool is called.

| Review finding | Status | Note |
| --- | --- | --- |
| Environment API key sent to a caller-chosen host | Tested | Fixed and covered by 6 regression tests. |
| `agents` CLI rejected its own routing flags | Tested | Fixed; tests go through `main`. |
| Stale lock files, check-then-use file races | Tested | Open-then-check file access, stale-lock recovery, `tests/agents-locks.test.mjs`. |
| Approval gate is not a boundary against the same MCP client | Documented only | `docs/AGENTS.md` says so; an out-of-band approval channel is Not implemented. |
| Memory hash chain detects only inconsistent edits | Documented only | No external head anchor. |
| "Writes only new JSON files" wording | Documented only | See "Files ORIX writes" in `docs/AGENTS.md`. |
| Provider redirect, timeout and oversized-body behavior | Tested | `tests/agents-provider-limits.test.mjs`. |
| Minor: `custom` provider with no key and a remote URL shows an Ollama-specific error; new code throws `Error`/`TypeError` rather than `OrixError`; MCP memory tool default (20) is not stated in its description | Not implemented | Cosmetic; deferred. |

CodeQL on this PR initially failed with two "Insecure temporary file" alerts and one "Network data written to file" warning. The temp-file source was an existing test (`tests/osv-cli.test.mjs`) that wrote its report to a predictable name in the shared OS temp directory; CodeQL followed it through `argv` into the agent workspace argument. The test now writes inside its own `mkdtemp` directory. The "Network data written to file" warning (the user-chosen `--out` report path, `wx` flag, mode 0600) is intended behavior and was left as is.

## 2026-12-04: inactive workflow templates

Merged as PRs #126 and #127. They live in `docs/ci-templates/` because the push token cannot write `.github/workflows/`. A maintainer activates one by renaming it into `.github/workflows/` on GitHub (see `docs/ci-templates/README.md`).

| Template | Status | Note |
| --- | --- | --- |
| `pr-title.yml` (Conventional Commits PR title check) | Implemented, not yet run | Inactive until moved. Uses no third-party action. |
| `release.yml` (source archive, CycloneDX SBOM, SHA-256 checksums on a `v*` tag) | Implemented, not yet run | Inactive until moved. Checksums only: not signed, no provenance attestation. |
| Coverage gate | Not implemented | Current coverage has not been measured, so a threshold would be a guess. |

## 2026-12-04: open PR backlog

| PR | Result |
| --- | --- |
| #105 (AAB BundleConfig decode) | Merged (squash, `ced2624`). All checks green with `main` merged into the branch, including its own new tests. A conflict in `src/index.mjs` was removed by moving its export line so it no longer touched the same hunk as `main`. |
| #107 (DEX bytecode analysis) | Blocked. It also edits `.github/workflows/ci.yml` and `codeql.yml`, which this token cannot change. Restoring those two files from `main` on the branch (a local git step) removes that obstacle; its other conflicts can then be handled. |
| #87 (Rizin call graph) | Not merged. Edits `ci.yml` and files that the agent PR also changed (`src/mcp/server.mjs`, `src/cli/main.mjs`); conflicts expected. Not examined further. |
| #86 (README redesign), #71 (pin Actions) | Not merged. Conflict with `main`; see `docs/PR_TRIAGE.md`. |
| #63 to #117 isolation, Android and Rizin chains | Not merged. Long-diverged stacks that need human review. |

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

- Conventional Commits and release workflows are templates only until a maintainer moves them into `.github/workflows/`
- Coverage threshold gate (current coverage not measured)
- Signed releases and provenance attestation
- Pre-commit hooks (git hooks need an executable bit that the GitHub contents API cannot set)
- Resolution of the remaining open PR backlog (see above and `docs/PR_TRIAGE.md`)


## 2026-12-08: live repository health and quality-gate audit

Snapshot source: GitHub repository metadata, the `main` ref, pull-request search and Actions job details checked on 2026-12-08 (UTC). This is a dated snapshot, not a permanent status claim.

### Exact-head CI and security analysis

- Default branch: `main`; exact head: `610e8b4cd87b7369420ab21a450760b2430aadab`.
- [ORIX CI run 48109683245](https://github.com/monsterjack-404/Orix/actions/runs/48109683245): **13/13 jobs passed**, 0 failed and 0 skipped, on that exact main head.
- [ORIX CodeQL run 48109683189](https://github.com/monsterjack-404/Orix/actions/runs/48109683189): **1/1 job passed** on the same exact head.
- The CI matrix covered Node.js 20, 22 and 24; Linux Bubblewrap isolation on all three; Windows Server 2022 and Windows latest on Node.js 20/22/24; and macOS latest on Node.js 22. The workflows verify that the checked-out SHA matches the event SHA.
- The CI run executes locked installation, `npm run check`, `npm test` and a coverage summary. The check script includes syntax, documentation, skipped-test and pattern-based secret checks.
- PR #131 was still open and unmerged at this snapshot. Its branch head `af704b7cab800dc8dba06de0f9fc29cede171a8d` had separate successful checks: [CI 48110470256](https://github.com/monsterjack-404/Orix/actions/runs/48110470256), **13/13**, and [CodeQL 48110470290](https://github.com/monsterjack-404/Orix/actions/runs/48110470290), **1/1**. These are PR-branch results, not main-branch results.

### Public reach signals observed

- Repository visibility: public; license: Apache-2.0.
- Stars: **0**; forks: **0** at the time of the API snapshot.
- GitHub releases: **none returned** by the releases endpoint; GitHub downloads are disabled.
- `package.json` still sets `private: true`; the current package metadata therefore does not permit publishing this package to npm.
- Open pull requests: **52**. The author distribution was **49 maintainer-authored** and **3 Dependabot-authored**. No open PR in this snapshot was authored by an unrelated human contributor.
- The open-issue search returned **0 non-PR issues**. These counts are not evidence of external adoption, dependent repositories or monthly downloads.

### Maintenance priorities and limits

- Triage the 52 open PRs by exact head/base SHA, merge-base, changed files, current checks and security impact. Several older isolation branches are stacked or overlapping; green checks on an old branch do not establish that it is safe to merge into current `main`.
- Invite real external contributions through clear support guidance, reproducible issues and small reviewable tasks. Maintainer-authored PR volume must not be described as external community contribution.
- A coverage threshold is still not set because a measured, stable baseline has not been recorded.
- Release automation is still an inactive template under `docs/ci-templates/`; signed releases and provenance attestations are not yet implemented.
- No stars, downloads, dependent repositories, external contributors or user counts are being manufactured or inferred from source-code size.



## 2026-12-30: current-main provider environment hardening

- Audited default branch `main` at exact HEAD `8a190c1d75b3ac4e90755b68dee16777adea78a5`; latest commit is the 2026-12-08 maintenance/docs commit. No newer main commits were present in the repository commit listing.
- Main exact-head ORIX CI [48145428038](https://github.com/monsterjack-404/Orix/actions/runs/48145428038) and CodeQL [48145428176](https://github.com/monsterjack-404/Orix/actions/runs/48145428176) both completed successfully.
- Open PR search returned 54 PRs (drafts included); open non-PR issue search returned 0. PR #143 is ready for review at `5d685fb7e965896bd52431520dfd37d6c1571478`, with CI [52325138541](https://github.com/monsterjack-404/Orix/actions/runs/52325138541) 13/13 and CodeQL [52325138507](https://github.com/monsterjack-404/Orix/actions/runs/52325138507) 1/1 on that exact head. No review submissions or inline review threads were returned for #143.
- PR #140 exact head `a9e1c30ec8e82679943b39e92adbbc89da5fa92a`: CI [51614136973](https://github.com/monsterjack-404/Orix/actions/runs/51614136973) and CodeQL [51614136975](https://github.com/monsterjack-404/Orix/actions/runs/51614136975) both passed. PR #139 exact head `0a79e03570e20f04011971ff0dcf1fd2398deca9`: CI [50830879766](https://github.com/monsterjack-404/Orix/actions/runs/50830879766) and CodeQL [50830879798](https://github.com/monsterjack-404/Orix/actions/runs/50830879798) both passed.
- Security PR #83 remains open but its head `556d396e8f25c26037a8a1bc946e0ecd7782caa6` is **13 commits ahead / 167 behind** current main (merge base `98b3a4348675f41c48320b36ae7aeeeffca833cc`); GitHub reports it non-mergeable. Its historical green checks are not current-main evidence. A small, independent Windows process-environment hardening subset is being forward-ported to a clean mainline branch with regression tests; this does not claim to resolve the remaining Rizin path-identity changes in #83.
- This run used GitHub repository APIs for inspection and edits; no local Node.js test process was available. Fresh PR CI and CodeQL must validate the new head before claiming success.
