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



## 2026-12-13: CodeQL action version mismatch

Investigated Dependabot PRs #137 and #138 on exact heads `c6ce9e85ae63c5bd525cbff854ef4679d99d76ad` and `874f2c0f59babd7a457e3bf8590b159234f3a852`. Their CI runs passed, while CodeQL failed because each branch changed only one of the two CodeQL action steps. Logs confirmed the required same-version invariant. A new main-based branch, `fix/codeql-action-pair-4.39.6`, pins both `init` and `analyze` to immutable upstream commit `819595899d1cfe1cc8699600736abce75d59edb3`. Workflow-only change; local npm tests were not run. Await exact-head GitHub CI/CodeQL.


## 2026-12-14: CodeQL workflow fix exact-head verification

PR #139 branch `fix/codeql-action-pair-4.39.6` was verified at head `63fe2c14fb7cc8d0786c3422759a60b465375a5c`. ORIX CI run `49130739130` and ORIX CodeQL run `49130739221` both completed successfully on that exact SHA. The PR remains open and unmerged. This is workflow validation; local npm tests were not run because this run used GitHub-hosted repository operations without a local checkout/test runner. Next: review PR #139, then reconstruct Android DEX work from #107/#116/#117 on a fresh main-based branch; those branches remain 56/15, 59/15 and 63/15 ahead/behind and include workflow changes, so blind integration is unsafe.


## 2026-12-20: CodeQL Action security advisory response

- Fresh GitHub audit found Dependabot PRs #141 (analyze) and #142 (init), each targeting CodeQL Action v4.39.7. Both exact heads are based on main `8a190c1d75b3ac4e90755b68dee16777adea78a5`.
- Both PRs change only one of the two CodeQL steps. Exact-head CI passed on #141 head `548fb75fd65a05eba9948714e510fe7f76acfd4e` and #142 head `48b16e632612fea9a63aa63a4844a7e9ab710f59`; CodeQL failed on both because the other step remained at v4.39.3.
- Upstream v4.39.7 release notes identify security advisory GHSA-r4rr-x8p7-qv2x involving exposure of registry/external repository tokens in later steps, debug artifacts or Actions cache. The release also requires CodeQL CLI 2.27.7+ for debug artifacts/overlay analysis; this workflow does not explicitly pin the CLI tools input.
- Updated both workflow action references together to upstream immutable commit `536ab0cf61cdc964bbc218ac93b5274e7c297b2c` (v4.39.7) on the existing paired-fix PR branch. Exact-head CI and CodeQL for the new commit are pending; do not treat this update as verified until both complete.
- No local npm tests were run in this GitHub connector-only environment. No permissions or security controls were weakened.


## 2026-12-21: CodeQL Action v4.39.7 exact-head verification

- PR #139 was verified at exact head `27dbf7ccf18dda06bf743022d456712a219f01b3`.
- ORIX CI run [50646440079](https://github.com/monsterjack-404/Orix/actions/runs/50646440079) completed successfully; ORIX CodeQL run [50646440058](https://github.com/monsterjack-404/Orix/actions/runs/50646440058) completed successfully on the same SHA.
- Both CodeQL steps use immutable upstream v4.39.7 commit `536ab0cf61cdc964bbc218ac93b5274e7c297b2c`.
- Compared with main `8a190c1d75b3ac4e90755b68dee16777adea78a5`, the branch is 8 commits ahead and 0 behind. Three files differ: the CodeQL workflow and these two documentation records.
- PR #139 was marked ready for human review. Dependabot PRs #141/#142 were given comments explaining why their one-sided updates should not be merged independently. No merge or close was performed.
- Local `npm ci`, `npm run check` and `npm test` were not run; validation evidence is from the exact-head GitHub Actions runs above.
