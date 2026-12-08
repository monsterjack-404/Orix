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



## 2026-12-09: autonomous mission run 1 — exact-head baseline and PR reconciliation

**Selected task:** establish a fresh repository-backed baseline before touching implementation code. This was the highest-priority safe task because the prior PR inventory was dated 2026-12-08 and the default branch had advanced after PR #132 merged.

- Default branch: `main`; exact HEAD: `8a190c1d75b3ac4e90755b68dee16777adea78a5`.
- Open issues: **0**. Open PRs including drafts: **53** (50 maintainer-authored, 3 Dependabot-authored).
- Exact-main-head CI: [run 48145428038](https://github.com/monsterjack-404/Orix/actions/runs/48145428038), **13/13 jobs passed**.
- Exact-main-head CodeQL: [run 48145428176](https://github.com/monsterjack-404/Orix/actions/runs/48145428176), **1/1 job passed**.
- PR #133 head `813ab509063d82713b5650e9553c8bdbd8bab7d0`: CI [48146283411](https://github.com/monsterjack-404/Orix/actions/runs/48146283411) **13/13 passed**; CodeQL [48146283488](https://github.com/monsterjack-404/Orix/actions/runs/48146283488) **1/1 passed**. PR remains Draft and unmerged.
- PR #131 head `af704b7cab800dc8dba06de0f9fc29cede171a8d`: its inspected CI and CodeQL runs both completed successfully; PR remains open and unmerged.
- PR #86 currently reports non-mergeable. Android DEX PR #117 is stacked on #116, which in turn depends on #107; their historical November checks are not current-main integration evidence.
- Local execution blocker: `git clone https://github.com/monsterjack-404/Orix.git` failed because the execution container could not resolve `github.com`. Therefore no local install, test, syntax check or source edit was performed in this run. GitHub Actions evidence was inspected directly; no local test result is claimed.
- No backlog item was marked complete because no implementation or regression test was changed. The detailed live inventory and next candidate are recorded in `docs/PR_TRIAGE.md`.

**Next queued task:** reconcile the Android DEX chain (#107 → #116 → #117) against current `main`: fetch exact branch/base refs, compare merge bases and changed-file overlap, inspect the implementation and tests, and require fresh CI/CodeQL on any proposed integration head. If the chain is not safely integrable, record the concrete blocker and move to the next independent platform-isolation candidate. No PR was merged or closed in this run.


## 2026-12-09 follow-up: root cause found for CodeQL failures in PRs #118/#119

The next highest-priority issue discovered during the all-open-PR head inventory was a paired Dependabot update failure:

- PR #118 exact head `59ca98e151d838d45333de7772fadacab8488aa6`: CI passed; CodeQL failed in `Analyze JavaScript and TypeScript` (run [46228160685](https://github.com/monsterjack-404/Orix/actions/runs/46228160685)).
- PR #119 exact head `00006bc94661937dbb22038d7435cdd5d33c6372`: CI passed; CodeQL failed in the same step (run [46228166129](https://github.com/monsterjack-404/Orix/actions/runs/46228166129)).
- Log root cause: each PR updates only one pinned action. The `init` and `analyze` steps therefore run CodeQL action versions 4.39.3 and 4.39.5 in the same workflow, which CodeQL rejects. The exact failure message says all `github/codeql-action` steps must use the same version.
- The `codeql.yml` on current main pins both steps to the same commit. The two Dependabot PRs each create the inverse mismatch; neither should be merged alone.
- The diagnosis was posted as a comment on each PR. No PR was merged or closed.
- Blocker: the connected GitHub write path lacks permission to edit workflow files. No workaround or permission bypass was attempted. A maintainer-authorized workflow update must pin both steps together and trigger fresh exact-head CI/CodeQL.

This follow-up supersedes the DEX chain as the immediate next task because the CodeQL failure is a higher-priority active quality-gate failure. The Android DEX chain remains queued after the paired CodeQL update is resolved.


## 2026-12-09: complete open-PR workflow-head inventory

The GitHub API returned 53 open PRs before this audit created PR #134. Each returned head SHA was queried for pull-request workflow runs. Summary across the 54 currently open PRs:

- 33 PR heads had successful ORIX CI and CodeQL workflow runs.
- 15 PR heads had successful ORIX CI but no CodeQL run returned for that exact head.
- 2 PR heads (#118 and #119) had CI success and CodeQL failure from the version mismatch described above.
- 4 PR heads (#74, #78, #89 and newly created #134) had no pull-request workflow run returned. Missing runs are not passes.

The full grouped PR-number inventory and exact-head caveats are in `docs/PR_TRIAGE.md`. No old branch was merged or closed. The two CodeQL failures are the only confirmed failed required workflow among the queried open PR heads; multiple old branches lack CodeQL evidence and need a fresh run before merge consideration.

**Current run PR:** #134, exact head `0e6c96a40b669c4fc4d4c806f947209e4d38d300`, base `main` at `8a190c1d75b3ac4e90755b68dee16777adea78a5`; draft, no workflow runs returned yet.


## PR #134 exact-head checks — 2026-12-09

After the final documentation update, GitHub Actions started for exact head `2ba8a55c2cb432f251262e284f5e1a299d8d09ba` (base `main` at `8a190c1d75b3ac4e90755b68dee16777adea78a5`):

- ORIX CI [run 48148939219](https://github.com/monsterjack-404/Orix/actions/runs/48148939219): 13 jobs; in progress at the final check.
- ORIX CodeQL [run 48148939172](https://github.com/monsterjack-404/Orix/actions/runs/48148939172): 1 job; in progress at the final check.

No pass/fail conclusion is claimed for PR #134 until those runs complete.

## 2026-12-09 follow-up: Android DEX PR chain is stale/diverged from current main

The queued DEX chain was checked using the GitHub compare API against current main HEAD 8a190c1d75b3ac4e90755b68dee16777adea78a5:

- #107 head 667476c5243c42a518bfc62b54da162b0fb7226d: 56 ahead / 15 behind, merge base fc2d7adbfb8379e7db494b71481f49a24d102b03, status diverged.
- #116 head 6cb2796e6e7a3a30fc6b11f1744d2094bffcf654: 59 ahead / 15 behind, same merge base, status diverged; stacked on #107.
- #117 head 8a670a891cd20e3512adefed551002cc765e6b8b: 63 ahead / 15 behind, same merge base, status diverged; stacked on #116.

All three compare file lists include .github/workflows/ci.yml and .github/workflows/codeql.yml as well as DEX source/tests. This makes a blind merge or unreviewed cherry-pick unsafe. The safe path is to reconstruct only the intended DEX source/test/API/docs delta on a fresh branch from current main, review the diff for workflow changes, and rerun exact-head CI/CodeQL. No code changes were made because the local execution environment still cannot resolve GitHub and no safe local git rebase/copy/test is available. No PR was merged or closed.

Next queued: DEX-only reconstruction on latest main after a functioning local git execution environment is available; otherwise take the next independent source task that can be implemented and tested via an authorized execution environment.