# Open pull request triage map

Historical snapshot taken 2026-12-02 when 30 pull requests were open (including the one that adds this file). The current live snapshot from 2026-12-08 is recorded at the end.

**Basis and limits:** the sections below group PRs by title, branch name and draft flag only. No PR code was reviewed, and no PR was merged, closed or changed on the basis of this map. "Likely overlaps" is an inference from titles, not a verified fact. Maintainer decisions are needed before anything is merged or closed. Only the addendum contains checked facts.

## Dependency updates (not draft)

| PR | Title |
| --- | --- |
| #118 | bump github/codeql-action/init 4.39.3 to 4.39.5 |
| #119 | bump github/codeql-action/analyze 4.39.3 to 4.39.5 |

`init` and `analyze` normally move together, so they are best merged as a pair after CI passes.

## Agent system (historical)

| PR | Title | Status |
| --- | --- | --- |
| #120 | multi-agent orchestration, skills, providers, memory and approvals | Merged 2026-12-04 as `970decb` |

The agent system is now present on `main`. See `docs/AGENTS.md` and the review record in `docs/PROGRESS.md`; the older statement that it was removed from `main` is superseded.

## Android, DEX and AAB

| PR | Title | Draft |
| --- | --- | --- |
| #105 | decode bounded AAB BundleConfig metadata | Merged 2026-12-04 |
| #107 | bounded DEX bytecode instruction analysis | no |
| #112 | inventory bounded AAB resources.pb tables | yes |
| #113 | validate styled ResourceTable string span bounds | yes |
| #114 | reject conflicting ResourceTable Attribute format flags | yes |
| #115 | validate ResourceTable overlayable index bounds | yes |
| #116 | restrict move-exception to exception-handler starts | yes |
| #117 | validate move-result sequencing and branch targets | yes |

#116 and #117 build on DEX instruction analysis, so #107 is likely their dependency. Needs checking.

## Provider isolation and platform hardening

Likely overlapping stacks: several titles describe integrating or rebasing the same isolation work (Linux cgroup/Bubblewrap, Windows AppContainer, macOS). Which one supersedes the others is not verified.

| PR | Title | Draft |
| --- | --- | --- |
| #77 | validate Bubblewrap rootfs ownership and ancestors | yes |
| #78 | Windows and macOS isolation on cgroup runtime | yes |
| #83 | harden provider path identity and Windows environment | no |
| #84 | resolve Windows system utilities through trusted API | yes |
| #85 | native launcher compile pipeline (Windows) | yes |
| #89 | Windows isolation matrix on Node 20, 22, 24 | yes |
| #91 | harden cgroup v2 delegation preflight permissions | yes |
| #92 | expose required Bubblewrap isolation through Rizin adapters | yes |
| #99 | retain Node child-spawn containment regression (Windows) | yes |
| #100 | integrate AppContainer inherited-desktop console fix | yes |
| #102 | reconcile explicit provider policy with Linux cgroup runtime | yes |
| #103 | integrate explicit provider isolation policy on current cgroup runtime | yes |
| #104 | Windows and macOS isolation on current Linux runtime | yes |
| #106 | Bubblewrap 0.12 floor and cross-platform provider isolation | yes |
| #108 | source-pinned Windows AppContainer backend | yes |

Suggested decision: pick one integration PR as the canonical stack (the newest-looking candidates are #106 and #108), then close the superseded ones with a note rather than merging all of them.

## Rizin and MCP

| PR | Title | Draft |
| --- | --- | --- |
| #79 | bounded Rizin import inventory over MCP | yes |
| #87 | bounded cross-reference and call graph analysis | no |

## Documentation

| PR | Title | Draft |
| --- | --- | --- |
| #86 | redesign README as a premium project landing page | no |

Touches the README, so it will conflict with other README edits. Review before merging; the current README is accurate about boundaries, and any redesign must keep those honest limits.

## Governance

| PR | Title |
| --- | --- |
| #121 | community health files, ADRs, progress record and this map | Merged 2026-12-02 |

## Verification addendum (2026-12-04)

Checked through the GitHub API, not by running the code.

| PR | Finding | Consequence |
| --- | --- | --- |
| #86 | GitHub's "update branch" fails with a merge conflict against current `main`. Last updated 2026-11-06. | Cannot be merged as is. Re-apply its hero SVG and layout onto the current README and re-check every claim. |
| #71 | Same merge conflict. It edits workflow files, and `main` already pins `actions/checkout` to a commit. | Probably superseded. Not verified line by line. Editing workflows is Blocked for the current token anyway. |
| #108 | Its own description states it is 316 commits ahead and 174 behind `main` at 2026-11-11, bases on the integration branch of #104 (which stacks on #102), and says it must not be merged until the whole #102, #104, #108 chain is reconciled with `main`, reviewed for security, and re-tested on the reconciled tree. Its checks (18 of 18 plus CodeQL) were green on its own head on 2026-11-08, which does not prove integration with `main`. | The isolation line is a long-diverged parallel branch family, not a set of small mergeable PRs. It needs a human security review and a planned reconciliation. It also changes workflow files, which this token cannot push. |
| #120 | Merged 2026-12-04 as `970decb`; the review findings and CodeQL follow-up are recorded in `docs/PROGRESS.md`. | Historical only; no longer open. |

Open decisions for the maintainer: which isolation line (if any) to keep, whether to close superseded stacked PRs, and when to schedule the reconciliation. Nothing here was merged or closed.


## Current live snapshot — 2026-12-08

Checked against the GitHub API on 2026-12-08 (UTC). This addendum supersedes the 2026-12-02 open-count snapshot above.

- **52 open pull requests** were returned for `repo:monsterjack-404/Orix is:open`.
- Author distribution: **49** by `monsterjack-404`, **3** by `dependabot[bot]`. No open PR in this snapshot was authored by an unrelated human contributor.
- The corresponding open-issue search returned **0 non-PR issues**.
- Current main head at the audit: `610e8b4cd87b7369420ab21a450760b2430aadab`; exact-head CI passed **13/13** (run [48109683245](https://github.com/monsterjack-404/Orix/actions/runs/48109683245)) and CodeQL passed **1/1** (run [48109683189](https://github.com/monsterjack-404/Orix/actions/runs/48109683189)).
- PR #131 is open and unmerged. Its current branch head `af704b7cab800dc8dba06de0f9fc29cede171a8d` passed its own CI **13/13** (run [48110470256](https://github.com/monsterjack-404/Orix/actions/runs/48110470256)) and CodeQL **1/1** (run [48110470290](https://github.com/monsterjack-404/Orix/actions/runs/48110470290)). This does not change the main-branch evidence.
- Other recently updated open PRs include #130 (setup-node update), #118/#119 (paired CodeQL action updates) and #86 (README redesign). Verify their exact current heads and conflicts before merging.
- Open work includes Android/DEX/AAB (#107, #112–#117), provider isolation and Windows/macOS/Linux hardening (#44, #46, #50–#58, #61, #63–#69, #71, #74, #76–#79, #83–#85, #89, #91–#92, #99–#100, #102–#104, #106, #108), and Rizin/MCP work (#79, #87). These groups contain potential overlaps and stacked branches; titles alone do not establish which change is canonical.
- Complete open PR ID set returned by the query: #44, #45, #46, #50, #51, #52, #53, #54, #55, #56, #57, #58, #61, #63, #64, #65, #66, #67, #68, #69, #71, #74, #76, #77, #78, #79, #83, #84, #85, #86, #87, #89, #91, #92, #99, #100, #102, #103, #104, #106, #107, #108, #112, #113, #114, #115, #116, #117, #118, #119, #130 and #131.

**Triage rule:** Do not merge or close an old branch from its title or historical green checks. For each candidate, inspect the exact current head and base, merge-base and divergence, changed-file overlap, current CI/CodeQL on the proposed head, and security-sensitive behavior. Prefer one reviewed canonical integration branch per feature family; close superseded PRs only after verifying that their required changes are present elsewhere or are intentionally dropped.



## Current live snapshot — 2026-12-09

Checked against GitHub API on 2026-12-09 (UTC). This snapshot supersedes the 2026-12-08 count above.

- Default branch: `main`; exact HEAD: `8a190c1d75b3ac4e90755b68dee16777adea78a5`.
- Open non-PR issues: **0**.
- Open pull requests, including drafts: **53**. Current author distribution: **50** by `monsterjack-404`, **3** by `dependabot[bot]`. No external human-authored open PR was present in this result.
- Exact-main-head [ORIX CI run 48145428038](https://github.com/monsterjack-404/Orix/actions/runs/48145428038): **13/13 jobs passed**. The matrix includes Node.js 20/22/24, Linux Bubblewrap isolation on 20/22/24, Windows Server 2022 and Windows latest on 20/22/24, and macOS latest on 22.
- Exact-main-head [ORIX CodeQL run 48145428176](https://github.com/monsterjack-404/Orix/actions/runs/48145428176): **1/1 job passed** (CodeQL / JavaScript).
- PR #133 remains **Draft**, open and unmerged. Its exact head is `813ab509063d82713b5650e9553c8bdbd8bab7d0`; [CI run 48146283411](https://github.com/monsterjack-404/Orix/actions/runs/48146283411) passed **13/13**, and [CodeQL run 48146283488](https://github.com/monsterjack-404/Orix/actions/runs/48146283488) passed **1/1**. These are PR-head checks, not main checks.
- PR #131's latest inspected head `af704b7cab800dc8dba06de0f9fc29cede171a8d` also had successful CI and CodeQL runs; it remains a separate open PR and is not merged.
- PR #86 currently reports `mergeable=false`; its old README work must not be treated as merge-ready.
- Android DEX PRs #116 and #117 are explicitly stacked: #117 targets #116's branch, and both are based on the older DEX work in #107. Their November exact-head green checks do not establish compatibility with the current December main head. Reconcile the branch ancestry and changed files before any integration decision.
- The complete open PR ID set returned by the live query: #44, #45, #46, #50, #51, #52, #53, #54, #55, #56, #57, #58, #61, #63, #64, #65, #66, #67, #68, #69, #71, #74, #76, #77, #78, #79, #83, #84, #85, #86, #87, #89, #91, #92, #99, #100, #102, #103, #104, #106, #107, #108, #112, #113, #114, #115, #116, #117, #118, #119, #130, #131 and #133.

**Execution boundary:** This snapshot was read from GitHub. A local checkout attempt could not resolve `github.com` in the available execution container, so no local `npm ci`, `npm run check` or `npm test` was claimed. Exact-head GitHub Actions results above are the available CI evidence.

**Next reconciliation candidate:** inspect the live base/head SHAs, merge bases, changed-file overlap and current checks for the Android DEX chain (#107 → #116 → #117), then decide whether it can be safely rebased/rebuilt as one focused PR. Do not merge or close the stacked PRs automatically.


## Follow-up finding — paired CodeQL dependency updates (2026-12-09)

- PR #118 head `59ca98e151d838d45333de7772fadacab8488aa6` updates only `github/codeql-action/init` to `915412ff23e8b7659517e607487dbeae018f2934`; its paired `analyze` step remains at `33d7b85da1a04171e211befe2c739303b9a4c066`.
- PR #119 head `00006bc94661937dbb22038d7435cdd5d33c6372` updates only `analyze` to `915412ff23e8b7659517e607487dbeae018f2934`; its `init` step remains at `33d7b85da1a04171e211befe2c739303b9a4c066`.
- Exact-head CodeQL runs [46228160685](https://github.com/monsterjack-404/Orix/actions/runs/46228160685) (#118) and [46228166129](https://github.com/monsterjack-404/Orix/actions/runs/46228166129) (#119) both fail in `Analyze JavaScript and TypeScript` with a CodeQL configuration version mismatch. Their CI runs passed, but that does not compensate for the CodeQL failure.
- The job logs explicitly report that all CodeQL action steps in a workflow must use the same version. This is a workflow configuration mismatch, not evidence of a source-code vulnerability.
- Comments with the diagnosis were posted to both PRs. Neither PR was merged or closed. A coordinated change to both pinned action references is required; the connected write path is not authorized to modify workflow files, so no workflow edit was attempted.
- After this snapshot was recorded, this audit opened PR #134. The live open-PR count therefore increased from 53 to **54**; add #134 to the list above when reading the current inventory. PR #134 is a draft and has no workflow runs returned for its exact head yet.

**Next priority:** resolve the paired CodeQL action updates as one reviewed workflow change using a write path with explicit workflow-file permission, or have the maintainer apply the coordinated two-line update. Then rerun CI and CodeQL on the exact resulting SHA. Do not merge #118 or #119 individually.


## Exact-head check coverage for the 2026-12-09 inventory

The 53 pre-audit open PR heads were queried individually for pull-request workflow runs; PR #134 was then created by this audit and has no run returned for its current head. Grouped results:

- **33 PR heads:** ORIX CI and ORIX CodeQL both completed successfully on the queried head SHA: #44, #45, #46, #58, #63, #64, #71, #76, #77, #83, #84, #85, #86, #87, #91, #92, #99, #100, #102, #103, #104, #106, #107, #108, #112, #113, #114, #115, #116, #117, #130, #131 and #133.
- **15 PR heads:** ORIX CI completed successfully, but no CodeQL run was returned for that exact head: #50, #51, #52, #53, #54, #55, #56, #57, #61, #65, #66, #67, #68, #69 and #79.
- **2 PR heads:** ORIX CI passed but CodeQL failed: #118 and #119. The failure is the paired action-version mismatch documented above.
- **3 PR heads:** no pull-request workflow run was returned: #74, #78 and #89. Missing runs are not passes.
- **PR #134:** after the latest documentation commit, exact head `2ba8a55c2cb432f251262e284f5e1a299d8d09ba` triggered [ORIX CI run 48148939219](https://github.com/monsterjack-404/Orix/actions/runs/48148939219) and [ORIX CodeQL run 48148939172](https://github.com/monsterjack-404/Orix/actions/runs/48148939172). Both were still in progress at the final check; CI had 13 jobs and CodeQL had 1 job. No result is claimed yet.

This is workflow-run presence/conclusion evidence for each queried head SHA. A green old branch run is not evidence that the branch is compatible with current `main`, and CI-only success is not CodeQL success. The 54th currently open PR is #134, branch `codex/dec09-live-pr-and-ci-reconciliation`, exact head `0e6c96a40b669c4fc4d4c806f947209e4d38d300`, base `main` at `8a190c1d75b3ac4e90755b68dee16777adea78a5`; the latest CI and CodeQL runs for that SHA were still in progress at the time of this check.


**Latest PR #134 check status:** exact head `2ba8a55c2cb432f251262e284f5e1a299d8d09ba`; ORIX CI run 48148939219 (13 jobs) and ORIX CodeQL run 48148939172 (1 job) were in progress when rechecked. Wait for their final conclusions before marking this documentation PR ready.

## Android DEX stacked-PR ancestry check — 2026-12-09

Compared each live DEX branch directly with current main using GitHub's compare API. Current main is 8a190c1d75b3ac4e90755b68dee16777adea78a5.

- PR #107 (feat/android-dex-bytecode-inventory, head 667476c5243c42a518bfc62b54da162b0fb7226d) has merge base fc2d7adbfb8379e7db494b71481f49a24d102b03, 56 commits ahead / 15 behind, compare status diverged. Changed files include both CI and CodeQL workflows, README/docs, package exports, DEX parser and tests.
- PR #116 (fix/dex-move-exception-handler-boundaries, head 6cb2796e6e7a3a30fc6b11f1744d2094bffcf654) has the same merge base, 59 ahead / 15 behind, status diverged; it is stacked on #107.
- PR #117 (fix/dex-move-result-sequencing-and-branch-targets, head 8a670a891cd20e3512adefed551002cc765e6b8b) has the same merge base, 63 ahead / 15 behind, status diverged; it is stacked on #116.

The compare results show all three branches are missing 15 commits from current main. The changed-file list for each includes workflow files, so a naive cherry-pick/rebase or merging the stack risks conflicts and can carry stale workflow edits. Do not merge any of these branches as-is. Next safe integration step is a maintainer-reviewed reconstruction of the DEX-only source/test delta on a fresh branch from current main, preserving only intended DEX parser/API/tests/docs changes, then run the full exact-head CI and CodeQL matrix. No code was copied or rebased in this run because local git execution is still blocked by DNS resolution, and no merge was attempted.