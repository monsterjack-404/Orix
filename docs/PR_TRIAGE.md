# Open pull request triage map

Snapshot taken 2026-12-02 when 30 pull requests were open (including the one that adds this file). A verification addendum from 2026-12-04 is at the end.

**Basis and limits:** the sections below group PRs by title, branch name and draft flag only. No PR code was reviewed, and no PR was merged, closed or changed on the basis of this map. "Likely overlaps" is an inference from titles, not a verified fact. Maintainer decisions are needed before anything is merged or closed. Only the addendum contains checked facts.

## Dependency updates (not draft)

| PR | Title |
| --- | --- |
| #118 | bump github/codeql-action/init 4.39.3 to 4.39.5 |
| #119 | bump github/codeql-action/analyze 4.39.3 to 4.39.5 |

`init` and `analyze` normally move together, so they are best merged as a pair after CI passes.

## Agent system

| PR | Title | Draft |
| --- | --- | --- |
| #120 | multi-agent orchestration, skills, providers, memory and approvals | yes |

Large feature. The agent module was removed from `main` pending review. Decide this PR before starting any new agent work.

## Android, DEX and AAB

| PR | Title | Draft |
| --- | --- | --- |
| #105 | decode bounded AAB BundleConfig metadata | no |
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
| #121 | community health files, ADRs, progress record and this map |

## Verification addendum (2026-12-04)

Checked through the GitHub API, not by running the code.

| PR | Finding | Consequence |
| --- | --- | --- |
| #86 | GitHub's "update branch" fails with a merge conflict against current `main`. Last updated 2026-11-06. | Cannot be merged as is. Re-apply its hero SVG and layout onto the current README and re-check every claim. |
| #71 | Same merge conflict. It edits workflow files, and `main` already pins `actions/checkout` to a commit. | Probably superseded. Not verified line by line. Editing workflows is Blocked for the current token anyway. |
| #108 | Its own description states it is 316 commits ahead and 174 behind `main` at 2026-11-11, bases on the integration branch of #104 (which stacks on #102), and says it must not be merged until the whole #102, #104, #108 chain is reconciled with `main`, reviewed for security, and re-tested on the reconciled tree. Its checks (18 of 18 plus CodeQL) were green on its own head on 2026-11-08, which does not prove integration with `main`. | The isolation line is a long-diverged parallel branch family, not a set of small mergeable PRs. It needs a human security review and a planned reconciliation. It also changes workflow files, which this token cannot push. |
| #120 | See `docs/PROGRESS.md`. | Blocked on a failing CodeQL alert check. |

Open decisions for the maintainer: which isolation line (if any) to keep, whether to close superseded stacked PRs, and when to schedule the reconciliation. Nothing here was merged or closed.
