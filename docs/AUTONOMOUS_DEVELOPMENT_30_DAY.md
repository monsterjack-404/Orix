# ORIX 30-Day Autonomous Development Mission

**Repository:** `monsterjack-404/Orix`  
**Default branch:** `main`  
**Mission window:** 30 daily execution cycles  
**Execution model:** scheduled GitHub-connected development runs, with Codex Cloud as the preferred interactive coding workspace  
**Status:** orchestration prompt scheduled; cloud environment publication is an operator setup step.

## What this system does

The mission is designed to resume from repository evidence on every run rather than relying on chat history. Each run must inspect the latest default-branch commit, open issues and pull requests, exact-head CI and CodeQL results, the agent instructions, implementation backlog, capability matrix, package scripts, and relevant source/tests.

Each run selects one highest-value bounded task, makes a focused change on a dedicated branch, adds regression coverage, runs available checks, commits the result, and opens or updates a pull request. It then records the exact SHA, test evidence, blockers, and next task in the repository so a later run can safely resume.

A scheduled run is not an always-on process. The 30-day schedule invokes one work cycle per day. It does not promise continuous execution between runs, unlimited runtime, or completion within 30 days.

## 30-day work sequence

| Window | Focus | Required evidence |
|---|---|---|
| Days 1–3 | Baseline and PR reconciliation | Current main SHA; complete open-PR inventory; exact-head CI/CodeQL status; stale/duplicate branch map |
| Days 4–7 | Existing failures and security regressions | Root cause, fix, regression test, platform-specific run evidence |
| Days 8–12 | Windows/Linux/macOS provider isolation | Hostile-process tests, cleanup/cancellation evidence, clear OS-sandbox limitations |
| Days 13–16 | Android and binary-format coverage | APK/AAB/DEX fixtures, parser boundaries, deterministic tests and documented limitations |
| Days 17–20 | Project, browser/HAR, evidence workflows | Source-backed capabilities, bounded parsing, evidence lineage and tests |
| Days 21–24 | Agent system, skills, providers and memory | Provider routing tests, secret handling, approval boundary documentation and safe defaults |
| Days 25–27 | Docs, developer experience and release readiness | Generated/source-backed docs, clean-install checks, changelog and release checklist |
| Days 28–30 | Integration and final audit | Exact current main SHA, CI/CodeQL, supported platform evidence, unresolved blockers and release recommendation |

This is a prioritization guide, not a promise that every workstream will be completed. Actual scope is determined by repository evidence, available runners, and test results.

## Run protocol

1. Read `docs/AGENTS.md` and current project instructions before editing.
2. Fetch the current default-branch head; never assume a remembered SHA is current.
3. Inspect all open PRs, including drafts and stacked dependencies. Do not redo merged or superseded work.
4. Verify check-run and workflow-run head SHAs against the exact current PR head.
5. Select one small, high-value task with a clear acceptance test.
6. Create or reuse a dedicated task branch based on the latest safe base.
7. Implement the smallest complete change and add regression tests.
8. Run the relevant commands from `package.json`; report commands and actual outcomes.
9. Inspect the final diff for secrets, accidental scope, weakened tests, and unsupported claims.
10. Commit and open/update a focused PR. Do not merge automatically.
11. Update `docs/PROGRESS.md` and `docs/IMPLEMENTATION_BACKLOG.md` when the change alters project status.
12. Report exact branch, commit SHA, PR URL, tests, check states, limitations, blockers, and the next queued task.

## Safety and integrity rules

- Never write secrets, API keys, tokens, private keys, or personal data into commits, issues, logs, or reports.
- Never weaken security checks, tests, branch protection, or permissions to make a run green.
- Never force-push, delete branches, bypass required reviews, or merge to `main` automatically.
- Never deploy to production or change external production systems.
- Treat a process runner as process control, not as an OS sandbox.
- Do not claim Windows, macOS, Linux, or Android verification without a matching runner and exact-head evidence.
- Do not count stale, skipped, cancelled, queued, or missing checks as PASS.
- Do not claim device execution, full decompilation, signature verification, or malware verdicts from static metadata analysis.
- If a tool, runner, credential, or repository permission is unavailable, record the blocker and continue with a safe independent task where possible.
- Prefer small reviewable pull requests over large unreviewable batches.

## Cloud workspace setup

To use Codex Cloud for interactive implementation:

1. Open Codex on the web or desktop and choose **Work in → Cloud**.
2. Create an environment and select the existing `monsterjack-404/Orix` GitHub repository.
3. Allow Codex to inspect the project and prepare the Node.js environment.
4. Confirm the setup installs with `npm ci` and validates with `npm run check` and `npm test`.
5. Publish the environment and start a cloud task against the repository.
6. Review each task's diff, tests, and PR before accepting it.

Cloud tasks can continue while the user's computer sleeps, but each task has its own workspace. Commit important work to GitHub so a later task can resume from repository state. Publishing the environment requires the user to complete the Codex UI setup; this document cannot publish an environment or grant GitHub permissions on the user's behalf.

## Definition of done

The mission is complete only when the current default-branch state has been re-audited, required checks correspond to the exact current SHA, supported-platform claims match actual test evidence, the backlog and capability docs are reconciled, and remaining blockers are explicitly listed. "No known failures" is not equivalent to proof that every platform or capability works.
