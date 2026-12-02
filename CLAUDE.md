# CLAUDE.md

Guidance for AI coding agents and humans working in this repository.

## What ORIX is

ORIX is a local-first static artifact and repository intelligence tool written in Node.js (ESM, Node >= 20.11) with zero runtime dependencies. It is licensed Apache-2.0.

## Commands

```bash
npm ci                 # install locked dependencies
npm run check          # syntax, docs contracts, skipped-test guard, secret pattern gate
npm test               # run the test suite
npm run test:coverage  # coverage summary
```

Run `npm run check` and `npm test` before every commit.

## Conventions

- Keep runtime dependencies at zero. Dev tooling is allowed only if justified.
- Functions use snake_case. Binary parsing goes through `BinaryReader`. Failures use `OrixError`.
- Every parser stays bounded by explicit resource limits.
- Tests must be deterministic: no network, no wall-clock dependence.
- Every bug fix ships with a regression test.
- Docs are checked against source by `scripts/check-docs.mjs`; update docs when public behavior changes.
- `scripts/check-secrets.mjs` fails on high-confidence credential shapes in tracked files. Build deliberate fake credentials at runtime in tests, or add the marker `orix-secret-scan: allow` to the line.
- Commit messages follow Conventional Commits.

## Honesty rules

- Never claim a result you did not observe. Use the status labels in `docs/PROGRESS.md`: Implemented, Tested, Verified, Partially verified, Blocked, Not implemented.
- Do not make unverified claims about being the best, production-ready or secure.
- Do not delete files, rewrite history, force-push, or publish releases without explicit maintainer approval.
- Open pull requests, including PR #120 (agent system), are in review. Check them before starting overlapping work.
