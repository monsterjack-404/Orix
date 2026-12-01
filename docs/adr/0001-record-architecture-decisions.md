# 0001. Record architecture decisions

Status: Accepted

## Context

ORIX makes security-relevant design choices (zero runtime dependencies, bounded parsers, isolated provider execution, opt-in network use). Reviewers and new contributors need to see why these choices were made, not only what the code does.

## Decision

Significant architectural decisions are recorded as ADRs in `docs/adr/`, one file per decision, using Context, Decision and Consequences sections. ADRs are never rewritten after acceptance; a later ADR supersedes an earlier one.

## Consequences

- The reasoning behind decisions stays reviewable alongside the code.
- Contributors proposing a significant change open an ADR in the same pull request.
- Small decisions do not need an ADR.
