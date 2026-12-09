# ORIX Agent System

**Status:** implemented as an optional local-first orchestration layer in the agent-system branch. It is not enabled by default and does not change static-analysis behavior.

## Capabilities

- **Multi-agent orchestration:** a planner, selected independent specialist agents and a synthesizer produce one task report. Specialist roles include research analyst, technical analyst, security reviewer, architect, test engineer and writer.
- **Reusable skills:** built-in role skills are versioned in source. Workspaces may add small JSON skill manifests in .orix/skills/*.json. Skills are instruction data only; they cannot register executable code or tools.
- **Model providers:** OpenAI-compatible Chat Completions endpoints for OpenAI, Groq, Together AI, OpenRouter, local Ollama and a custom endpoint. Provider credentials are read from environment variables and never returned by provider discovery.
- **Memory:** optional task summaries are stored in .orix/agent-memory.jsonl as a bounded, append-only SHA-256 hash chain. A task can opt out with remember: false. Memory is local unless a later model request explicitly includes selected memory summaries in its provider prompt.
- **Approval-gated automation:** plans can contain only inspect_file, scan_directory and scan_project. They are inert until approved. Approval returns a one-time token; execution consumes it and saves bounded JSON results under .orix/agent-automation-output/.

## Model configuration

No model key or network request is required to install or use ORIX's existing static-analysis features. Agent model requests happen only when run_agent_task() is called or orix.agents.run is invoked.

Set one provider key in the process environment:

| Provider | Environment | Default model |
|---|---|---|
| OpenAI | OPENAI_API_KEY | gpt-4o-mini |
| Groq | GROQ_API_KEY | llama-3.3-70b-versatile |
| Together AI | TOGETHER_API_KEY | meta-llama/Llama-3.3-70B-Instruct-Turbo |
| OpenRouter | OPENROUTER_API_KEY | openai/gpt-4o-mini |
| Ollama | no key; loopback only | llama3.2 |
| Custom | ORIX_AI_BASE_URL, ORIX_AI_MODEL, optional ORIX_AI_API_KEY | explicitly configured |

Generic overrides are ORIX_AI_MODEL, ORIX_AI_BASE_URL and ORIX_AI_API_KEY. Provider-specific overrides use ORIX_<PROVIDER>_MODEL, ORIX_<PROVIDER>_BASE_URL and ORIX_<PROVIDER>_API_KEY. Model endpoints must use HTTPS unless they are loopback. Redirects are rejected to prevent credentials being forwarded to another origin.

**Credential binding.** An API key taken from the environment is sent only to the provider's own endpoint, to a loopback address, or to an endpoint the operator configured for that provider (ORIX_<PROVIDER>_BASE_URL). It is refused for a base_url chosen by the caller (for example an MCP client), and a vendor key such as OPENAI_API_KEY is refused on the generic ORIX_AI_BASE_URL. A caller that wants a different host must pass api_key together with base_url. This is covered by regression tests; it is a guard in ORIX, not a substitute for choosing trustworthy endpoints.

The Ollama endpoint defaults to http://127.0.0.1:11434/v1. Start Ollama separately and pull a model that fits the available machine memory. ORIX does not install models or start a daemon.

## Per-specialist provider routing

The task-level provider is used by the planner and final synthesizer. Each selected specialist can independently override its provider with `role_providers` and its model with `role_models`. For example, route the security reviewer to local Ollama while keeping the planner, analyst and synthesizer on Groq. Every route is validated before the first provider request so missing credentials or invalid endpoints fail before model work begins. Route metadata is returned without credentials.

## Programmatic API

    import {
      list_agent_providers,
      list_agent_roles,
      list_agent_skills,
      run_agent_task,
      read_agent_memory,
      create_automation_plan,
      approve_automation_plan,
      execute_automation_plan,
    } from '@orix/cli/agents';

    console.log(list_agent_providers());
    console.log(list_agent_roles());
    console.log(await list_agent_skills({ workspace: process.cwd() }));

    const result = await run_agent_task({
      workspace: process.cwd(),
      task: 'Review this release plan for security and test gaps.',
      provider: 'ollama',
      model: 'llama3.2',
      roles: ['analyst', 'security_reviewer', 'test_engineer'],
    });
    console.log(result.final);

    const plan = await create_automation_plan({
      workspace: process.cwd(),
      title: 'Review two local inputs',
      steps: [{ action: 'inspect_file', path: 'sample.bin' }],
    });
    // Approval is a separate operator action. Do not put the token in logs or shared reports.
    const approval = await approve_automation_plan({
      workspace: process.cwd(),
      plan_id: plan.plan_id,
      approved_by: 'local-operator',
    });
    const execution = await execute_automation_plan({
      workspace: process.cwd(),
      plan_id: plan.plan_id,
      approval_token: approval.approval_token,
    });
    console.log(execution.results);

The provider fetch_impl can be injected in tests. Agent output is advisory, not proof. Verify important claims independently.

## Workspace skills

Create a UTF-8 JSON file in .orix/skills/<skill-id>.json:

    {
      "id": "release-risk-review",
      "name": "Release Risk Review",
      "description": "Review a release candidate for operational risks.",
      "role": "security_reviewer",
      "instructions": "Check rollback, data migration, secrets, permissions and failure recovery."
    }

Manifests are bounded to 16 KiB, at most 40 directory entries and strict fields. No JavaScript, dynamic imports, shell commands or provider executable hooks are loaded.

## Memory integrity

Each memory event includes sequence number, previous digest, timestamp, task ID, task summary and its own SHA-256 digest. Reads verify the entire chain. Corrupt, linked or over-limit files fail closed; ORIX never silently repairs history.

What this detects: an edit, insertion or deletion in the middle of the history that leaves the chain inconsistent. What it does not detect: a consistent rewrite of the whole file, or removal of the most recent records, because digests are unkeyed and the chain head is not stored anywhere else. It is local tamper evidence for accidental or partial changes, not a digital signature, encryption, trusted timestamp or multi-user access-control system. Do not store passwords, API keys, tokens or sensitive personal data in task memory.

## Automation policy

Automation currently has a deliberately small static-analysis allowlist:

| Action | Behavior |
|---|---|
| inspect_file | Read-only bounded artifact inspection |
| scan_directory | Bounded directory inventory and static inspection |
| scan_project | Bounded source and manifest inventory |

No arbitrary shell, subprocess, target execution, browser navigation, network request, package script, file deletion or source-code editing is exposed. A plan is created as pending_approval, an operator explicitly approves it, and execution requires its one-time approval token. A completed/failed plan cannot be run again with that token. Every step result is written as a new file; existing step outputs are never overwritten.

**What the approval gate is, and is not.** The token proves that the caller of execute holds the token returned by approve. It is not identity proof and it is not a separation between a human operator and the calling program. The MCP tools let one client create, approve and execute a plan, and approve returns the token to that same client, so a prompt-injected or misbehaving client can approve its own plan. The allowlist above (read-only, bounded, no execution) is what limits the impact. Treat approval as a guard against accidental runs, not as protection against the client itself. A stronger design would require approval through a channel the model cannot reach, for example a local CLI confirmation; that is not implemented. The plan digest is an unkeyed SHA-256, so anyone who can write files under .orix/ can forge it.

## Files ORIX writes

Under the workspace's .orix/ directory ORIX creates and modifies:

- agent-memory.jsonl: appended to (existing records are not rewritten).
- agent-automation/<id>.json: created, then replaced on each status change (write to a temporary file, then rename).
- agent-automation-output/<id>-NN.json: created, never overwritten.
- Short-lived .lock and .tmp files next to the above. A lock left behind by a crashed process is removed automatically once it is older than ten minutes and its recorded process no longer exists; fresh, unreadable or live-owner locks are never removed. A failed plan save can leave a .tmp file, which is safe to delete. A plan whose process crashed mid-execution can stay in the running state and must be recreated.

Nothing outside .orix/ is written.

## Security and privacy boundaries

- The model provider receives the task, context and selected memory excerpts. Do not send secrets, customer data or private artifacts unless that provider and data transfer are approved for your use.
- ORIX does not upload inspected files as part of the agent API. It sends only explicit text task/context/memory fields to the model endpoint.
- Agent output is untrusted model content. It is not automatically executed, committed or treated as evidence.
- Model provider calls are network operations; they are never made by static parsing, agents.providers, skill discovery or memory reads.
- Built-in and custom skills cannot add executable tools.
- The current system is a bounded sequential/parallel prompt orchestration layer, not a fully autonomous computer-use agent or autonomous software engineer.
- No background worker, scheduler, webhook listener, remote memory service or multi-user approval console is shipped.
- Provider timeout, output, role count, prompt size, memory size and automation step count have explicit ceilings.

## CLI and MCP

The public programmatic API and MCP tools expose provider discovery, role/skill discovery, explicit agent runs, memory reads and the approval-plan lifecycle. The CLI is the local operator interface. See docs/MCP.md and docs/CLI.md for exact commands and schemas.

## Validation

The agent test suite covers provider secret redaction, key-to-endpoint binding, skills loading, multi-agent request fan-out, memory-chain tampering of a single record, approval requirements, one-time execution, action allowlisting, path traversal, clear-text remote endpoint rejection, stale and fresh lock handling, symlinked memory files and routing CLI flags. `tests/agents-provider-limits.test.mjs` additionally covers redirect rejection, declared and streamed oversized provider response bodies, request timeout/cancellation, and non-2xx error-body redaction. Whole-file memory rewrites and removal of the latest records remain undetectable without an external authenticated chain-head anchor; this is a documented integrity limit, not a tested prevention guarantee.
