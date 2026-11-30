# ORIX MCP Integration

ORIX currently negotiates MCP protocol version `2025-03-26` over stdio. The newer `2026-07-28` specification is a research target, not a compatibility claim. HTTP transport and remote authorization are not implemented; stdio clients should use credentials from their local environment rather than the HTTP OAuth flow. See the [implemented protocol](https://modelcontextprotocol.io/specification/2025-03-26) and [authorization guidance](https://modelcontextprotocol.io/specification/2025-03-26/basic/authorization).

ORIX includes a dependency-free Model Context Protocol server using the standard input/output transport.



The `orix.rizin_functions` tool accepts an optional `executable_args` array (up to 16 literal strings) for explicitly selected wrapper executables. Values are prepended to Rizin's argv without shell evaluation and remain subject to the bounded provider process runner.
## Start

From the repository root:

```bash
node ./src/mcp.mjs
```

Configure an MCP client with command `node`, one argument containing the absolute path to `src/mcp.mjs`, and the repository root as its working directory. Keep standard output dedicated to MCP JSON-RPC messages. The server writes diagnostics to standard error.

## Tools

| Tool | Input | Result |
|---|---|---|
| `orix.inspect_file` | `path`, optional read/file MiB and string limits | Versioned artifact report with complete-file SHA-256 |
| `orix.rizin_functions` | Workspace-confined `path`, explicit `executable`, optional function/address/instruction/decompile/time/output limits | Rizin function inventory, address-scoped assembly disassembly and optional rz-ghidra pseudocode with SHA-256 provenance |
| `orix.scan_directory` | `path`, optional file/entry/depth/concurrency limits | Bounded directory scan and artifact reports |
| `orix.scan_project` | `path`, optional file/entry/depth limits | Project inventory, manifests, imports and symbol candidates |
| `orix.analyze_architecture` | `path`, optional inventory and graph limits | Static source-import graph with entry-point candidates, cycles, reachability, hotspots and explicit limitations |
| `orix.analyze_har` | `path`, optional `max_entries` and `max_hosts` | Offline HAR 1.2 request metadata, bounded host/status/timing summaries and evidence-linked review findings |
| `orix.analyze_android_package` | Workspace-confined `path`, optional archive/file/DEX limits | Offline APK/AAB ZIP inventory, bounded APK binary-XML manifest metadata and stored/raw-DEFLATE DEX metadata with per-entry/aggregate byte ceilings; no filesystem extraction, AAB protobuf decode or cryptographic signature verification |
| `orix.formats` | No arguments | Recognized signatures and parser capability metadata |
| `orix.capabilities` | No arguments | Source-backed implemented/partial/planned inventory, format registry, provider declarations and explicit boundaries |
| `orix.compare_reports` | `baseline_path`, `current_path` | Deterministic artifact/scan comparison, SHA-256 deltas and indicator changes |
| `orix.ledger.verify` | `path` | Evidence-ledger chain verification |
| `orix.ledger.list` | `path` | Verified evidence-ledger records |
| `orix.ledger.append` | `path`, event `type`, JSON object `payload` | Workspace-confined append receipt for the hash-chained ledger |
| `orix.case.create` | `workspace`, `title`, optional `description` | Create a persistent local case without copying sample bytes |
| `orix.case.get` | `workspace`, `action` (`list`, `show`, `verify`), optional `case_id` | List/retrieve cases or verify their event chains |
| `orix.case.mutate` | `workspace`, `case_id`, action-specific fields | Add artifact references, analysis reports, findings, notes, relationships and lifecycle transitions |
| `orix.case.exchange` | `workspace`, `action` (`export`, `import`), `path`, optional `case_id` | Export/import unsigned portable case directories after digest and event-chain checks |
| \`orix.agents.roles\` | No arguments | Supported planner/specialist role catalog |
| \`orix.agents.skills\` | Workspace path | Built-in and workspace JSON instruction skills; no executable skill loading |
| \`orix.agents.providers\` | No arguments | OpenAI-compatible provider configuration status; never returns credentials or probes the endpoint |
| \`orix.agents.run\` | Workspace, task, optional provider/model/roles/context | Planner + bounded specialist fan-out + synthesizer; model call is explicit network opt-in and may append task memory |
| \`orix.agents.memory\` | Workspace, optional result limit | Verified local memory-chain state and recent events |
| \`orix.automation.plan.create\` | Workspace, title, allowlisted steps | Creates an inert pending-approval automation plan |
| \`orix.automation.plan.approve\` | Workspace, plan ID, approver label | Records explicit approval and returns a one-time capability token |
| \`orix.automation.plan.execute\` | Workspace, plan ID, approval token | Executes only bounded static inspect/scan actions and writes new JSON reports |
| \`orix.automation.plan.get\` | Workspace, plan ID | Reads plan status without exposing the approval token |

The server advertises only its implemented `tools` capability; resource and prompt catalogs are not exposed. Each stdio connection enforces the MCP lifecycle: only `ping` is accepted before initialization, tool requests remain blocked until the client sends `notifications/initialized`, and duplicate initialization is rejected. It negotiates the requested protocol version when it supports it and otherwise reports its supported version (`2025-03-26`). Initialize requests require `protocolVersion`, `capabilities` and `clientInfo.name/version`. JSON-RPC request IDs are restricted to strings or finite numbers; malformed request envelopes and malformed `tools/call` parameters receive protocol-level errors. Valid notifications never receive responses. Batches are processed sequentially with a 100-message ceiling; notification replies are omitted, empty batches are rejected, and `initialize` is rejected inside a batch. Each stdio server instance also limits tool execution to 60 calls per 60-second window by default; `start_mcp_server({ max_tool_calls_per_minute })` can set a value from 1 to 10,000. Protocol pings and tool discovery are not counted against this limit.

The `orix.capabilities` tool derives its format list from the live parser registry and its MCP tool list from the same definitions returned by `tools/list`; it does not probe provider executables or perform network access.

Every tool validates its input server-side against the same schema advertised by `tools/list`. Output is capped at 2 MiB per tool response; reduce scan limits if a result exceeds the cap.

Tool definitions also publish MCP safety annotations. Inspection, inventory, comparison, case reads and ledger reads are marked read-only; case creation/mutation/exchange and ledger append are state-changing operations. These annotations are client-facing hints, not an authorization boundary. Workspace confinement and server-side validation remain authoritative.

## Security boundary

- Static analysis tools do not execute target code. Android package analysis reads only a workspace-confined APK/AAB, expands selected stored/raw-DEFLATE manifest and DEX entries in memory under per-entry/aggregate byte ceilings, reports duplicate ZIP paths and avoids parsing ambiguous duplicate manifests/DEX names, decodes bounded APK binary-XML metadata, and checks local-header/central-directory metadata and CRC before parsing. AAB protobuf manifests/resources and package signatures are not verified. Case creation, case mutations and bundle exchange are explicit workspace-confined writes; HAR analysis remains offline and does not replay requests or export payload/header/query values. The Rizin tool is marked as an external-process operation: it starts the user-selected executable with fixed arguments, which has the same OS permissions as the account and is not sandboxed. Use only trusted Rizin/plugin installations. The inspected target file and project code are not executed.
- Agent model requests are explicit network operations. The model receives the task, supplied context and recent memory excerpts; provider discovery, skill discovery and memory reads do not contact model providers.
- Agent roles and custom skills produce advisory text only. They cannot invoke shell commands, execute inspected samples, write source code or add executable tools.
- Automation plans allow only workspace-confined static inspect/scan actions. Creating a plan does not execute it; approval and a one-time token are required before execution. Output files are created with no-overwrite semantics.
- No shell command-string, arbitrary command-argument, remote URL or network-request tool is exposed. `orix.rizin_functions` is the explicit exception that launches a user-selected Rizin executable with fixed adapter arguments; it is not a sandbox and has the same OS permissions as its account.
- Symlinks are not followed by the underlying scanners.
- Existing parser, traversal and file-size limits remain active.
- Tool output is JSON text in MCP content blocks. Errors are returned with `isError: true`. Comparison reads each report through a no-follow, 64 MiB-bounded file reader and never rescans the original artifacts.
- Ledger append is explicit, workspace-confined and serialized through the ledger writer lock; records are hash-chained and size-bounded.
- Input frames are streamed with a 4 MiB maximum; tool responses are capped at 2 MiB.

Architecture analysis uses only the scanner's resolved local-import graph. It is not compiler-backed, a runtime call graph, or proof that a module is dead code. Its default graph ceilings are 4,000 nodes, 8,000 edges and 25 hotspots to keep ordinary responses within the transport budget; callers can request higher limits up to the tool schema ceilings. Its limits are independently bounded before the result is returned.

MCP is a transport adapter over ORIX's existing public analysis functions; it does not fork or reimplement parsers.
