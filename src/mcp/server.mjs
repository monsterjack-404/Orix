// JavaScript, src/mcp/server.mjs, Node.js 20+, bounded static-analysis Model Context Protocol stdio server.

import path from 'node:path';
import { inspect_file } from '../core/inspect.mjs';
import { analyze_har_file } from '../network/har.mjs';
import { analyze_android_package_file } from '../android/package.mjs';
import {
  list_agent_providers,
  list_agent_roles,
  list_agent_skills,
  run_agent_task,
  read_agent_memory,
  create_automation_plan,
  approve_automation_plan,
  execute_automation_plan,
  get_automation_plan,
} from '../agents/system.mjs';
import { scan_directory } from '../analyzer/scan.mjs';
import { scan_project } from '../project/intelligence.mjs';
import { analyze_project_architecture } from '../project/architecture.mjs';
import { list_format_capabilities } from '../formats/index.mjs';
import { build_capability_report } from '../capabilities/registry.mjs';
import { verify_ledger, list_ledger, append_ledger } from '../evidence/ledger.mjs';
import { create_case, list_cases, get_case, verify_case, add_case_artifact, record_case_analysis, add_case_finding, change_case_finding_status, add_case_note, add_case_relationship, change_case_status, export_case_bundle, import_case_bundle } from '../cases/store.mjs';
import { compare_reports } from '../analyzer/compare.mjs';
import { analyze_rizin_functions } from '../providers/rizin.mjs';
import { normalize_error } from '../core/errors.mjs';
import { TextDecoder } from 'node:util';
import {
  configured_workspace_roots,
  resolve_workspace_path,
  resolve_workspace_output,
  read_workspace_json,
} from './security.mjs';

export const MCP_PROTOCOL_VERSION = '2025-03-26';
export const MCP_MAX_LINE_BYTES = 4 * 1024 * 1024;
export const MCP_MAX_RESULT_BYTES = 2 * 1024 * 1024;
export const MCP_MAX_BATCH_MESSAGES = 100;
export const MCP_TOOL_CALLS_PER_MINUTE = 60;
export const MCP_TOOL_RATE_LIMIT_WINDOW_MS = 60 * 1000;

const integer = (description, maximum, minimum = 0) => ({ type: 'integer', minimum, maximum, description });
const path_schema = {
  type: 'object',
  properties: { path: { type: 'string', minLength: 1 } },
  required: ['path'],
  additionalProperties: false,
};

export const ORIX_MCP_TOOLS = Object.freeze([
  {
    name: 'orix.inspect_file',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Statically inspect one regular file. Hashes complete bytes, parses a bounded prefix, and never executes the target.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        max_read_mib: integer('Maximum prefix bytes parsed, in MiB.', 512, 1),
        max_file_mib: integer('Maximum complete file size hashed, in MiB.', 2048, 1),
        max_strings: integer('Maximum extracted strings.', 100000),
        extract_strings: { type: 'boolean' },
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.rizin_functions',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Use an explicitly selected Rizin executable to enumerate functions, disassemble a bounded instruction window and optionally request rz-ghidra pseudocode. The target is never executed; Rizin and its optional decompiler plugin must be installed separately.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        executable: { type: 'string', minLength: 1, maxLength: 4096 },
        executable_args: { type: 'array', maxItems: 16, items: { type: 'string', maxLength: 32768 }, description: 'Optional literal argv prefix passed to the selected executable without shell evaluation.' },
        max_functions: integer('Maximum Rizin functions retained.', 100000, 1),
        address: { type: 'string', minLength: 1, maxLength: 18, pattern: '^(?:0x[0-9a-fA-F]{1,14}|[0-9]{1,16})$' },
        max_instructions: integer('Maximum instructions in the optional disassembly window.', 1000, 1),
        decompile: { type: 'boolean', description: 'Request optional rz-ghidra pseudocode decompilation at the supplied function entry address.' },
        timeout_ms: integer('Total provider workflow deadline in milliseconds.', 60000, 1),
        max_output_kib: integer('Aggregate stdout/stderr capture budget in KiB.', 8192, 1),
      },
      required: ['path', 'executable'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.scan_directory',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Inventory and statically inspect a directory with bounded traversal and concurrency. Symlinks are skipped.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        max_files: integer('Maximum files inspected.', 1000000, 1),
        max_entries: integer('Maximum directory entries examined.', 10000000, 1),
        max_depth: integer('Maximum traversal depth.', 256),
        concurrency: integer('Maximum concurrent file inspections.', 32, 1),
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.scan_project',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Build a bounded source, manifest, import and symbol inventory without running project code, scripts, builds or tests.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        max_files: integer('Maximum source files.', 1000000, 1),
        max_entries: integer('Maximum entries examined.', 10000000, 1),
        max_depth: integer('Maximum traversal depth.', 256),
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.analyze_architecture',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Build a bounded source-import graph and report entry-point candidates, circular dependencies, reachability, isolated modules and external imports. Uses static inventory only; it never executes project code.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        max_files: integer('Maximum source files inventoried.', 50000, 1),
        max_entries: integer('Maximum project entries examined.', 200000, 1),
        max_depth: integer('Maximum traversal depth.', 24),
        max_nodes: integer('Maximum graph nodes analyzed.', 50000, 1),
        max_edges: integer('Maximum graph edges analyzed.', 250000, 1),
        max_hotspots: integer('Maximum connectivity hotspots returned.', 100, 1),
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.analyze_har',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Analyze a workspace-confined HAR 1.2 capture offline. Returns bounded request metadata, host/status/timing summaries and review findings; does not export request/response bodies or secret header/query values.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        max_entries: integer('Maximum HAR transactions analyzed.', 100000, 1),
        max_hosts: integer('Maximum distinct hosts returned.', 10000, 1),
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.analyze_android_package',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Analyze a workspace-confined APK/AAB offline. Inventories bounded safe ZIP entries, expands selected stored/raw-DEFLATE manifest and DEX entries in memory under per-entry and aggregate byte ceilings, decodes bounded APK binary-XML manifest metadata, and inventories native-library paths and signing-block IDs. Does not extract entries to disk, execute app code, decode AAB protobuf manifests or cryptographically verify signatures.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        max_file_mib: integer('Maximum APK/AAB file size in MiB.', 1024, 1),
        max_archive_entries: integer('Maximum safe ZIP entries included in the report.', 50000, 1),
        max_dex_entries: integer('Maximum DEX entries inspected.', 256, 1),
        max_dex_entry_mib: integer('Maximum size of one DEX entry in MiB.', 512, 1),
        max_dex_total_mib: integer('Maximum aggregate DEX bytes inspected in MiB.', 1024, 1),
        max_dex_output_items: integer('Maximum strings, types and classes returned per DEX entry.', 10000, 1),
      },
      required: ['path'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.formats',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'List recognized signatures and structural parser capabilities.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'orix.capabilities',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Return the source-backed ORIX capability inventory, including implemented, partial and planned boundaries.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'orix.compare_reports',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Compare two previously generated artifact or directory-scan JSON reports by normalized path, SHA-256 and indicator deltas. Does not rescan either path.',
    inputSchema: {
      type: 'object',
      properties: {
        baseline_path: { type: 'string', minLength: 1 },
        current_path: { type: 'string', minLength: 1 },
      },
      required: ['baseline_path', 'current_path'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.ledger.verify',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Verify sequence, canonical record hashes and previous-hash links in a workspace-confined local evidence ledger.',
    inputSchema: path_schema,
  },
  {
    name: 'orix.ledger.list',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Read and validate all records in a workspace-confined local evidence ledger.',
    inputSchema: path_schema,
  },
  {
    name: 'orix.ledger.append',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Append a typed evidence event to a workspace-confined, hash-chained local ledger.',
    inputSchema: {
      type: 'object',
      properties: {
        path: { type: 'string', minLength: 1 },
        type: { type: 'string', minLength: 2, maxLength: 80, pattern: '^[a-z][a-z0-9_.-]{1,79}$' },
        payload: { type: 'object' },
      },
      required: ['path', 'type', 'payload'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.case.create',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Create a persistent local investigation case with an append-only hash-chained event history. Source artifact bytes are not copied.',
    inputSchema: { type: 'object', properties: { workspace: { type: 'string', minLength: 1 }, title: { type: 'string', minLength: 1, maxLength: 200 }, description: { type: 'string', maxLength: 4000 } }, required: ['workspace','title'], additionalProperties: false },
  },
  {
    name: 'orix.case.get',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'List, retrieve or verify local cases. Case reads reconstruct and validate the append-only event chain.',
    inputSchema: { type: 'object', properties: { workspace: { type: 'string', minLength: 1 }, action: { type: 'string', enum: ['list','show','verify'] }, case_id: { type: 'string', minLength: 36, maxLength: 36 }, max_cases: integer('Maximum cases listed.', 1000, 1) }, required: ['workspace','action'], additionalProperties: false },
  },
  {
    name: 'orix.case.mutate',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Append a bounded case mutation: register artifact, record analysis, add finding/note/relationship, or change case/finding lifecycle state.',
    inputSchema: { type: 'object', properties: { workspace: { type: 'string', minLength: 1 }, case_id: { type: 'string', minLength: 36, maxLength: 36 }, action: { type: 'string', enum: ['add_artifact','record_analysis','add_finding','add_note','relationship','finding_status','status'] }, path: { type: 'string', minLength: 1 }, report_path: { type: 'string', minLength: 1 }, tool: { type: 'string', maxLength: 100 }, tool_version: { type: 'string', maxLength: 100 }, rule_id: { type: 'string', maxLength: 160 }, title: { type: 'string', maxLength: 300 }, summary: { type: 'string', maxLength: 2000 }, severity: { type: 'string', enum: ['critical','high','medium','low','info','unknown'] }, confidence: { type: 'string', enum: ['observed','derived','heuristic','unknown'] }, artifact_id: { type: 'string', maxLength: 100 }, run_id: { type: 'string', minLength: 36, maxLength: 36 }, text: { type: 'string', maxLength: 5000 }, finding_id: { type: 'string', minLength: 36, maxLength: 36 }, status: { type: 'string', enum: ['open','in_review','closed','triaged','confirmed','false_positive','accepted_risk','resolved'] }, reason: { type: 'string', maxLength: 1000 }, from_type: { type: 'string', maxLength: 20 }, from_id: { type: 'string', maxLength: 200 }, to_type: { type: 'string', maxLength: 20 }, to_id: { type: 'string', maxLength: 200 }, relation: { type: 'string', maxLength: 80 } }, required: ['workspace','case_id','action'], additionalProperties: false },
  },
  {
    name: 'orix.case.exchange',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Export or import a portable case directory after validating member digests and the event chain. Bundles are unsigned and do not embed source samples.',
    inputSchema: { type: 'object', properties: { workspace: { type: 'string', minLength: 1 }, case_id: { type: 'string', minLength: 36, maxLength: 36 }, action: { type: 'string', enum: ['export','import'] }, path: { type: 'string', minLength: 1 } }, required: ['workspace','action','path'], additionalProperties: false },
  },
  {
    name: 'orix.agents.roles',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'List the bounded specialist roles available to the local multi-agent orchestrator.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'orix.agents.skills',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'List built-in and workspace JSON instruction skills. Skill manifests cannot load executable code.',
    inputSchema: { type: 'object', properties: { workspace: { type: 'string', minLength: 1 } }, required: ['workspace'], additionalProperties: false },
  },
  {
    name: 'orix.agents.providers',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'List OpenAI-compatible model endpoints and credential readiness without exposing API keys or probing services.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'orix.agents.run',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    description: 'Run a planner, independent specialist agents and a synthesizer using an explicitly configured model provider. Sends task/context and selected memory to that provider. No shell or target execution is available.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', minLength: 1 },
        task: { type: 'string', minLength: 1, maxLength: 12000 },
        provider: { type: 'string', enum: ['openai','groq','together','openrouter','ollama','custom'] },
        model: { type: 'string', minLength: 1, maxLength: 200 },
        base_url: { type: 'string', minLength: 8, maxLength: 2048 },
        roles: { type: 'array', minItems: 1, maxItems: 6, uniqueItems: true, items: { type: 'string', enum: ['researcher','analyst','security_reviewer','architect','test_engineer','writer'] } },
        skill_overrides: { type: 'object' },
        role_providers: { type: 'object', maxProperties: 6, additionalProperties: { type: 'string', enum: ['openai','groq','together','openrouter','ollama','custom'] } },
        role_models: { type: 'object', maxProperties: 6, additionalProperties: { type: 'string', minLength: 1, maxLength: 200 } },
        context: { type: 'string', maxLength: 24000 },
        max_parallel_agents: integer('Maximum concurrent specialist model requests.', 6, 1),
        timeout_ms: integer('Per-request timeout in milliseconds.', 120000, 1000),
        max_output_tokens: integer('Maximum tokens requested per model completion.', 4096, 64),
        remember: { type: 'boolean' },
      },
      required: ['workspace','task'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.agents.memory',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Verify and read a bounded selection of the local agent-memory hash chain.',
    inputSchema: { type: 'object', properties: { workspace: { type: 'string', minLength: 1 }, limit: integer('Maximum recent memory events returned.', 50, 1) }, required: ['workspace'], additionalProperties: false },
  },
  {
    name: 'orix.automation.plan.create',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Create a pending-approval workflow containing only offline inspect_file, scan_directory or scan_project actions. This creates a plan but executes nothing.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', minLength: 1 },
        title: { type: 'string', minLength: 1, maxLength: 200 },
        steps: {
          type: 'array', minItems: 1, maxItems: 8,
          items: { type: 'object', properties: {
            action: { type: 'string', enum: ['inspect_file','scan_directory','scan_project'] },
            path: { type: 'string', minLength: 1, maxLength: 2048 },
            max_files: integer('Maximum files.', 100000, 1),
            max_entries: integer('Maximum entries.', 500000, 1),
            max_depth: integer('Maximum depth.', 64, 0),
          }, required: ['action','path'], additionalProperties: false },
        },
      },
      required: ['workspace','title','steps'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.automation.plan.approve',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Explicitly approve one pending automation plan. Returns a one-time approval token that must be protected.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', minLength: 1 },
        plan_id: { type: 'string', minLength: 36, maxLength: 36 },
        approved_by: { type: 'string', minLength: 1, maxLength: 120 },
      },
      required: ['workspace','plan_id','approved_by'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.automation.plan.execute',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
    description: 'Execute a previously approved one-time plan using only the static-analysis action allowlist; stores new JSON reports without overwriting files.',
    inputSchema: {
      type: 'object',
      properties: {
        workspace: { type: 'string', minLength: 1 },
        plan_id: { type: 'string', minLength: 36, maxLength: 36 },
        approval_token: { type: 'string', minLength: 72, maxLength: 72 },
      },
      required: ['workspace','plan_id','approval_token'],
      additionalProperties: false,
    },
  },
  {
    name: 'orix.automation.plan.get',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Read the state and integrity digest of a local automation plan without returning its approval capability token.',
    inputSchema: {
      type: 'object',
      properties: { workspace: { type: 'string', minLength: 1 }, plan_id: { type: 'string', minLength: 36, maxLength: 36 } },
      required: ['workspace','plan_id'],
      additionalProperties: false,
    },
  },
]);

function is_request_id(value) {
  return typeof value === 'string' || (typeof value === 'number' && Number.isFinite(value));
}

function is_json_object(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function consume_tool_call_budget(rate_limit) {
  if (!rate_limit) return true;
  const now = Date.now();
  if (now - rate_limit.window_started_at >= rate_limit.window_ms) {
    rate_limit.window_started_at = now;
    rate_limit.calls = 0;
  }
  if (rate_limit.calls >= rate_limit.max_calls) return false;
  rate_limit.calls += 1;
  return true;
}

function jsonrpc_error(id, code, message, data = undefined) {
  return {
    jsonrpc: '2.0',
    id,
    error: { code, message, ...(data === undefined ? {} : { data }) },
  };
}

function tool_result(value) {
  const text = JSON.stringify(value);
  if (Buffer.byteLength(text, 'utf8') > MCP_MAX_RESULT_BYTES) {
    return {
      content: [{
        type: 'text',
        text: JSON.stringify({
          code: 'ORIX_MCP_RESULT_TOO_LARGE',
          message: 'Tool result exceeds the configured MCP output limit. Narrow the scan or reduce its limits.',
        }),
      }],
      isError: true,
    };
  }
  return { content: [{ type: 'text', text }], isError: false };
}

function validate_arguments(name, value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new TypeError('Tool arguments must be a JSON object');
  }
  const tool = ORIX_MCP_TOOLS.find(item => item.name === name);
  if (!tool) throw new TypeError('Unknown ORIX tool: ' + name);
  const properties = tool.inputSchema.properties ?? {};
  for (const required of tool.inputSchema.required ?? []) {
    if (!Object.hasOwn(value, required)) throw new TypeError('Missing required tool argument: ' + required);
  }
  for (const [key, item] of Object.entries(value)) {
    const schema = properties[key];
    if (!schema) throw new TypeError('Unknown tool argument: ' + key);
    if (schema.enum && !schema.enum.some(allowed => Object.is(allowed, item))) {
      throw new TypeError(key + ' must be one of the declared values: ' + schema.enum.join(', '));
    }
    if (schema.type === 'string') {
      if (typeof item !== 'string' || item.length < (schema.minLength ?? 0) || item.length > (schema.maxLength ?? Infinity)) {
        throw new TypeError(key + ' must be a string within its declared length bounds');
      }
      if (schema.pattern && !new RegExp(schema.pattern).test(item)) throw new TypeError(key + ' does not match its required pattern');
    }
    if (schema.type === 'array') {
      if (!Array.isArray(item) ||
          item.length < (schema.minItems ?? 0) ||
          item.length > (schema.maxItems ?? Infinity)) {
        throw new TypeError(key + ' must be an array within its declared item limits');
      }
      if (schema.uniqueItems && new Set(item.map(entry => JSON.stringify(entry))).size !== item.length) {
        throw new TypeError(key + ' must not contain duplicate items');
      }
      if (schema.items?.enum && item.some(entry => !schema.items.enum.some(allowed => Object.is(allowed, entry)))) {
        throw new TypeError(key + ' contains an item outside its declared values');
      }
      if (schema.items?.type === 'string') {
        for (const entry of item) {
          if (typeof entry !== 'string' ||
              entry.length < (schema.items.minLength ?? 0) ||
              entry.length > (schema.items.maxLength ?? Infinity)) {
            throw new TypeError(key + ' entries must be strings within their declared length bounds');
          }
        }
      }
    }
    if (schema.type === 'boolean' && typeof item !== 'boolean') throw new TypeError(key + ' must be a boolean');
    if (schema.type === 'integer' && (!Number.isSafeInteger(item) || item < schema.minimum || item > schema.maximum)) {
      throw new TypeError(key + ' must be an integer between ' + schema.minimum + ' and ' + schema.maximum);
    }
    if (schema.type === 'object' && (!item || typeof item !== 'object' || Array.isArray(item))) {
      throw new TypeError(key + ' must be an object');
    }
  }
}

export async function call_orix_tool(name, args = {}, options = {}) {
  validate_arguments(name, args);
  const roots = options.roots ?? configured_workspace_roots(options.environment);
  switch (name) {
    case 'orix.case.create': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      return create_case(workspace.path, { title: args.title, description: args.description ?? '' }, { reject_hardlinks: true });
    }
    case 'orix.case.get': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      if (!['list', 'show', 'verify'].includes(args.action)) throw new TypeError('Case get action must be list, show or verify');
      if (args.action === 'list') return list_cases(workspace.path, { max_cases: args.max_cases, reject_hardlinks: true });
      if (!args.case_id) throw new TypeError('Case show and verify require case_id');
      if (args.action === 'show') return get_case(workspace.path, args.case_id, { reject_hardlinks: true });
      return verify_case(workspace.path, args.case_id, { reject_hardlinks: true });
    }
    case 'orix.case.mutate': {
      if (!['add_artifact','record_analysis','add_finding','add_note','relationship','finding_status','status'].includes(args.action)) throw new TypeError('Unsupported case mutation action');
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      if (args.action === 'add_artifact') {
        const target = await resolve_workspace_path(args.path, roots, { kind: 'file' });
        return add_case_artifact(workspace.path, args.case_id, target.path, { reject_hardlinks: true });
      }
      if (args.action === 'record_analysis') {
        const target = await resolve_workspace_path(args.report_path, roots, { kind: 'file' });
        const report = await read_workspace_json(target.path, roots, { max_bytes: 2 * 1024 * 1024 });
        return record_case_analysis(workspace.path, args.case_id, { report, tool: args.tool ?? 'orix', tool_version: args.tool_version ?? null }, { reject_hardlinks: true });
      }
      if (args.action === 'add_finding') return add_case_finding(workspace.path, args.case_id, args, { reject_hardlinks: true });
      if (args.action === 'add_note') return add_case_note(workspace.path, args.case_id, args.text, {}, { reject_hardlinks: true });
      if (args.action === 'finding_status') return change_case_finding_status(workspace.path, args.case_id, args.finding_id, args.status, args.reason ?? '', { reject_hardlinks: true });
      if (args.action === 'status') return change_case_status(workspace.path, args.case_id, args.status, args.reason ?? '', { reject_hardlinks: true });
      return add_case_relationship(workspace.path, args.case_id, args, { reject_hardlinks: true });
    }
    case 'orix.case.exchange': {
      if (!['export','import'].includes(args.action)) throw new TypeError('Case exchange action must be export or import');
      if (args.action === 'export' && !args.case_id) throw new TypeError('Case export requires case_id');
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      if (args.action === 'export') {
        const parent = await resolve_workspace_path(path.dirname(path.resolve(args.path)), roots, { kind: 'directory' });
        return export_case_bundle(workspace.path, args.case_id, path.join(parent.path, path.basename(args.path)), { reject_hardlinks: true });
      }
      const bundle = await resolve_workspace_path(args.path, roots, { kind: 'directory' });
      return import_case_bundle(workspace.path, bundle.path, { reject_hardlinks: true });
    }
    case 'orix.inspect_file': {
      const limits = {};
      if (args.max_read_mib !== undefined) limits.max_read_bytes = args.max_read_mib * 1024 * 1024;
      if (args.max_file_mib !== undefined) limits.max_file_bytes = args.max_file_mib * 1024 * 1024;
      if (args.max_strings !== undefined) limits.max_strings = args.max_strings;
      const target = await resolve_workspace_path(args.path, roots, { kind: 'file' });
      return inspect_file(target.path, { limits, extract_strings: args.extract_strings, reject_hardlinks: true });
    }
    case 'orix.rizin_functions': {
      const target = await resolve_workspace_path(args.path, roots, { kind: 'file' });
      return analyze_rizin_functions({
        input_path: target.path,
        reject_hardlinks: true,
        executable: args.executable,
        executable_args: args.executable_args,
        max_functions: args.max_functions ?? 1000,
        address: args.address,
        max_instructions: args.max_instructions ?? 100,
        decompile: args.decompile ?? false,
        timeout_ms: args.timeout_ms ?? 30_000,
        max_output_bytes: (args.max_output_kib ?? 2_048) * 1024,
      });
    }
    case 'orix.scan_directory': {
      const limits = {};
      if (args.max_files !== undefined) limits.max_scan_files = args.max_files;
      if (args.max_entries !== undefined) limits.max_scan_entries = args.max_entries;
      if (args.max_depth !== undefined) limits.max_scan_depth = args.max_depth;
      if (args.concurrency !== undefined) limits.max_scan_concurrency = args.concurrency;
      const target = await resolve_workspace_path(args.path, roots, { kind: 'directory' });
      return scan_directory(target.path, { limits });
    }
    case 'orix.scan_project': {
      const limits = {};
      if (args.max_files !== undefined) limits.max_files = args.max_files;
      if (args.max_entries !== undefined) limits.max_entries = args.max_entries;
      if (args.max_depth !== undefined) limits.max_depth = args.max_depth;
      const target = await resolve_workspace_path(args.path, roots, { kind: 'directory' });
      return scan_project(target.path, limits);
    }
    case 'orix.analyze_architecture': {
      const limits = {};
      if (args.max_files !== undefined) limits.max_files = args.max_files;
      if (args.max_entries !== undefined) limits.max_entries = args.max_entries;
      if (args.max_depth !== undefined) limits.max_depth = args.max_depth;
      const target = await resolve_workspace_path(args.path, roots, { kind: 'directory' });
      const project = await scan_project(target.path, limits);
      // Keep default MCP graph results comfortably below the 2 MiB transport
      // result ceiling. Callers can raise these ceilings explicitly when needed.
      return analyze_project_architecture(project, {
        max_nodes: args.max_nodes ?? 4000,
        max_edges: args.max_edges ?? 8000,
        max_hotspots: args.max_hotspots ?? 25,
      });
    }
    case 'orix.analyze_har': {
      const target = await resolve_workspace_path(args.path, roots, { kind: 'file' });
      return analyze_har_file(target.path, { max_entries: args.max_entries, max_hosts: args.max_hosts, reject_hardlinks: true });
    }
    case 'orix.analyze_android_package': {
      // resolve_workspace_path checks workspace confinement, symlinks and
      // hard-link counts before the Android parser reads the package bytes.
      const target = await resolve_workspace_path(args.path, roots, { kind: 'file' });
      return analyze_android_package_file(target.path, {
        max_file_bytes: args.max_file_mib === undefined ? undefined : args.max_file_mib * 1024 * 1024,
        max_archive_entries: args.max_archive_entries,
        max_dex_entries: args.max_dex_entries,
        max_dex_entry_bytes: args.max_dex_entry_mib === undefined ? undefined : args.max_dex_entry_mib * 1024 * 1024,
        max_dex_total_bytes: args.max_dex_total_mib === undefined ? undefined : args.max_dex_total_mib * 1024 * 1024,
        max_dex_output_items: args.max_dex_output_items,
      });
    }
    case 'orix.formats':
      return { schema_version: 'orix.formats.v1', formats: list_format_capabilities() };
    case 'orix.capabilities':
      return build_capability_report({
        mcp_protocol_version: MCP_PROTOCOL_VERSION,
        mcp_tools: ORIX_MCP_TOOLS,
      });
    case 'orix.compare_reports': {
      const baseline = await read_workspace_json(args.baseline_path, roots);
      const current = await read_workspace_json(args.current_path, roots);
      return compare_reports(baseline, current);
    }
    case 'orix.ledger.verify': {
      const target = await resolve_workspace_path(args.path, roots, { kind: 'file' });
      return verify_ledger(target.path, { reject_hardlinks: true });
    }
    case 'orix.ledger.list': {
      const target = await resolve_workspace_path(args.path, roots, { kind: 'file' });
      return list_ledger(target.path, { reject_hardlinks: true });
    }
    case 'orix.ledger.append': {
      const target = await resolve_workspace_output(args.path, roots);
      return append_ledger(target, { type: args.type, payload: args.payload }, { reject_hardlinks: true });
    }
    case 'orix.agents.roles':
      return { schema_version: 'orix.agent-roles.v1', roles: list_agent_roles() };
    case 'orix.agents.skills': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      return list_agent_skills({ workspace: workspace.path });
    }
    case 'orix.agents.providers':
      return { schema_version: 'orix.agent-providers.v1', providers: list_agent_providers({ environment: options.environment ?? process.env }) };
    case 'orix.agents.run': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      const provider = args.provider ?? (options.environment ?? process.env).ORIX_AI_PROVIDER;
      if (!provider) throw new TypeError('Choose provider or configure ORIX_AI_PROVIDER before running an agent task');
      return run_agent_task({
        workspace: workspace.path,
        task: args.task,
        provider,
        model: args.model,
        base_url: args.base_url,
        roles: args.roles,
        skill_overrides: args.skill_overrides ?? {},
        role_providers: args.role_providers ?? {},
        role_models: args.role_models ?? {},
        context: args.context ?? '',
        max_parallel_agents: args.max_parallel_agents ?? 3,
        timeout_ms: args.timeout_ms ?? 30000,
        max_output_tokens: args.max_output_tokens ?? 1200,
        remember: args.remember ?? true,
        environment: options.environment ?? process.env,
        fetch_impl: options.fetch_impl,
      });
    }
    case 'orix.agents.memory': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      const memory = await read_agent_memory(workspace.path);
      return { ...memory, records: memory.records.slice(- (args.limit ?? 20)) };
    }
    case 'orix.automation.plan.create': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      return create_automation_plan({ workspace: workspace.path, title: args.title, steps: args.steps });
    }
    case 'orix.automation.plan.approve': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      return approve_automation_plan({ workspace: workspace.path, plan_id: args.plan_id, approved_by: args.approved_by });
    }
    case 'orix.automation.plan.execute': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      return execute_automation_plan({ workspace: workspace.path, plan_id: args.plan_id, approval_token: args.approval_token });
    }
    case 'orix.automation.plan.get': {
      const workspace = await resolve_workspace_path(args.workspace, roots, { kind: 'directory' });
      return get_automation_plan({ workspace: workspace.path, plan_id: args.plan_id });
    }
    default:
      throw new TypeError('Unknown ORIX tool: ' + name);
  }
}

export async function handle_mcp_message(message, options = {}) {
  const session = options.session;
  if (!session) return handle_mcp_message_impl(message, options);

  // Pings are available during setup. Other requests require the full
  // initialize -> notifications/initialized handshake on this connection.
  if (Array.isArray(message)) return handle_mcp_message_impl(message, options);
  if (!is_json_object(message) || message.jsonrpc !== '2.0') {
    return handle_mcp_message_impl(message, options);
  }
  const has_id = Object.hasOwn(message, 'id');
  if (has_id && !is_request_id(message.id)) return handle_mcp_message_impl(message, options);
  if (typeof message.method !== 'string' || message.method.length === 0) {
    return handle_mcp_message_impl(message, options);
  }
  if (message.method === 'ping') return handle_mcp_message_impl(message, options);

  if (message.method === 'initialize') {
    if (!has_id) return null;
    if (session.phase !== 'new') {
      return jsonrpc_error(message.id, -32600, 'initialize may be called only once per MCP connection');
    }
    const response = await handle_mcp_message_impl(message, options);
    if (response && !response.error) session.phase = 'awaiting_initialized';
    return response;
  }

  if (message.method === 'notifications/initialized' && !has_id) {
    if (session.phase === 'awaiting_initialized') session.phase = 'initialized';
    return null;
  }

  if (!has_id) return null;
  if (session.phase !== 'initialized') {
    return jsonrpc_error(message.id, -32002, 'Server not initialized; complete initialize and notifications/initialized first');
  }
  return handle_mcp_message_impl(message, options);
}

async function handle_mcp_message_impl(message, options = {}) {
  if (Array.isArray(message)) {
    if (message.length === 0) return jsonrpc_error(null, -32600, 'Empty JSON-RPC batch');
    if (message.length > MCP_MAX_BATCH_MESSAGES) {
      return jsonrpc_error(null, -32600, 'JSON-RPC batch exceeds the configured message limit');
    }
    const responses = [];
    for (const item of message) {
      if (is_json_object(item) && item.method === 'initialize') {
        // Preserve JSON-RPC's no-response rule for notifications, even though
        // initialize requests themselves are forbidden inside a batch.
        if (!Object.hasOwn(item, 'id')) continue;
        const item_id = is_request_id(item.id) ? item.id : null;
        responses.push(jsonrpc_error(item_id, -32600, 'initialize requests must not be sent in a JSON-RPC batch'));
        continue;
      }
      const response = await handle_mcp_message(item, options);
      if (response !== null) responses.push(response);
    }
    return responses.length > 0 ? responses : null;
  }
  if (!message || typeof message !== 'object' || Array.isArray(message)) {
    return jsonrpc_error(null, -32600, 'Invalid JSON-RPC request');
  }
  if (message.jsonrpc !== '2.0') {
    const invalid_version_id = Object.hasOwn(message, 'id') && is_request_id(message.id)
      ? message.id
      : null;
    return jsonrpc_error(invalid_version_id, -32600, 'Invalid JSON-RPC request');
  }
  const has_id = Object.hasOwn(message, 'id');
  if (has_id && !is_request_id(message.id)) {
    return jsonrpc_error(null, -32600, 'Invalid JSON-RPC request ID');
  }
  const id = has_id ? message.id : null;
  if (typeof message.method !== 'string' || message.method.length === 0) {
    return jsonrpc_error(id, -32600, 'Request method must be a non-empty string');
  }
  // A valid notification never receives a response, including for unsupported methods.
  if (!has_id) return null;
  if (message.params !== undefined && !is_json_object(message.params)) {
    return jsonrpc_error(id, -32602, 'Request params must be a JSON object');
  }
  if (message.method === 'ping') return { jsonrpc: '2.0', id, result: {} };
  if (message.method === 'initialize') {
    const params = message.params;
    if (
      !is_json_object(params)
      || typeof params.protocolVersion !== 'string'
      || params.protocolVersion.length === 0
      || !is_json_object(params.capabilities)
      || !is_json_object(params.clientInfo)
      || typeof params.clientInfo.name !== 'string'
      || params.clientInfo.name.length === 0
      || typeof params.clientInfo.version !== 'string'
      || params.clientInfo.version.length === 0
    ) {
      return jsonrpc_error(id, -32602, 'initialize requires protocolVersion, capabilities, and clientInfo.name/version');
    }
    const protocol_version = params.protocolVersion === MCP_PROTOCOL_VERSION
      ? params.protocolVersion
      : MCP_PROTOCOL_VERSION;
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: protocol_version,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: 'orix', version: '0.5.0' },
        instructions: 'ORIX performs local static analysis only. Tool calls do not execute samples, project scripts, build hooks or tests.',
      },
    };
  }
  if (message.method === 'tools/list') {
    return { jsonrpc: '2.0', id, result: { tools: ORIX_MCP_TOOLS } };
  }
  if (message.method === 'tools/call') {
    const params = message.params;
    if (
      !is_json_object(params)
      || typeof params.name !== 'string'
      || params.name.trim().length === 0
      || (params.arguments !== undefined && !is_json_object(params.arguments))
    ) {
      return jsonrpc_error(id, -32602, 'tools/call requires a tool name and an optional JSON object for arguments');
    }
    if (!consume_tool_call_budget(options.rate_limit)) {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{
            type: 'text',
            text: JSON.stringify({
              code: 'ORIX_MCP_RATE_LIMITED',
              message: 'Tool-call rate limit exceeded. Retry after the current 60-second window resets.',
            }),
          }],
          isError: true,
        },
      };
    }
    const name = params.name;
    const args = params.arguments ?? {};
    try {
      return { jsonrpc: '2.0', id, result: tool_result(await call_orix_tool(name, args, options)) };
    } catch (error) {
      const normalized = normalize_error(error);
      return { jsonrpc: '2.0', id, result: { content: [{ type: 'text', text: JSON.stringify(normalized) }], isError: true } };
    }
  }
  return jsonrpc_error(id, -32601, 'Method not found: ' + message.method);
}

async function process_input_line(line, output, options) {
  if (line.length === 0) return;
  let message;
  try { message = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(line)); }
  catch {
    output.write(JSON.stringify(jsonrpc_error(null, -32700, 'Parse error')) + '\n');
    return;
  }
  const response = await handle_mcp_message(message, options);
  if (response !== null) output.write(JSON.stringify(response) + '\n');
}

export async function start_mcp_server({
  input = process.stdin,
  output = process.stdout,
  error_output = process.stderr,
  roots,
  environment,
  max_tool_calls_per_minute = MCP_TOOL_CALLS_PER_MINUTE,
} = {}) {
  if (!Number.isSafeInteger(max_tool_calls_per_minute) || max_tool_calls_per_minute < 1 || max_tool_calls_per_minute > 10000) {
    throw new RangeError('max_tool_calls_per_minute must be an integer between 1 and 10000');
  }
  const options = {
    roots,
    environment,
    session: { phase: 'new' },
    rate_limit: {
      window_started_at: Date.now(),
      window_ms: MCP_TOOL_RATE_LIMIT_WINDOW_MS,
      max_calls: max_tool_calls_per_minute,
      calls: 0,
    },
  };
  let pending = Buffer.alloc(0);
  let discarding = false;
  for await (const chunk of input) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    let cursor = 0;
    while (cursor < bytes.length) {
      const newline = bytes.indexOf(0x0a, cursor);
      const end = newline < 0 ? bytes.length : newline;
      const part = bytes.subarray(cursor, end);
      if (discarding) {
        if (newline < 0) break;
        discarding = false;
        pending = Buffer.alloc(0);
        cursor = newline + 1;
        continue;
      }
      if (pending.length + part.length > MCP_MAX_LINE_BYTES) {
        error_output.write('ORIX MCP input line exceeded the configured limit.\n');
        pending = Buffer.alloc(0);
        if (newline < 0) {
          discarding = true;
          break;
        }
        cursor = newline + 1;
        continue;
      }
      if (newline < 0) {
        pending = part.length ? Buffer.concat([pending, part]) : pending;
        break;
      }
      const line = part.length ? Buffer.concat([pending, part]) : pending;
      pending = Buffer.alloc(0);
      await process_input_line(line, output, options);
      cursor = newline + 1;
    }
  }
  if (!discarding && pending.length > 0) {
    if (pending.length <= MCP_MAX_LINE_BYTES) await process_input_line(pending, output, options);
    else error_output.write('ORIX MCP input line exceeded the configured limit.\n');
  }
  return 0;
}
