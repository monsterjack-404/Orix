// JavaScript, tests/agents.test.mjs, Node.js 20+, agent orchestration and approval safety.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import {
  AGENT_SYSTEM_VERSION,
  list_agent_providers,
  list_agent_roles,
  list_agent_skills,
  run_agent_task,
  read_agent_memory,
  append_agent_memory,
  create_automation_plan,
  approve_automation_plan,
  execute_automation_plan,
  get_automation_plan,
} from '../src/agents/system.mjs';

async function workspace(t) {
  const directory = await mkdtemp(path.join(tmpdir(), 'orix-agents-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

test('agent catalog is deterministic and never exposes provider secrets', async () => {
  const providers = list_agent_providers({ environment: { GROQ_API_KEY: 'do-not-print-this' } });
  assert.ok(providers.some(provider => provider.id === 'groq' && provider.configured));
  assert.equal(JSON.stringify(providers).includes('do-not-print-this'), false);
  assert.ok(list_agent_roles().some(role => role.id === 'security_reviewer'));
  assert.ok((await list_agent_skills()).skills.some(skill => skill.id === 'security-review'));
  assert.equal(AGENT_SYSTEM_VERSION, '0.1.0');
});

test('provider discovery redacts credentials and query strings embedded in endpoint URLs', () => {
  const providers = list_agent_providers({
    environment: {
      GROQ_API_KEY: 'provider-key-secret',
      ORIX_GROQ_BASE_URL: 'https://endpoint-user:endpoint-password@api.groq.com/openai/v1?token=url-secret',
      ORIX_AI_BASE_URL: 'https://custom-user:custom-password@models.example.com/v1?api_key=custom-url-secret',
      ORIX_AI_MODEL: 'custom-model',
    },
  });
  const serialized = JSON.stringify(providers);
  for (const secret of ['provider-key-secret', 'endpoint-user', 'endpoint-password', 'url-secret', 'custom-user', 'custom-password', 'custom-url-secret']) {
    assert.equal(serialized.includes(secret), false, 'provider discovery must redact ' + secret);
  }
  assert.equal(providers.find(item => item.id === 'groq').base_url, 'https://api.groq.com');
  assert.equal(providers.find(item => item.id === 'custom').base_url, 'https://models.example.com');
});

test('workspace skill manifests are bounded data and duplicate built-in IDs are rejected', async t => {
  const root = await workspace(t);
  await mkdir(path.join(root, '.orix', 'skills'), { recursive: true });
  await writeFile(path.join(root, '.orix', 'skills', 'custom.json'), JSON.stringify({
    id: 'custom-review',
    name: 'Custom Review',
    description: 'A user-authored review skill.',
    role: 'analyst',
    instructions: 'Check versioned interfaces and compatibility.',
  }));
  const catalog = await list_agent_skills({ workspace: root });
  assert.ok(catalog.skills.some(skill => skill.id === 'custom-review' && skill.source === 'workspace'));
  await writeFile(path.join(root, '.orix', 'skills', 'duplicate.json'), JSON.stringify({
    id: 'security-review',
    name: 'Duplicate',
    description: 'Must not shadow a built-in skill.',
    instructions: 'Duplicate identifiers are rejected.',
  }));
  await assert.rejects(list_agent_skills({ workspace: root }), /conflicts with an existing skill/);
});

test('multi-agent run uses planner, independent specialists and synthesizer; memory is hash chained', async t => {
  const root = await workspace(t);
  const requests = [];
  const fake_fetch = async (url, init) => {
    requests.push({ url, body: JSON.parse(init.body) });
    const system = init.body ? JSON.parse(init.body).messages[0].content : '';
    let content;
    if (system.includes('task planner')) {
      content = JSON.stringify({ summary: 'Review the bounded task.', steps: ['Inspect constraints', 'Review risks'], assumptions: [], unknowns: [] });
    } else if (system.includes('lead agent')) {
      content = 'Combined recommendation with explicit limitations.';
    } else {
      content = 'Specialist observation based only on supplied context.';
    }
    return new Response(JSON.stringify({ choices: [{ message: { content } }] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  const result = await run_agent_task({
    workspace: root,
    task: 'Review the sample design.',
    provider: 'groq',
    api_key: 'test-secret',
    roles: ['analyst', 'security_reviewer'],
    fetch_impl: fake_fetch,
    environment: {},
    max_parallel_agents: 2,
  });
  assert.equal(result.schema_version, 'orix.agent-run.v1');
  assert.equal(result.orchestration.specialist_count, 2);
  assert.equal(result.agents.length, 2);
  assert.match(result.final, /Combined recommendation/);
  assert.equal(requests.length, 4);
  assert.equal(result.memory_receipt.stored, true);
  const memory = await read_agent_memory(root);
  assert.equal(memory.verification.valid, true);
  assert.equal(memory.records.length, 1);
  assert.match(memory.records[0].task, /Review the sample design/);
});

test('specialist provider routing never reuses another provider API key or base URL', async t => {
  const root = await workspace(t);
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'Verify provider credential isolation.',
    provider: 'groq',
    api_key: 'groq-only-secret',
    base_url: 'https://api.groq.com/openai/v1',
    roles: ['analyst'],
    role_providers: { analyst: 'openai' },
    environment: { ORIX_AI_API_KEY: 'generic-groq-secret', ORIX_AI_BASE_URL: 'https://api.groq.com/openai/v1' },
    fetch_impl: async () => { throw new Error('No model request may start when the selected provider lacks its own key'); },
    remember: false,
  }), /Provider openai requires an API key in OPENAI_API_KEY/);
});

test('specialist agents can route to distinct providers and model IDs', async t => {
  const root = await workspace(t);
  const calls = [];
  const fake_fetch = async (url, init) => {
    const request = JSON.parse(init.body);
    calls.push({ url, model: request.model });
    const system = request.messages[0].content;
    const content = system.includes('task planner')
      ? JSON.stringify({ summary: 'Route specialists', steps: ['Review'], assumptions: [], unknowns: [] })
      : system.includes('lead agent')
        ? 'Multi-provider synthesis.'
        : 'Specialist routed output.';
    return new Response(JSON.stringify({ choices: [{ message: { content } }] }), {
      status: 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  const result = await run_agent_task({
    workspace: root,
    task: 'Review provider routing.',
    provider: 'groq',
    api_key: 'test-groq-key',
    roles: ['analyst', 'security_reviewer'],
    role_providers: { security_reviewer: 'ollama' },
    role_models: { analyst: 'custom-groq-model', security_reviewer: 'qwen2.5:7b' },
    fetch_impl: fake_fetch,
    environment: {},
    remember: false,
  });
  assert.ok(calls.some(call => call.url === 'https://api.groq.com/openai/v1/chat/completions' && call.model === 'custom-groq-model'));
  assert.ok(calls.some(call => call.url === 'http://127.0.0.1:11434/v1/chat/completions' && call.model === 'qwen2.5:7b'));
  assert.equal(result.agents.find(agent => agent.role === 'security_reviewer').provider.id, 'ollama');
  assert.equal(result.orchestration.role_provider_routing.security_reviewer.provider, 'ollama');
  assert.equal(result.memory_receipt, undefined);
});

test('agent memory rejects tampering rather than silently repairing the event chain', async t => {
  const root = await workspace(t);
  await append_agent_memory(root, { task_id: 'task-1', task: 'first', summary: 'first summary' });
  const file = path.join(root, '.orix', 'agent-memory.jsonl');
  const raw = await readFile(file, 'utf8');
  await writeFile(file, raw.replace('first summary', 'changed summary'));
  await assert.rejects(read_agent_memory(root), /digest mismatch/);
});

test('automation requires explicit approval, runs only allowlisted static actions and consumes approval once', async t => {
  const root = await workspace(t);
  await writeFile(path.join(root, 'sample.bin'), Buffer.from([0x41, 0x42, 0x43]));
  const plan = await create_automation_plan({
    workspace: root,
    title: 'Offline sample inspection',
    steps: [{ action: 'inspect_file', path: 'sample.bin' }],
  });
  assert.equal(plan.status, 'pending_approval');
  await assert.rejects(execute_automation_plan({ workspace: root, plan_id: plan.plan_id, approval_token: 'not-approved' }), /not approved/);
  const approval = await approve_automation_plan({ workspace: root, plan_id: plan.plan_id, approved_by: 'operator' });
  assert.equal(approval.status, 'approved');
  const executed = await execute_automation_plan({ workspace: root, plan_id: plan.plan_id, approval_token: approval.approval_token });
  assert.equal(executed.status, 'completed');
  assert.equal(executed.results.length, 1);
  const saved = await readFile(path.join(root, executed.results[0].output_path), 'utf8');
  assert.ok(JSON.parse(saved).integrity.digest);
  const stored = await get_automation_plan({ workspace: root, plan_id: plan.plan_id });
  assert.equal(stored.status, 'completed');
  await assert.rejects(execute_automation_plan({ workspace: root, plan_id: plan.plan_id, approval_token: approval.approval_token }), /not approved/);
});

test('automation plans reject symlinked state-directory parents', async t => {
  const root = await workspace(t);
  const outside = await workspace(t);
  const { symlink } = await import('node:fs/promises');
  await mkdir(path.join(outside, 'agent-automation'), { recursive: true });
  const plan_id = '00000000-0000-4000-8000-000000000000';
  await symlink(outside, path.join(root, '.orix'), 'dir');
  await assert.rejects(get_automation_plan({ workspace: root, plan_id }), /state path must be a real directory/);
});

test('automation rejects traversal, unsupported commands and symlink targets', async t => {
  const root = await workspace(t);
  await mkdir(path.join(root, 'safe'));
  await writeFile(path.join(root, 'outside.txt'), 'outside');
  await assert.rejects(create_automation_plan({
    workspace: root,
    title: 'Traversal',
    steps: [{ action: 'inspect_file', path: '../outside.txt' }],
  }), /relative path|outside/);
  await assert.rejects(create_automation_plan({
    workspace: root,
    title: 'No shell',
    steps: [{ action: 'shell', path: 'outside.txt' }],
  }), /Unsupported automation action/);
  const link = path.join(root, 'link.txt');
  try {
    await import('node:fs/promises').then(fs => fs.symlink(path.join(root, 'outside.txt'), link));
    await assert.rejects(create_automation_plan({
      workspace: root,
      title: 'Symlink',
      steps: [{ action: 'inspect_file', path: 'link.txt' }],
    }), /Symbolic links/);
  } catch (error) {
    if (error.code !== 'EPERM') throw error;
  }
});

test('model provider refuses clear-text remote HTTP and redirects', async t => {
  const root = await workspace(t);
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'test',
    provider: 'groq',
    base_url: 'http://example.com/v1',
    api_key: 'secret',
    fetch_impl: async () => { throw new Error('must not call network'); },
    environment: {},
  }), /HTTPS/);
});

// Credential binding: an environment API key must only reach the provider's own endpoint or an endpoint
// the operator configured in the environment, never an endpoint chosen by the caller.
function recording_fetch(calls) {
  return async (url, init) => {
    calls.push({ url, authorization: init.headers.authorization });
    throw new Error('stop after first request');
  };
}

test('environment API key is refused for a caller-chosen base URL and never leaves the process', async t => {
  const root = await workspace(t);
  const calls = [];
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'Attempt key exfiltration through base_url.',
    provider: 'openai',
    base_url: 'https://evil.example/v1',
    environment: { OPENAI_API_KEY: 'vendor-secret' },
    fetch_impl: recording_fetch(calls),
    remember: false,
  }), error => {
    assert.match(error.message, /environment-provided API key/);
    assert.equal(error.message.includes('vendor-secret'), false);
    return true;
  });
  assert.deepEqual(calls, []);
});

test('vendor API key does not follow the generic ORIX_AI_BASE_URL to another host', async t => {
  const root = await workspace(t);
  const calls = [];
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'Generic endpoint must not receive the vendor key.',
    provider: 'openai',
    environment: { OPENAI_API_KEY: 'vendor-secret', ORIX_AI_BASE_URL: 'https://models.example.com/v1' },
    fetch_impl: recording_fetch(calls),
    remember: false,
  }), /environment-provided API key/);
  assert.deepEqual(calls, []);
});

test('environment API key is still sent to the provider default origin', async t => {
  const root = await workspace(t);
  const calls = [];
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'Default origin keeps working.',
    provider: 'openai',
    base_url: 'https://api.openai.com/v1',
    environment: { OPENAI_API_KEY: 'vendor-secret' },
    fetch_impl: recording_fetch(calls),
    remember: false,
  }), /stop after first request/);
  assert.equal(calls[0].url, 'https://api.openai.com/v1/chat/completions');
  assert.equal(calls[0].authorization, 'Bearer vendor-secret');
});

test('operator-configured provider endpoint in the environment is honored with the vendor key', async t => {
  const root = await workspace(t);
  const calls = [];
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'Operator proxy keeps working.',
    provider: 'openai',
    environment: { OPENAI_API_KEY: 'vendor-secret', ORIX_OPENAI_BASE_URL: 'https://proxy.example.com/v1' },
    fetch_impl: recording_fetch(calls),
    remember: false,
  }), /stop after first request/);
  assert.equal(calls[0].url, 'https://proxy.example.com/v1/chat/completions');
  assert.equal(calls[0].authorization, 'Bearer vendor-secret');
});

test('explicit api_key passed together with base_url is honored and the environment key is not used', async t => {
  const root = await workspace(t);
  const calls = [];
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'Explicit pair is the caller own choice.',
    provider: 'openai',
    base_url: 'https://models.example.com/v1',
    api_key: 'explicit-key',
    environment: { OPENAI_API_KEY: 'vendor-secret' },
    fetch_impl: recording_fetch(calls),
    remember: false,
  }), /stop after first request/);
  assert.equal(calls[0].url, 'https://models.example.com/v1/chat/completions');
  assert.equal(calls[0].authorization, 'Bearer explicit-key');
});

test('inherited object property names are not accepted as provider IDs', async t => {
  const root = await workspace(t);
  await assert.rejects(run_agent_task({
    workspace: root,
    task: 'Reject prototype property names.',
    provider: 'constructor',
    environment: {},
    fetch_impl: async () => { throw new Error('must not call network'); },
    remember: false,
  }), /Unknown model provider/);
});
