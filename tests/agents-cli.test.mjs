// JavaScript, tests/agents-cli.test.mjs, Node.js 20+, agent CLI argument contracts.
import test from 'node:test';
import assert from 'node:assert/strict';
import { parse_arguments } from '../src/cli/arguments.mjs';

test('agent CLI parser accepts discovery and memory commands without requiring a model provider', () => {
  const roles = parse_arguments(['agents', 'roles', '--json']);
  assert.equal(roles.command, 'agents');
  assert.equal(roles.agent_action, 'roles');
  assert.equal(roles.flags.format, 'json');

  const skills = parse_arguments(['agents', 'skills', './workspace']);
  assert.equal(skills.agent_action, 'skills');
  assert.equal(skills.agent_workspace, './workspace');

  const providers = parse_arguments(['agents', 'providers']);
  assert.equal(providers.agent_action, 'providers');

  const memory = parse_arguments(['agents', 'memory', './workspace']);
  assert.equal(memory.agent_action, 'memory');
  assert.equal(memory.agent_workspace, './workspace');
});

test('agent CLI parser accepts model, role and no-memory options after the task', () => {
  const parsed = parse_arguments([
    'agents', 'run', './workspace', 'Review', 'the', 'release',
    '--provider', 'groq',
    '--model', 'llama-3.3-70b-versatile',
    '--base-url', 'https://api.groq.com/openai/v1',
    '--role', 'analyst',
    '--role', 'security_reviewer',
    '--no-memory',
  ]);
  assert.equal(parsed.agent_action, 'run');
  assert.equal(parsed.agent_workspace, './workspace');
  assert.equal(parsed.agent_task, 'Review the release');
  assert.equal(parsed.flags.agent_provider, 'groq');
  assert.equal(parsed.flags.agent_model, 'llama-3.3-70b-versatile');
  assert.equal(parsed.flags.agent_base_url, 'https://api.groq.com/openai/v1');
  assert.deepEqual(parsed.flags.agent_roles, ['analyst', 'security_reviewer']);
  assert.equal(parsed.flags.remember_agent_memory, false);
});

test('agent CLI parser accepts per-specialist provider and model routing', () => {
  const parsed = parse_arguments([
    'agents', 'run', './workspace', 'review',
    '--provider', 'groq',
    '--role', 'analyst',
    '--role', 'security_reviewer',
    '--role-provider', 'analyst=groq',
    '--role-provider', 'security_reviewer=ollama',
    '--role-model', 'analyst=llama-3.3-70b-versatile',
    '--role-model', 'security_reviewer=qwen2.5:7b',
  ]);
  assert.deepEqual(parsed.flags.agent_role_providers, { analyst: 'groq', security_reviewer: 'ollama' });
  assert.deepEqual(parsed.flags.agent_role_models, { analyst: 'llama-3.3-70b-versatile', security_reviewer: 'qwen2.5:7b' });
});

test('agent CLI parser rejects missing provider/task and excessive role repetition', () => {
  assert.throws(() => parse_arguments(['agents', 'run', './workspace']), /requires <workspace> and a task description/);
  assert.throws(() => parse_arguments(['agents', 'unknown']), /agents requires roles, skills, providers, memory or run/);
  assert.throws(
    () => parse_arguments([
      'agents', 'run', './workspace', 'task',
      '--role','analyst','--role','researcher','--role','architect',
      '--role','writer','--role','security_reviewer','--role','test_engineer',
      '--role','analyst',
    ]),
    error => error.code === 'ORIX_CLI_AGENT_ROLE_LIMIT',
  );
});
