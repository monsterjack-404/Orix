// JavaScript, tests/agents-provider-limits.test.mjs, Node.js 20+, deterministic provider limit tests using injected fetch.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { run_agent_task } from '../src/agents/system.mjs';

async function workspace(t) {
  const directory = await mkdtemp(path.join(tmpdir(), 'orix-agent-limits-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
}

const base = { provider: 'ollama', model: 'test-model', roles: ['analyst'], remember: false, environment: {} };

test('provider requests are sent with redirects rejected', async t => {
  const root = await workspace(t);
  const seen = [];
  const fetch_impl = async (url, init) => {
    seen.push({ url, redirect: init.redirect });
    throw new Error('stop after first request');
  };
  await assert.rejects(run_agent_task({ ...base, workspace: root, task: 'Check redirect mode.', fetch_impl }), /stop after first request/);
  assert.equal(seen.length, 1);
  assert.equal(seen[0].redirect, 'error');
});

test('a provider response declaring an oversized body is rejected without reading it', async t => {
  const root = await workspace(t);
  const fetch_impl = async () => ({
    ok: true,
    status: 200,
    headers: { get: name => (name === 'content-length' ? String(50 * 1024 * 1024) : null) },
    body: null,
    text: async () => { throw new Error('body must not be read'); },
  });
  await assert.rejects(run_agent_task({ ...base, workspace: root, task: 'Check body limit.', fetch_impl }), /exceeds the configured byte limit/);
});

test('a streamed provider body that grows past the limit is rejected', async t => {
  const root = await workspace(t);
  const chunk = Buffer.alloc(512 * 1024, 97);
  let cancelled = false;
  const fetch_impl = async () => ({
    ok: true,
    status: 200,
    headers: { get: () => null },
    body: {
      async *[Symbol.asyncIterator]() { for (let index = 0; index < 8; index += 1) yield chunk; },
      cancel: async () => { cancelled = true; },
    },
  });
  await assert.rejects(run_agent_task({ ...base, workspace: root, task: 'Check streamed limit.', fetch_impl }), /exceeds the configured byte limit/);
  assert.equal(cancelled, true);
});

test('a provider that never answers is aborted at the timeout and reports a timeout', async t => {
  const root = await workspace(t);
  const fetch_impl = (url, init) => new Promise((resolve, reject) => {
    init.signal.addEventListener('abort', () => reject(init.signal.reason ?? new Error('aborted')));
  });
  await assert.rejects(
    run_agent_task({ ...base, workspace: root, task: 'Check timeout.', fetch_impl, timeout_ms: 1000 }),
    /timed out or was cancelled/,
  );
});

test('a non-2xx provider response fails without leaking the response body', async t => {
  const root = await workspace(t);
  const fetch_impl = async () => ({
    ok: false,
    status: 401,
    headers: { get: () => null },
    body: null,
    text: async () => 'secret-looking-body-should-not-appear',
  });
  await assert.rejects(
    run_agent_task({ ...base, workspace: root, task: 'Check error path.', fetch_impl }),
    error => /HTTP 401/.test(error.message) && !/secret-looking-body/.test(error.message),
  );
});
