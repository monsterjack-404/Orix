// JavaScript, tests/agents-locks.test.mjs, Node.js 20+, deterministic lock-recovery and symlink tests for agent memory.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { append_agent_memory, read_agent_memory } from '../src/agents/system.mjs';

async function workspace(t) {
  const directory = await mkdtemp(path.join(tmpdir(), 'orix-agent-locks-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await mkdir(path.join(directory, '.orix'));
  return directory;
}

const lock_name = 'agent-memory.jsonl.lock';
// A pid far above any real pid limit, so the owner is guaranteed not to exist.
const dead_pid = 2_000_000_000;

test('a lock left by a long-dead process is recovered and the append succeeds', async t => {
  const root = await workspace(t);
  const old_time = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  await writeFile(path.join(root, '.orix', lock_name), JSON.stringify({ pid: dead_pid, created_at: old_time }));
  const receipt = await append_agent_memory(root, { task_id: 'task-1', task: 'recover', summary: 'recovered after stale lock' });
  assert.equal(receipt.stored, true);
  assert.equal((await read_agent_memory(root)).records.length, 1);
});

test('a fresh lock is never removed, even when its recorded owner does not exist', async t => {
  const root = await workspace(t);
  await writeFile(path.join(root, '.orix', lock_name), JSON.stringify({ pid: dead_pid, created_at: new Date().toISOString() }));
  await assert.rejects(
    append_agent_memory(root, { task_id: 'task-2', task: 'blocked', summary: 'must not run' }),
    /locked by another process/,
  );
});

test('an old lock owned by a live process is never removed', async t => {
  const root = await workspace(t);
  const old_time = new Date(Date.now() - 60 * 60 * 1000).toISOString();
  await writeFile(path.join(root, '.orix', lock_name), JSON.stringify({ pid: process.pid, created_at: old_time }));
  await assert.rejects(
    append_agent_memory(root, { task_id: 'task-3', task: 'blocked', summary: 'must not run' }),
    /locked by another process/,
  );
});

test('an unreadable lock file is treated as held rather than removed', async t => {
  const root = await workspace(t);
  await writeFile(path.join(root, '.orix', lock_name), 'not json');
  await assert.rejects(
    append_agent_memory(root, { task_id: 'task-4', task: 'blocked', summary: 'must not run' }),
    /locked by another process/,
  );
});

test('a symlinked memory file is rejected on read', async t => {
  const root = await workspace(t);
  const outside = await workspace(t);
  const target = path.join(outside, 'target.jsonl');
  await writeFile(target, '');
  try {
    await symlink(target, path.join(root, '.orix', 'agent-memory.jsonl'));
  } catch (error) {
    if (error.code === 'EPERM') return;
    throw error;
  }
  await assert.rejects(read_agent_memory(root), /not a safe bounded regular file/);
});
