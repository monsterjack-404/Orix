// JavaScript, tests/agents-role-flags.test.mjs, Node.js 20+, regression test for agents role routing flags.
import test from 'node:test';
import assert from 'node:assert/strict';
import { main } from '../src/cli/main.mjs';

// The command must get past option validation and fail only on the missing provider, which is checked
// afterwards and needs no network. Before the fix the validator rejected the routing flags themselves.
test('agents run accepts --role-provider and --role-model and then reports the missing provider', async t => {
  const saved = process.env.ORIX_AI_PROVIDER;
  delete process.env.ORIX_AI_PROVIDER;
  t.after(() => {
    if (saved === undefined) delete process.env.ORIX_AI_PROVIDER;
    else process.env.ORIX_AI_PROVIDER = saved;
  });
  await assert.rejects(
    main(['agents', 'run', '.', 'Review routing.', '--role', 'analyst', '--role-provider', 'analyst=ollama', '--role-model', 'analyst=llama3.2']),
    error => {
      assert.doesNotMatch(error.message, /does not support option/);
      assert.match(error.message, /agents run requires --provider/);
      return true;
    },
  );
});

test('agents still rejects options that belong to other commands', async () => {
  await assert.rejects(
    main(['agents', 'roles', '--max-files', '10']),
    /agents does not support option\(s\): max_scan_files/,
  );
});
