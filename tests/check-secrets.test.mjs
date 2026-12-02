// JavaScript, tests/check-secrets.test.mjs, Node.js 20+, deterministic tests for the secret pattern gate.
import assert from 'node:assert/strict';
import test from 'node:test';
import { allow_marker, find_secret_matches } from '../scripts/check-secrets.mjs';

// Credential-shaped samples are assembled at runtime so this file never contains a literal match.
const github_token = 'ghp_' + 'a'.repeat(36);
const aws_key = 'AKIA' + 'B'.repeat(16);
const private_key_header = '-----BEGIN ' + 'PRIVATE KEY-----';

test('reports a GitHub token with its 1-based line number and rule id', () => {
  const matches = find_secret_matches('first line\ntoken = ' + github_token + '\n');
  assert.deepEqual(matches, [{ line: 2, rule_id: 'github-token' }]);
});

test('reports AWS access key ids and private key block headers', () => {
  const matches = find_secret_matches(aws_key + '\n' + private_key_header + '\n');
  assert.deepEqual(matches.map(match => match.rule_id), ['aws-access-key-id', 'private-key-block']);
});

test('never returns the matched secret value', () => {
  const serialized = JSON.stringify(find_secret_matches('x ' + github_token + ' y'));
  assert.ok(!serialized.includes(github_token));
  assert.ok(!serialized.includes('a'.repeat(36)));
});

test('returns no matches for ordinary text and near-miss shapes', () => {
  const text = 'ghp_tooshort\nAKIA123\nsk-ant-\nplain prose about tokens\n';
  assert.deepEqual(find_secret_matches(text), []);
});

test('skips a line that carries the explicit allow marker', () => {
  const text = github_token + ' # ' + allow_marker + '\n' + github_token + '\n';
  assert.deepEqual(find_secret_matches(text), [{ line: 2, rule_id: 'github-token' }]);
});

test('counts lines correctly across CRLF line endings', () => {
  const matches = find_secret_matches('one\r\ntwo\r\n' + aws_key + '\r\n');
  assert.deepEqual(matches, [{ line: 3, rule_id: 'aws-access-key-id' }]);
});
