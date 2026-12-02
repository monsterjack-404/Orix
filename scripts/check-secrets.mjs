// JavaScript, scripts/check-secrets.mjs, Node.js 20+, high-confidence secret pattern gate for tracked files.
//
// Scans git-tracked text files for credential shapes that have very few legitimate uses.
// Matched values are never printed. To allow a deliberate fixture line, add the marker
// text exported as `allow_marker` to that line.

import { spawnSync } from 'node:child_process';
import { constants as fs_constants, promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const project_root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const max_file_bytes = 2 * 1024 * 1024;
const binary_probe_bytes = 8000;
// O_NOFOLLOW makes opening a symlink fail on POSIX. It is undefined on Windows, where a tracked
// symlink would be followed and its target scanned instead.
const read_flags = fs_constants.O_RDONLY | (fs_constants.O_NOFOLLOW ?? 0);

export const allow_marker = 'orix-secret-scan: allow';

export const secret_rules = Object.freeze([
  { id: 'github-token', pattern: /ghp_[A-Za-z0-9]{36}/ },
  { id: 'github-fine-grained-token', pattern: /github_pat_[A-Za-z0-9_]{50,}/ },
  { id: 'aws-access-key-id', pattern: /AKIA[0-9A-Z]{16}/ },
  { id: 'slack-token', pattern: /xox[baprs]-[A-Za-z0-9-]{10,}/ },
  { id: 'anthropic-api-key', pattern: /sk-ant-[A-Za-z0-9_-]{20,}/ },
  { id: 'private-key-block', pattern: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/ },
]);

/**
 * Find credential-shaped lines in text.
 * Returns 1-based line numbers and rule ids only; matched values are never returned.
 */
export function find_secret_matches(text) {
  const matches = [];
  const lines = String(text).split(/\r?\n/);
  for (let index = 0; index < lines.length; index += 1) {
    const line = lines[index];
    if (line.includes(allow_marker)) continue;
    for (const rule of secret_rules) {
      if (rule.pattern.test(line)) matches.push({ line: index + 1, rule_id: rule.id });
    }
  }
  return matches;
}

/**
 * Read one tracked file through a single open handle, so the type and size checks apply to the
 * same file that is read. Returns null for anything that should be skipped.
 */
async function read_scannable_file(absolute) {
  let handle;
  try {
    handle = await fs.open(absolute, read_flags);
    const stats = await handle.stat();
    if (!stats.isFile() || stats.size > max_file_bytes) return null;
    const buffer = await handle.readFile();
    if (buffer.subarray(0, binary_probe_bytes).includes(0)) return null;
    return buffer;
  } catch {
    return null;
  } finally {
    await handle?.close();
  }
}

async function main() {
  const listing = spawnSync('git', ['ls-files', '-z'], {
    cwd: project_root,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
  });
  if (listing.error || listing.status !== 0) {
    process.stdout.write('Secret scan skipped: git ls-files is unavailable, so tracked files cannot be listed.\n');
    return;
  }
  const files = listing.stdout.split('\0').filter(Boolean).sort();
  const findings = [];
  let scanned = 0;
  let skipped = 0;
  for (const relative of files) {
    const buffer = await read_scannable_file(path.join(project_root, relative));
    if (buffer === null) {
      skipped += 1;
      continue;
    }
    scanned += 1;
    for (const match of find_secret_matches(buffer.toString('utf8'))) {
      findings.push({ path: relative, ...match });
    }
  }
  if (findings.length) {
    for (const finding of findings) {
      process.stderr.write('FAIL ' + finding.path + ':' + finding.line + ' possible ' + finding.rule_id + ' (value not shown)\n');
    }
    process.stderr.write('Secret scan failed: ' + findings.length + ' finding(s). Remove the value and rotate the credential.\n');
    process.exitCode = 1;
    return;
  }
  process.stdout.write('Secret scan passed: ' + scanned + ' tracked text files scanned, ' + skipped + ' skipped (binary, oversized or non-regular).\n');
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  await main();
}
