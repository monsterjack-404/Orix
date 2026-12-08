// JavaScript, scripts/check-docs.mjs, Node.js 20+, source/documentation contract checks.
import assert from 'node:assert/strict';
import { promises as fs } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { list_format_capabilities } from '../src/formats/index.mjs';
import { MCP_PROTOCOL_VERSION } from '../src/mcp/server.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = relative => fs.readFile(path.join(root, relative), 'utf8');
const [package_text, readme, cli, formats, indicators, roadmap, charter, matrix, mcp, indicator_source, cases, support, security, contributing, conduct, pr_template, bug_template, feature_template, question_template] = await Promise.all([
  read('package.json'),
  read('README.md'),
  read('docs/CLI.md'),
  read('docs/FORMATS.md'),
  read('docs/INDICATORS.md'),
  read('docs/ROADMAP.md'),
  read('docs/PRODUCT_CHARTER.md'),
  read('docs/CAPABILITY_MATRIX.md'),
  read('docs/MCP.md'),
  read('src/analyzer/indicators.mjs'),
  read('docs/CASES.md'),
  read('SUPPORT.md'),
  read('SECURITY.md'),
  read('CONTRIBUTING.md'),
  read('CODE_OF_CONDUCT.md'),
  read('.github/pull_request_template.md'),
  read('.github/ISSUE_TEMPLATE/bug_report.yml'),
  read('.github/ISSUE_TEMPLATE/feature_request.yml'),
  read('.github/ISSUE_TEMPLATE/question.yml'),
]);
const pkg = JSON.parse(package_text);
const errors = [];

function check(label, action) {
  try { action(); }
  catch (error) { errors.push(label + ': ' + error.message); }
}

check('README release marker', () => {
  assert.ok(readme.includes('Current release line: **' + pkg.version + ' —'),
    'README release marker does not match package version ' + pkg.version);
});
check('CLI guide release marker', () => {
  assert.ok(cli.includes('ORIX ' + pkg.version), 'CLI guide does not mention package version ' + pkg.version);
  assert.ok(!cli.includes('ORIX 0.2.1'), 'stale 0.2.1 release claim remains');
});
check('Product charter discoverability', () => {
  assert.ok(/\[[^\]]+\]\(docs\/PRODUCT_CHARTER\.md\)/.test(readme),
    'README must link to docs/PRODUCT_CHARTER.md');
  assert.ok(/\[[^\]]+\]\(docs\/CAPABILITY_MATRIX\.md\)/.test(readme),
    'README must link to docs/CAPABILITY_MATRIX.md');
  assert.ok(charter.includes('Definition of done'));
  assert.ok(matrix.includes('Priority order'));
  assert.ok(readme.includes('docs/CASES.md'));
  assert.ok(cases.includes('Portable bundles'));
  assert.ok(cases.includes('Source artifact bytes are intentionally excluded'));
  assert.ok(roadmap.includes('local event-sourced case workflow vertical slice implemented'));
  assert.ok(roadmap.includes('Quality gates for every milestone'), 'roadmap must retain explicit milestone quality gates');
});
check('Community health and support guidance', () => {
  assert.ok(readme.includes('[Support](SUPPORT.md)'), 'README must link to SUPPORT.md');
  assert.ok(readme.includes('[Contributing](CONTRIBUTING.md)'), 'README must link to CONTRIBUTING.md');
  assert.ok(readme.includes('[Security](SECURITY.md)'), 'README must link to SECURITY.md');
  assert.ok(readme.includes('actions/workflows/ci.yml/badge.svg'), 'README must expose the CI workflow status');
  assert.ok(readme.includes('actions/workflows/codeql.yml/badge.svg'), 'README must expose the CodeQL workflow status');
  assert.ok(support.includes('There is no service-level agreement (SLA)'), 'support expectations must not imply a response-time guarantee');
  assert.ok(support.includes('private vulnerability reporting'), 'support guide must route security reports privately');
  assert.ok(security.includes('private vulnerability reporting'), 'security policy must retain private reporting guidance');
  assert.ok(contributing.includes('Parser contribution checklist'), 'contributor guide must retain parser acceptance guidance');
  assert.ok(conduct.includes('Artificially inflating activity'), 'code of conduct must prohibit manufactured activity');
  assert.ok(pr_template.includes('npm run check') && pr_template.includes('npm test'), 'PR template must request test evidence');
  assert.ok(bug_template.includes('Steps to reproduce'), 'bug form must request reproduction steps');
  assert.ok(feature_template.includes('Proposed behavior'), 'feature form must request observable behavior');
  assert.ok(question_template.includes('What are you trying to do'), 'question form must ask for user intent and prior attempts');
});

check('MCP protocol documentation', () => {
  assert.ok(mcp.includes(MCP_PROTOCOL_VERSION), 'MCP docs must state implemented protocol ' + MCP_PROTOCOL_VERSION);
  assert.ok(mcp.includes('2026-07-28'), 'MCP docs must distinguish the newer research target');
});
check('format table matches parser registry', () => {
  const table_lines = formats.split(/\r?\n/).filter(line => line.startsWith('|'));
  for (const capability of list_format_capabilities()) {
    const labels = { PE: 'PE / COFF (PE)', 'Mach-O': 'Thin Mach-O', 'Mach-O Universal': 'Universal Mach-O' };
    const label = labels[capability.format] ?? capability.format;
    const row = table_lines.find(line => line.startsWith('| ' + label + ' |'));
    assert.ok(row, 'missing format row for ' + capability.format);
    const columns = row.split('|').map(value => value.trim());
    const documented_parser = columns[3] === 'Yes';
    assert.equal(documented_parser, capability.parser_status === 'available',
      'parser status mismatch for ' + capability.format);
  }
});
check('indicator catalogue covers source rules', () => {
  const inline_rules = [...indicator_source.matchAll(/make_indicator\(\s*['"]([^'"]+)['"]/g)].map(match => match[1]);
  const grouped_rules = [...indicator_source.matchAll(/rule_id:\s*['"]([^'"]+)['"]/g)].map(match => match[1]);
  const rule_ids = [...new Set([...inline_rules, ...grouped_rules])];
  assert.ok(rule_ids.length > 0, 'no source indicator rules found');
  for (const rule_id of rule_ids) assert.ok(indicators.includes(rule_id), 'missing indicator documentation: ' + rule_id);
});

if (errors.length) {
  for (const error of errors) process.stderr.write('FAIL ' + error + '\n');
  process.stderr.write('Documentation contract checks failed: ' + errors.length + '\n');
  process.exitCode = 1;
} else {
  process.stdout.write(
    'Documentation contracts passed: release ' + pkg.version +
    ', ' + list_format_capabilities().length + ' format rows, ' +
    'MCP ' + MCP_PROTOCOL_VERSION + ', and source indicator coverage.\n',
  );
}
