const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, redact } = require('../../src');

const FAKE_NPM_TOKEN = 'npm_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8';

test('detects npm access tokens', () => {
  const findings = scan(`NPM_TOKEN=${FAKE_NPM_TOKEN}`);
  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'npm-access-token');
  assert.equal(findings[0].severity, 'critical');
});

test('redacts npm access tokens', () => {
  const output = redact(`//registry.npmjs.org/:_authToken=${FAKE_NPM_TOKEN}`);
  assert.equal(output.count, 1);
  assert.equal(output.text.includes(FAKE_NPM_TOKEN), false);
  assert.ok(output.text.includes('[REDACTED:NPM_ACCESS_TOKEN]'));
});

test('ignores malformed npm access tokens', () => {
  assert.equal(scan('npm_' + 'A1b2C3d4').length, 0);
  assert.equal(scan('npm_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r').length, 0);
  assert.equal(scan('npm_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S').length, 0);
});
