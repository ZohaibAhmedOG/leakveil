'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, redact } = require('../../src');

const defaultBody = ['A9b8C7d6', 'E5f4G3h2', 'I1j0K9l8'].join('');
const maxBody = ['A9b8C7d6', 'E5f4G3h2', 'I1j0K9l8', 'M7n6-O5p', 'Q3r2_S1t'].join('');

function syntheticToken(kind, body = defaultBody) {
  return ['glp', kind, '-', body].join('');
}

test('detects GitLab personal access tokens', () => {
  const token = syntheticToken('at');
  const findings = scan(`GITLAB_TOKEN=${token}`);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'gitlab-pat');
  assert.equal(findings[0].provider, 'gitlab');
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].match, token);
});

test('detects GitLab pipeline trigger tokens', () => {
  const token = syntheticToken('tt');
  const findings = scan(`GITLAB_TOKEN=${token}`);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'gitlab-pat');
  assert.equal(findings[0].provider, 'gitlab');
  assert.equal(findings[0].severity, 'critical');
  assert.equal(findings[0].match, token);
});

test('detects GitLab tokens with a 40-character body containing hyphens and underscores', () => {
  assert.equal(maxBody.length, 40);
  assert.equal(maxBody.includes('-'), true);
  assert.equal(maxBody.includes('_'), true);

  const token = syntheticToken('at', maxBody);
  const findings = scan(token);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'gitlab-pat');
  assert.equal(findings[0].match, token);
});

test('redacts GitLab personal access tokens', () => {
  const token = syntheticToken('at');
  const redacted = redact(`GITLAB_TOKEN=${token}`);

  assert.equal(redacted.count, 1);
  assert.equal(redacted.text, 'GITLAB_TOKEN=[REDACTED:GITLAB_PAT]');
});

test('ignores malformed GitLab tokens', () => {
  const malformed = [
    syntheticToken('at', defaultBody.slice(0, 19)),
    syntheticToken('at', [defaultBody, 'M7n6O5p4Q3r2S1t0Z'].join('')),
    syntheticToken('xx'),
    ['glp', 'at', defaultBody].join(''),
    syntheticToken('at', 'ab'.repeat(10)),
    ['glp', 'at', '-', 'YOUR_API_KEY_HERE_XXXX'].join('')
  ];

  for (const token of malformed) {
    assert.equal(scan(token).length, 0, token);
  }
});
