'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, redact } = require('../../src');

const resendBody = 'Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4';

function syntheticToken(prefix = 're', body = resendBody) {
  return [prefix, body].join('_');
}

test('detects Resend API keys', () => {
  const token = syntheticToken();
  const findings = scan(`RESEND_API_KEY=${token}`);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'resend-api-key');
  assert.equal(findings[0].provider, 'resend');
  assert.equal(findings[0].severity, 'high');
  assert.equal(findings[0].match, token);
});

test('detects Resend API keys with uppercase and underscore characters', () => {
  const token = syntheticToken('re', 'Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4_Yz5A6b7');
  const findings = scan(token);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'resend-api-key');
  assert.equal(findings[0].match, token);
});

test('redacts Resend API keys', () => {
  const token = syntheticToken();
  const redacted = redact(`Authorization: Bearer ${token}`);

  assert.equal(redacted.count, 1);
  assert.equal(
    redacted.text,
    'Authorization: Bearer [REDACTED:RESEND_API_KEY]'
  );
});

test('ignores malformed or placeholder Resend API keys', () => {
  const malformed = [
    syntheticToken('re', resendBody.slice(0, 23)),
    syntheticToken('re', 'Ab3Cd4Ef5Gh6Ij7Kl8Mn9Op0Qr1St2Uv3Wx4Ab3Cd4Ef5Gh6Ij7Kl'),
    syntheticToken('re', 'Ab3Cd4Ef5Gh6-Ij7Kl8Mn9Op0Qr1St2Uv3Wx4'),
    syntheticToken('re', '0'.repeat(32)),
    syntheticToken('rs', resendBody),
    ['re', 'YOUR_API_KEY_HERE'].join('_')
  ];

  for (const token of malformed) {
    assert.equal(scan(token).length, 0, token);
  }
});
