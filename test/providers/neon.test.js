'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, redact } = require('../../src');

const alphabet = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ9876543210';
const syntheticBody = (size) => Array.from({ length: size }, (_, i) => alphabet[(i * 17) % alphabet.length]).join('');
const token = (body, prefix = 'napi') => [prefix, body].join('_');
const options = { onlyRules: ['neon-api-key'] };

test('detects Neon keys at both length boundaries', () => {
  for (const size of [48, 64]) {
    const key = token(syntheticBody(size));
    const findings = scan(`NEON_API_KEY=${key}`);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'neon-api-key');
    assert.equal(findings[0].provider, 'neon');
    assert.equal(findings[0].severity, 'critical');
    assert.equal(findings[0].match, key);
  }
});

test('redacts a synthetic Neon API key', () => {
  const result = redact(`NEON_API_KEY=${token(syntheticBody(56))}`);
  assert.equal(result.count, 1);
  assert.equal(result.text, 'NEON_API_KEY=[REDACTED:NEON_API_KEY]');
});

test('ignores malformed Neon keys and embedded prefixes', () => {
  const body = syntheticBody(56);
  for (const invalid of [
    token(syntheticBody(47)),
    token(syntheticBody(65)),
    token(body, 'napiX'),
    token(body.slice(0, 27) + '-' + body.slice(28)),
    'x' + token(body)
  ]) {
    assert.equal(scan(invalid, options).length, 0);
  }
});

test('ignores low-entropy and obvious placeholder Neon keys', () => {
  for (const body of ['ab'.repeat(24), 'x'.repeat(48), 'placeholder' + syntheticBody(44)]) {
    assert.equal(scan(token(body), options).length, 0);
  }
});
