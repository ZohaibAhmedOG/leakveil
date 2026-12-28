'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, redact } = require('../../src');

const hexBody = ['9f2c7a41', 'b8e03d6f', '5a1c94e2', '7b60d831'].join('');

function syntheticToken(kind, body = hexBody) {
  return ['shp', kind, '_', body].join('');
}

test('detects Shopify access tokens for every supported prefix', () => {
  for (const kind of ['at', 'ca', 'pa', 'ss']) {
    const token = syntheticToken(kind);
    const findings = scan(`SHOPIFY_ACCESS_TOKEN=${token}`);

    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, 'shopify-access-token');
    assert.equal(findings[0].provider, 'shopify');
    assert.equal(findings[0].severity, 'critical');
    assert.equal(findings[0].match, token);
  }
});

test('detects uppercase hexadecimal Shopify access tokens', () => {
  const token = syntheticToken('at', hexBody.toUpperCase());
  const findings = scan(token);

  assert.equal(findings.length, 1);
  assert.equal(findings[0].ruleId, 'shopify-access-token');
});

test('redacts Shopify access tokens', () => {
  const token = syntheticToken('at');
  const redacted = redact(`SHOPIFY_ACCESS_TOKEN=${token}`);

  assert.equal(redacted.count, 1);
  assert.equal(
    redacted.text,
    'SHOPIFY_ACCESS_TOKEN=[REDACTED:SHOPIFY_ACCESS_TOKEN]'
  );
});

test('ignores malformed Shopify access tokens', () => {
  const malformed = [
    syntheticToken('at', hexBody.slice(0, 31)),
    syntheticToken('at', `${hexBody}0`),
    syntheticToken('at', `${hexBody.slice(0, 31)}g`),
    syntheticToken('xx'),
    syntheticToken('at', '0'.repeat(32)),
    ['shp', 'at', '_', 'YOUR_ACCESS_TOKEN_HERE'].join('')
  ];

  for (const token of malformed) {
    assert.equal(scan(token).length, 0, token);
  }
});
