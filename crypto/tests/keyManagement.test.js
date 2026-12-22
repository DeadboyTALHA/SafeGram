'use strict';

const { isValidKeyRow } = require('../../lib/keyManagement');

describe('isValidKeyRow — Sprint 3 bug fix regression test', () => {
  test('rejects a row with NULL columns (the exact Sprint 2 crash scenario)', () => {
    const brokenRow = { public_key: null, private_key_enc: null };
    expect(isValidKeyRow(brokenRow, 'rsa')).toBe(false);
  });

  test('rejects a row with truncated/invalid JSON', () => {
    const brokenRow = { public_key: '{"e":"655', private_key_enc: null };
    expect(isValidKeyRow(brokenRow, 'rsa')).toBe(false);
  });

  test('rejects undefined entirely (no row found)', () => {
    expect(isValidKeyRow(undefined, 'rsa')).toBe(false);
  });

  test('accepts a well-formed RSA key row', () => {
    const goodRow = {
      public_key: JSON.stringify({ e: '65537', n: '123456789012345' }),
      private_key_enc: JSON.stringify({ d: '987654321098765', n: '123456789012345' }),
    };
    expect(isValidKeyRow(goodRow, 'rsa')).toBe(true);
  });

  test('rejects an RSA row missing the n field', () => {
    const badRow = {
      public_key: JSON.stringify({ e: '65537' }), // n missing
      private_key_enc: JSON.stringify({ d: '987654321098765', n: '123456789012345' }),
    };
    expect(isValidKeyRow(badRow, 'rsa')).toBe(false);
  });
});