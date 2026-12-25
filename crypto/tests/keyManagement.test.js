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
 
  // --- Sprint 5 regression tests ------------------------------------
  // The Sprint 3 fix above only ever tested kind='rsa'. It introduced a
  // separate bug for kind='ecc': the original code called JSON.parse on
  // both fields *before* branching on `kind`, so a genuine ECC row (a
  // plain base64 string, not JSON) threw a SyntaxError on every single
  // call and was always rejected. These tests cover the 'ecc' branch so
  // that regression can never silently come back.
  test('accepts a well-formed ECC key row (plain base64 strings, not JSON)', () => {
    const goodEccRow = {
      // Realistic shape: a base64 compressed point and a base64 RSA
      // ciphertext -- neither one is JSON, which is the whole point.
      public_key: 'A4RJPqlOHL/CdrHZfzgziLHKLj73I2yV14jb/lTRkq9D',
      private_key_enc: 'kS3f9c+1pQm7xZ2vN8wL4rT6yU0oP5aB1dE7gH9iJ2k=',
    };
    expect(isValidKeyRow(goodEccRow, 'ecc')).toBe(true);
  });
 
  test('rejects an ECC row with null columns', () => {
    const brokenEccRow = { public_key: null, private_key_enc: null };
    expect(isValidKeyRow(brokenEccRow, 'ecc')).toBe(false);
  });
 
  test('rejects an ECC row with an empty-string column', () => {
    const brokenEccRow = { public_key: '', private_key_enc: 'kS3f9c+1pQm7xZ2vN8w=' };
    expect(isValidKeyRow(brokenEccRow, 'ecc')).toBe(false);
  });
});
