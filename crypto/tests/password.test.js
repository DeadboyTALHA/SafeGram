// crypto/tests/password.test.js
// Hash/verify round-trip and tamper tests for password hashing.

'use strict';

const {
  hashPassword,
  verifyPassword,
  DEFAULT_ITERATIONS,
} = require('../password');

describe('Salted iterated password hashing', () => {
  test('hash then verify succeeds', () => {
    const h = hashPassword('correct horse battery staple');
    expect(verifyPassword('correct horse battery staple', h)).toBe(true);
  });

  test('wrong password fails', () => {
    const h = hashPassword('correct horse battery staple');
    expect(verifyPassword('wrong password', h)).toBe(false);
  });

  test('same password produces different hashes (random salt)', () => {
    const h1 = hashPassword('samepassword');
    const h2 = hashPassword('samepassword');
    expect(h1).not.toBe(h2);
    expect(verifyPassword('samepassword', h1)).toBe(true);
    expect(verifyPassword('samepassword', h2)).toBe(true);
  });

  test('hash format is iterations:salt:hash', () => {
    const h = hashPassword('testpass');
    const parts = h.split(':');
    expect(parts.length).toBe(3);
    expect(parseInt(parts[0], 10)).toBe(DEFAULT_ITERATIONS);
    expect(parts[1]).toMatch(/^[0-9a-f]{32}$/); // 16-byte salt
    expect(parts[2]).toMatch(/^[0-9a-f]{64}$/); // 32-byte derived key
  });

  test('tampered stored hash fails verification', () => {
    const h = hashPassword('testpass');
    const parts = h.split(':');
    const tampered = `${parts[0]}:${parts[1]}:${'00'.repeat(32)}`;
    expect(verifyPassword('testpass', tampered)).toBe(false);
  });

  test('malformed hash strings fail safely', () => {
    expect(verifyPassword('x', '')).toBe(false);
    expect(verifyPassword('x', 'not-a-hash')).toBe(false);
    expect(verifyPassword('x', 'abc:def')).toBe(false);
    expect(verifyPassword('x', '0:aa:bb')).toBe(false);
  });
});