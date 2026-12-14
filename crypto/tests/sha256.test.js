// crypto/tests/sha256.test.js
// NIST CAVP known-answer tests for SHA-256.

'use strict';

const { sha256Hex } = require('../sha256');

describe('SHA-256 (FIPS 180-4) known-answer tests', () => {
  test('NIST CAVP: "abc"', () => {
    expect(sha256Hex('abc')).toBe(
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
    );
  });

  test('NIST CAVP: empty string', () => {
    expect(sha256Hex('')).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
    );
  });

  test('NIST CAVP: "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"', () => {
    expect(sha256Hex('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')).toBe(
      '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'
    );
  });

  test('NIST: 1,000,000 "a" characters', () => {
    const millionA = Buffer.alloc(1000000, 0x61);
    expect(sha256Hex(millionA)).toBe(
      'cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0'
    );
  });
});