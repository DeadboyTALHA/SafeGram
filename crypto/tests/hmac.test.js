// crypto/tests/hmac.test.js
// RFC 4231 test vectors for HMAC-SHA256.

'use strict';

const { hmacSha256Hex } = require('../hmac');

describe('HMAC-SHA256 (RFC 2104 / RFC 4231) known-answer tests', () => {
  test('RFC 4231 Test Case 1', () => {
    const key = Buffer.from('0b'.repeat(20), 'hex');
    const data = 'Hi There';
    expect(hmacSha256Hex(key, data)).toBe(
      'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7'
    );
  });

  test('RFC 4231 Test Case 2', () => {
    const key = 'Jefe';
    const data = 'what do ya want for nothing?';
    expect(hmacSha256Hex(key, data)).toBe(
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843'
    );
  });

  test('RFC 4231 Test Case 3', () => {
    const key = Buffer.from('aa'.repeat(20), 'hex');
    const data = Buffer.from('dd'.repeat(50), 'hex');
    expect(hmacSha256Hex(key, data)).toBe(
      '773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe'
    );
  });

  test('RFC 4231 Test Case 4', () => {
    const key = Buffer.from(
      '0102030405060708090a0b0c0d0e0f10111213141516171819',
      'hex'
    );
    const data = Buffer.from('cd'.repeat(50), 'hex');
    expect(hmacSha256Hex(key, data)).toBe(
      '82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b'
    );
  });

  test('RFC 4231 Test Case 6 (key longer than block size)', () => {
    const key = Buffer.from('aa'.repeat(131), 'hex');
    const data = 'Test Using Larger Than Block-Size Key - Hash Key First';
    expect(hmacSha256Hex(key, data)).toBe(
      '60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54'
    );
  });

  test('RFC 4231 Test Case 7 (long key + long message)', () => {
    const key = Buffer.from('aa'.repeat(131), 'hex');
    const data =
      'This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.';
    expect(hmacSha256Hex(key, data)).toBe(
      '9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2'
    );
  });
});