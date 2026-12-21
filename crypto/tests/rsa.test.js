// crypto/tests/rsa.test.js
const { generateKeyPair, oaepEncrypt, oaepDecrypt, pkcs1Sign, pkcs1Verify } = require('../rsa');
 
describe('RSA-2048 (from scratch) — round-trip tests', () => {
  // Key generation is slow-ish (prime search); generate once and reuse
  // across tests in this file.
  let keyPair;
  beforeAll(() => {
    keyPair = generateKeyPair(2048);
  }, 30000); // allow up to 30s for key generation on slower machines
 
  test('OAEP encrypt/decrypt round-trip recovers the original message', () => {
    const message = Buffer.from('talha.minhaz@example.com', 'utf8');
    const ciphertext = oaepEncrypt(message, keyPair.publicKey);
    const decrypted = oaepDecrypt(ciphertext, keyPair.privateKey);
    expect(decrypted.equals(message)).toBe(true);
  });
 
  test('ciphertext is not equal to plaintext and is modulus-sized', () => {
    const message = Buffer.from('some PII value', 'utf8');
    const ciphertext = oaepEncrypt(message, keyPair.publicKey);
    expect(ciphertext.equals(message)).toBe(false);
    expect(ciphertext.length).toBe(256); // 2048 bits / 8
  });
 
  test('oversized message is rejected with a clear error', () => {
    const tooLong = Buffer.alloc(300, 'a'.charCodeAt(0));
    expect(() => oaepEncrypt(tooLong, keyPair.publicKey)).toThrow(/too long/);
  });
 
  test('PKCS#1 v1.5 sign/verify round-trip', () => {
    const message = Buffer.from('rotate key v3', 'utf8');
    const signature = pkcs1Sign(message, keyPair.privateKey);
    expect(pkcs1Verify(message, signature, keyPair.publicKey)).toBe(true);
  });
 
  test('tampered message fails signature verification', () => {
    const message = Buffer.from('rotate key v3', 'utf8');
    const tampered = Buffer.from('rotate key v4', 'utf8');
    const signature = pkcs1Sign(message, keyPair.privateKey);
    expect(pkcs1Verify(tampered, signature, keyPair.publicKey)).toBe(false);
  });
});
