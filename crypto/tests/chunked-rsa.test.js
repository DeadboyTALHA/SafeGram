// crypto/tests/chunked-rsa.test.js
const { chunkedEncrypt, chunkedDecrypt, sealToBase64, openFromBase64, MAX_CHUNK_BYTES } = require('../chunked-rsa');
const rsa = require('../rsa');
 
describe('chunked-rsa.js — large payload support', () => {
  let keyPair;
  beforeAll(() => {
    keyPair = rsa.generateKeyPair(2048);
  }, 30000);
 
  test('a short payload (under the single-chunk limit) round-trips correctly', () => {
    const plaintext = Buffer.from('short post', 'utf8');
    const chunks = chunkedEncrypt(plaintext, keyPair.publicKey);
    expect(chunks.length).toBe(1);
    const decrypted = chunkedDecrypt(chunks, keyPair.privateKey);
    expect(decrypted.equals(plaintext)).toBe(true);
  });
 
  test('a payload longer than MAX_CHUNK_BYTES splits into multiple chunks and round-trips', () => {
    const longText = 'A'.repeat(MAX_CHUNK_BYTES * 3 + 50); // spans 4 chunks
    const plaintext = Buffer.from(longText, 'utf8');
    const chunks = chunkedEncrypt(plaintext, keyPair.publicKey);
    expect(chunks.length).toBe(4);
    const decrypted = chunkedDecrypt(chunks, keyPair.privateKey);
    expect(decrypted.toString('utf8')).toBe(longText);
  });
 
  test('sealToBase64/openFromBase64 round-trip a realistic post length', () => {
    const post = 'This is a SafeGram post that is intentionally longer than one ' +
      'hundred and ninety bytes so it exercises the chunking logic end to end, ' +
      'proving requirement #6 and #7 both hold for realistic post sizes.';
    const plaintext = Buffer.from(post, 'utf8');
    const sealed = sealToBase64(plaintext, keyPair.publicKey);
    const opened = openFromBase64(sealed, keyPair.privateKey);
    expect(opened.toString('utf8')).toBe(post);
  });
 
  test('an empty plaintext still produces exactly one chunk and round-trips', () => {
    const chunks = chunkedEncrypt(Buffer.alloc(0), keyPair.publicKey);
    expect(chunks.length).toBe(1);
    const decrypted = chunkedDecrypt(chunks, keyPair.privateKey);
    expect(decrypted.length).toBe(0);
  });
 
  test('a corrupted base64 length (not a multiple of 256) is rejected clearly', () => {
    const badBase64 = Buffer.alloc(300).toString('base64'); // 300 is not a multiple of 256
    expect(() => openFromBase64(badBase64, keyPair.privateKey)).toThrow(/not a multiple/);
  });
});
