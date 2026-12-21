// crypto/tests/ecc.test.js
const {
  generateKeyPair, compressPoint, decompressPoint, ecdh, ecdsaSign, ecdsaVerify, scalarMult, G,
} = require('../ecc');
 
describe('ECC P-256 (from scratch)', () => {
  test('generated public key is a valid point (G * privateKey)', () => {
    const { privateKey, publicKey } = generateKeyPair();
    const recomputed = scalarMult(privateKey, G);
    expect(recomputed.x).toBe(publicKey.x);
    expect(recomputed.y).toBe(publicKey.y);
  });
 
  test('compress/decompress round-trip recovers the original point', () => {
    const { publicKey } = generateKeyPair();
    const compressed = compressPoint(publicKey);
    expect(compressed.length).toBe(33);
    const decompressed = decompressPoint(compressed);
    expect(decompressed.x).toBe(publicKey.x);
    expect(decompressed.y).toBe(publicKey.y);
  });
 
  test('ECDH: both sides derive the same shared secret', () => {
    const alice = generateKeyPair();
    const bob = generateKeyPair();
    const aliceShared = ecdh(alice.privateKey, bob.publicKey);
    const bobShared = ecdh(bob.privateKey, alice.publicKey);
    expect(aliceShared).toBe(bobShared);
  });
 
  test('ECDSA sign/verify round-trip', () => {
    const { privateKey, publicKey } = generateKeyPair();
    const message = Buffer.from('post content hash or key version string', 'utf8');
    const signature = ecdsaSign(message, privateKey);
    expect(ecdsaVerify(message, signature, publicKey)).toBe(true);
  });
 
  test('ECDSA verification fails for a tampered message', () => {
    const { privateKey, publicKey } = generateKeyPair();
    const message = Buffer.from('original', 'utf8');
    const tampered = Buffer.from('tampered', 'utf8');
    const signature = ecdsaSign(message, privateKey);
    expect(ecdsaVerify(tampered, signature, publicKey)).toBe(false);
  });
});
