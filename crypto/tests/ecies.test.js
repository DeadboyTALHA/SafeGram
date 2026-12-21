// crypto/tests/ecies.test.js
const { sealEcies, openEcies } = require('../ecies');
const ecc = require('../ecc');
const rsa = require('../rsa');
 
describe('ECIES-style hybrid wrapping (ECC + RSA, from scratch)', () => {
  let recipientEcc, serverRsa;
 
  beforeAll(() => {
    recipientEcc = ecc.generateKeyPair();
    serverRsa = rsa.generateKeyPair(2048);
  }, 30000);
 
  test('seal/open round-trip recovers the original short plaintext', () => {
    const plaintext = Buffer.from('hello from Minhaz', 'utf8');
    const sealed = sealEcies(plaintext, recipientEcc.publicKey, serverRsa.publicKey);
    const opened = openEcies(sealed, recipientEcc.privateKey, serverRsa.privateKey);
    expect(opened.equals(plaintext)).toBe(true);
  });
 
  test('a swapped ephemeral public key is detected and rejected', () => {
    const plaintext = Buffer.from('sensitive post body', 'utf8');
    const sealed = sealEcies(plaintext, recipientEcc.publicKey, serverRsa.publicKey);
 
    const attackerEcc = ecc.generateKeyPair();
    const tamperedSealed = {
      ...sealed,
      ephemeralPublicKey: ecc.compressPoint(attackerEcc.publicKey).toString('base64'),
    };
 
    expect(() => openEcies(tamperedSealed, recipientEcc.privateKey, serverRsa.privateKey))
      .toThrow(/mismatch/);
  });
});
