
'use strict';

const {
  modpow, modinv, isProbablePrime, randomBigIntInRange,
  bytesToBigInt, bigIntToBytes,
} = require('./bigint');
const { sha256 } = require('./sha256');
const { randomBytes } = require('crypto');

const PUBLIC_EXPONENT = 65537n; // standard choice (0x10001), small + secure

/**
 * Generates a random prime of approximately the given bit length,
 * guaranteed odd and with the top bit set (so the product of two
 * such primes has the expected total bit length).
 */
function generatePrime(bitLength) {
  while (true) {
    const min = 1n << BigInt(bitLength - 1);
    const max = (1n << BigInt(bitLength)) - 1n;
    let candidate = randomBigIntInRange(min, max);
    candidate |= 1n; // force odd
    candidate |= min; // force top bit set
    if (isProbablePrime(candidate, 40)) {
      return candidate;
    }
  }
}

/**
 * Generates an RSA key pair.
 * @param {number} bits total modulus bit length (2048 for this project)
 * @returns {{publicKey: {e: bigint, n: bigint}, privateKey: {d: bigint, n: bigint}}}
 */
function generateKeyPair(bits = 2048) {
  const halfBits = bits / 2;
  let p, q, n, phi, d;

  while (true) {
    p = generatePrime(halfBits);
    q = generatePrime(halfBits);
    if (p === q) continue; // vanishingly unlikely, but guard anyway

    n = p * q;
    const phiCandidate = (p - 1n) * (q - 1n);

    // e must be coprime with phi(n); 65537 almost always is, but check
    try {
      d = modinv(PUBLIC_EXPONENT, phiCandidate);
    } catch (err) {
      continue; // no inverse exists for this p,q pair — retry
    }

    phi = phiCandidate;
    break;
  }

  return {
    publicKey: { e: PUBLIC_EXPONENT, n },
    privateKey: { d, n },
  };
}

/**
 * MGF1 mask generation function (RFC 8017 Appendix B.2.1),
 * built on our own sha256.
 */
function mgf1(seed, maskLength) {
  const hLen = 32;
  const chunks = [];
  const iterations = Math.ceil(maskLength / hLen);
  for (let counter = 0; counter < iterations; counter++) {
    const counterBuf = Buffer.alloc(4);
    counterBuf.writeUInt32BE(counter, 0);
    chunks.push(sha256(Buffer.concat([seed, counterBuf])));
  }
  return Buffer.concat(chunks).subarray(0, maskLength);
}

function xorBuffers(a, b) {
  const out = Buffer.alloc(a.length);
  for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
  return out;
}

/**
 * RSA-OAEP encrypt (RFC 8017 section 7.1.1).
 * @param {Buffer} message plaintext, must fit OAEP's size limit (see chunked-rsa.js for larger payloads)
 * @param {{e: bigint, n: bigint}} publicKey
 * @returns {Buffer} ciphertext, same byte length as the modulus
 */
function oaepEncrypt(message, publicKey) {
  const { e, n } = publicKey;
  const modBytes = Math.ceil(n.toString(2).length / 8);
  const hLen = 32;
  const maxMessageLen = modBytes - 2 * hLen - 2;

  if (message.length > maxMessageLen) {
    throw new Error(
      `oaepEncrypt: message too long (${message.length} bytes, max ${maxMessageLen}). ` +
      'Use chunked-rsa.js for larger payloads.'
    );
  }

  const lHash = sha256(Buffer.alloc(0)); // label is empty string, per our usage
  const psLen = modBytes - message.length - 2 * hLen - 2;
  const ps = Buffer.alloc(psLen); // zero-filled padding string

  const dataBlock = Buffer.concat([lHash, ps, Buffer.from([0x01]), message]);

  const seed = randomBytes(hLen);
  const dbMask = mgf1(seed, dataBlock.length);
  const maskedDb = xorBuffers(dataBlock, dbMask);

  const seedMask = mgf1(maskedDb, hLen);
  const maskedSeed = xorBuffers(seed, seedMask);

  const encodedMessage = Buffer.concat([Buffer.from([0x00]), maskedSeed, maskedDb]);

  const m = bytesToBigInt(encodedMessage);
  const c = modpow(m, e, n);
  return bigIntToBytes(c, modBytes);
}

/**
 * RSA-OAEP decrypt (RFC 8017 section 7.1.2).
 * @param {Buffer} ciphertext
 * @param {{d: bigint, n: bigint}} privateKey
 * @returns {Buffer} plaintext
 */
function oaepDecrypt(ciphertext, privateKey) {
  const { d, n } = privateKey;
  const modBytes = Math.ceil(n.toString(2).length / 8);
  const hLen = 32;

  const c = bytesToBigInt(ciphertext);
  const m = modpow(c, d, n);
  const encodedMessage = bigIntToBytes(m, modBytes);

  const maskedSeed = encodedMessage.subarray(1, 1 + hLen);
  const maskedDb = encodedMessage.subarray(1 + hLen);

  const seedMask = mgf1(maskedDb, hLen);
  const seed = xorBuffers(maskedSeed, seedMask);

  const dbMask = mgf1(seed, maskedDb.length);
  const dataBlock = xorBuffers(maskedDb, dbMask);

  const lHash = dataBlock.subarray(0, hLen);
  const expectedLHash = sha256(Buffer.alloc(0));
  if (!lHash.equals(expectedLHash)) {
    throw new Error('oaepDecrypt: lHash mismatch — corrupted ciphertext or wrong key');
  }

  // Find the 0x01 separator after the zero padding string
  let i = hLen;
  while (i < dataBlock.length && dataBlock[i] === 0x00) i++;
  if (dataBlock[i] !== 0x01) {
    throw new Error('oaepDecrypt: padding separator (0x01) not found — corrupted ciphertext');
  }

  return dataBlock.subarray(i + 1);
}

// DER prefix for SHA-256 in a DigestInfo structure (RFC 8017 section 9.2,
// the standard fixed ASN.1 prefix used before the raw 32-byte digest).
const SHA256_DIGEST_INFO_PREFIX = Buffer.from(
  '3031300d060960864801650304020105000420', 'hex'
);

/**
 * PKCS#1 v1.5 signing (RFC 8017 section 8.2.1).
 * @param {Buffer} message
 * @param {{d: bigint, n: bigint}} privateKey
 * @returns {Buffer} signature, same byte length as the modulus
 */
function pkcs1Sign(message, privateKey) {
  const { d, n } = privateKey;
  const modBytes = Math.ceil(n.toString(2).length / 8);

  const digest = sha256(message);
  const digestInfo = Buffer.concat([SHA256_DIGEST_INFO_PREFIX, digest]);

  const psLen = modBytes - digestInfo.length - 3;
  if (psLen < 8) throw new Error('pkcs1Sign: modulus too small for this digest');
  const ps = Buffer.alloc(psLen, 0xff);

  const encoded = Buffer.concat([
    Buffer.from([0x00, 0x01]), ps, Buffer.from([0x00]), digestInfo,
  ]);

  const m = bytesToBigInt(encoded);
  const s = modpow(m, d, n);
  return bigIntToBytes(s, modBytes);
}

/**
 * PKCS#1 v1.5 signature verification.
 * @param {Buffer} message
 * @param {Buffer} signature
 * @param {{e: bigint, n: bigint}} publicKey
 * @returns {boolean}
 */
function pkcs1Verify(message, signature, publicKey) {
  const { e, n } = publicKey;
  const modBytes = Math.ceil(n.toString(2).length / 8);

  const s = bytesToBigInt(signature);
  const m = modpow(s, e, n);
  const encoded = bigIntToBytes(m, modBytes);

  const digest = sha256(message);
  const expectedDigestInfo = Buffer.concat([SHA256_DIGEST_INFO_PREFIX, digest]);
  const expectedPsLen = modBytes - expectedDigestInfo.length - 3;
  const expectedPs = Buffer.alloc(expectedPsLen, 0xff);
  const expected = Buffer.concat([
    Buffer.from([0x00, 0x01]), expectedPs, Buffer.from([0x00]), expectedDigestInfo,
  ]);

  return encoded.equals(expected);
}

// crypto/rsa.js — final export block (replaces the individual
// module.exports lines shown inline above)
module.exports = {
  generateKeyPair,
  PUBLIC_EXPONENT,
  oaepEncrypt,
  oaepDecrypt,
  pkcs1Sign,
  pkcs1Verify,
  mgf1, // exported for testing only
};
