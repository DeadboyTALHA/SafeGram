
// crypto/ecc.js (part 1 of 4 — curve parameters & point arithmetic)
'use strict';

const { modpow, modinv, randomBigIntInRange, bytesToBigInt, bigIntToBytes } = require('./bigint');
const { sha256 } = require('./sha256');

// NIST P-256 (secp256r1) domain parameters, FIPS 186-5 Appendix A.2.
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const A = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffcn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;
const Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296n;
const Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5n;
const N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n; // order of G

const G = { x: Gx, y: Gy, infinity: false };
const INFINITY = { x: 0n, y: 0n, infinity: true };

/** Modular inverse specifically mod the curve prime P. */
function invModP(x) {
  return modinv(x, P);
}

/**
 * Adds two points on the curve (SEC 1 v2.0 section 2.2.1).
 * Handles P === Q (doubling) and point-at-infinity as special cases.
 */
function pointAdd(p1, p2) {
  if (p1.infinity) return p2;
  if (p2.infinity) return p1;

  if (p1.x === p2.x) {
    if ((p1.y + p2.y) % P === 0n) {
      return INFINITY; // P + (-P) = infinity
    }
    return pointDouble(p1);
  }

  const lambda = ((p2.y - p1.y + P) * invModP((p2.x - p1.x + P) % P)) % P;
  const x3 = (lambda * lambda - p1.x - p2.x + 2n * P) % P;
  const y3 = (lambda * (p1.x - x3 + P) - p1.y + P) % P;

  return { x: ((x3 % P) + P) % P, y: ((y3 % P) + P) % P, infinity: false };
}

/**
 * Doubles a point on the curve (SEC 1 v2.0 section 2.2.1).
 */
function pointDouble(p1) {
  if (p1.infinity) return INFINITY;
  if (p1.y === 0n) return INFINITY;

  const lambda = ((3n * p1.x * p1.x + A) * invModP((2n * p1.y) % P)) % P;
  const x3 = (lambda * lambda - 2n * p1.x + 2n * P) % P;
  const y3 = (lambda * (p1.x - x3 + P) - p1.y + P) % P;

  return { x: ((x3 % P) + P) % P, y: ((y3 % P) + P) % P, infinity: false };
}

/**
 * Scalar multiplication via double-and-add (SEC 1 v2.0 section 2.2.1).
 * @param {bigint} k scalar
 * @param {object} point point to multiply
 */
function scalarMult(k, point) {
  let result = INFINITY;
  let addend = point;
  let n = k;
  while (n > 0n) {
    if (n & 1n) {
      result = pointAdd(result, addend);
    }
    addend = pointDouble(addend);
    n >>= 1n;
  }
  return result;
}

// crypto/ecc.js (part 2 of 4 — key generation, point encoding)

/**
 * Generates an ECC key pair on P-256.
 * @returns {{privateKey: bigint, publicKey: {x: bigint, y: bigint}}}
 */
function generateKeyPair() {
  const privateKey = randomBigIntInRange(1n, N - 1n);
  const publicKey = scalarMult(privateKey, G);
  return { privateKey, publicKey };
}

/**
 * Encodes a public point in SEC 1 compressed form:
 * 0x02 or 0x03 prefix (parity of y) followed by the 32-byte x coordinate.
 * @param {{x: bigint, y: bigint}} point
 * @returns {Buffer} 33 bytes
 */
function compressPoint(point) {
  const prefix = (point.y % 2n === 0n) ? 0x02 : 0x03;
  const xBytes = bigIntToBytes(point.x, 32);
  return Buffer.concat([Buffer.from([prefix]), xBytes]);
}

/**
 * Decompresses a SEC 1 compressed point back to (x, y) by solving
 * y^2 = x^3 + ax + b (mod P) and picking the root with matching parity.
 * Uses the fact that P mod 4 === 3 for P-256, so the square root is
 * y = v^((P+1)/4) mod P.
 * @param {Buffer} compressed 33-byte compressed point
 * @returns {{x: bigint, y: bigint, infinity: false}}
 */
function decompressPoint(compressed) {
  const prefix = compressed[0];
  const x = bytesToBigInt(compressed.subarray(1));
  const rhs = (modpow(x, 3n, P) + A * x + B) % P;
  let y = modpow(rhs, (P + 1n) / 4n, P);
  const wantOdd = prefix === 0x03;
  const isOdd = (y % 2n) === 1n;
  if (wantOdd !== isOdd) {
    y = (P - y) % P;
  }
  return { x, y, infinity: false };
}

// crypto/ecc.js (part 3 of 4 — ECDH)

/**
 * Elliptic Curve Diffie-Hellman: derives a shared secret point from
 * one side's private key and the other side's public key (SEC 1 v2.0
 * section 3.3.1). The x-coordinate of the resulting point is the
 * shared secret, which callers should pass through a hash (never used
 * directly as cipher key material in this project — see ecies.js).
 * @param {bigint} privateKey my private key
 * @param {{x: bigint, y: bigint}} theirPublicKey
 * @returns {bigint} shared secret x-coordinate
 */
function ecdh(privateKey, theirPublicKey) {
  const sharedPoint = scalarMult(privateKey, theirPublicKey);
  if (sharedPoint.infinity) {
    throw new Error('ecdh: resulting point is the point at infinity — invalid key pair');
  }
  return sharedPoint.x;
}

// crypto/ecc.js (part 4 of 4 — ECDSA)

/**
 * ECDSA signing (SEC 1 v2.0 section 4.1.3 / FIPS 186-5 section 6.4).
 * @param {Buffer} message
 * @param {bigint} privateKey
 * @returns {{r: bigint, s: bigint}}
 */
function ecdsaSign(message, privateKey) {
  const digest = sha256(message);
  const z = bytesToBigInt(digest) % N; // truncate to curve order bit length

  let r, s;
  do {
    const k = randomBigIntInRange(1n, N - 1n);
    const point = scalarMult(k, G);
    r = point.x % N;
    if (r === 0n) continue;

    const kInv = modinv(k, N);
    s = (kInv * (z + r * privateKey)) % N;
  } while (r === 0n || s === 0n);

  return { r, s };
}

/**
 * ECDSA verification (SEC 1 v2.0 section 4.1.4).
 * @param {Buffer} message
 * @param {{r: bigint, s: bigint}} signature
 * @param {{x: bigint, y: bigint}} publicKey
 * @returns {boolean}
 */
function ecdsaVerify(message, signature, publicKey) {
  const { r, s } = signature;
  if (r <= 0n || r >= N || s <= 0n || s >= N) return false;

  const digest = sha256(message);
  const z = bytesToBigInt(digest) % N;

  const sInv = modinv(s, N);
  const u1 = (z * sInv) % N;
  const u2 = (r * sInv) % N;

  const point = pointAdd(scalarMult(u1, G), scalarMult(u2, publicKey));
  if (point.infinity) return false;

  return (point.x % N) === r;
}

module.exports = {
  P, A, B, G, N, INFINITY,
  pointAdd, pointDouble, scalarMult,
  generateKeyPair, compressPoint, decompressPoint,
  ecdh, ecdsaSign, ecdsaVerify,
};
