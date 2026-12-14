// crypto/bigint.js
// Big-integer helpers for RSA/ECC (used starting Sprint 2).
// Pure BigInt math - no Node crypto built-ins except crypto.randomBytes.

'use strict';

const { randomBytes } = require('crypto');

/**
 * Modular exponentiation: computes (base ^ exp) mod mod
 * using square-and-multiply. All inputs/outputs are BigInt.
 */
function modpow(base, exp, mod) {
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  if (base < 0n) base += mod;
  while (exp > 0n) {
    if (exp & 1n) {
      result = (result * base) % mod;
    }
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

/**
 * Extended Euclidean algorithm.
 * Returns [g, x, y] such that a*x + b*y = g = gcd(a, b).
 */
function extendedEuclid(a, b) {
  if (b === 0n) return [a, 1n, 0n];
  const [g, x1, y1] = extendedEuclid(b, a % b);
  const x = y1;
  const y = x1 - (a / b) * y1;
  return [g, x, y];
}

/**
 * Modular multiplicative inverse of a mod m.
 * Throws if no inverse exists (gcd(a, m) !== 1).
 */
function modinv(a, m) {
  a = ((a % m) + m) % m;
  const [g, x] = extendedEuclid(a, m);
  if (g !== 1n) throw new Error('modinv: no modular inverse exists (gcd !== 1)');
  return ((x % m) + m) % m;
}

function bytesToBigInt(buf) {
  let result = 0n;
  for (const byte of buf) {
    result = (result << 8n) | BigInt(byte);
  }
  return result;
}

function bigIntToBytes(num, length) {
  const out = Buffer.alloc(length);
  let n = num;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(n & 0xffn);
    n >>= 8n;
  }
  if (n !== 0n) throw new Error('bigIntToBytes: integer too large for length');
  return out;
}

/**
 * Generates a cryptographically random BigInt uniformly distributed
 * in [min, max]. Uses crypto.randomBytes only (permitted), with
 * rejection sampling to avoid modulo bias.
 */
function randomBigIntInRange(min, max) {
  const range = max - min + 1n;
  const bitLength = range.toString(2).length;
  const byteLength = Math.ceil(bitLength / 8);
  let result;
  do {
    const buf = randomBytes(byteLength);
    const excessBits = byteLength * 8 - bitLength;
    if (excessBits > 0) {
      buf[0] &= 0xff >> excessBits;
    }
    result = bytesToBigInt(buf);
  } while (result >= range);
  return min + result;
}

/**
 * Miller-Rabin primality test.
 */
function isProbablePrime(n, rounds = 40) {
  if (n < 2n) return false;
  const smallPrimes = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
  for (const p of smallPrimes) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }

  // Write n - 1 = 2^r * d with d odd
  let d = n - 1n;
  let r = 0n;
  while (d % 2n === 0n) {
    d /= 2n;
    r += 1n;
  }

  witnessLoop: for (let i = 0; i < rounds; i++) {
    const a = randomBigIntInRange(2n, n - 2n);
    let x = modpow(a, d, n);
    if (x === 1n || x === n - 1n) continue;
    for (let j = 0n; j < r - 1n; j++) {
      x = modpow(x, 2n, n);
      if (x === n - 1n) continue witnessLoop;
    }
    return false;
  }
  return true;
}

module.exports = {
  modpow,
  extendedEuclid,
  modinv,
  isProbablePrime,
  randomBigIntInRange,
  bytesToBigInt,
  bigIntToBytes,
};