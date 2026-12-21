// crypto/tests/totp.test.js
const { hotp, totp, verifyTotp, base32Encode, base32Decode } = require('../totp');
 
describe('TOTP (RFC 6238, from scratch)', () => {
  test('base32 encode/decode round-trip', () => {
    const original = Buffer.from('12345678901234567890', 'utf8');
    const encoded = base32Encode(original);
    const decoded = base32Decode(encoded);
    expect(decoded.equals(original)).toBe(true);
  });
 
  test('TOTP code is deterministic for a fixed secret and timestamp', () => {
    const secret = Buffer.from('12345678901234567890', 'utf8');
    const code1 = totp(secret, { timestamp: 59 });
    const code2 = totp(secret, { timestamp: 59 });
    expect(code1).toBe(code2);
    expect(code1).toMatch(/^[0-9]{6}$/);
  });
 
  test('TOTP code changes once the time step boundary is crossed', () => {
    const secret = Buffer.from('12345678901234567890', 'utf8');
    const codeStep0 = totp(secret, { timestamp: 0 });
    const codeStep1 = totp(secret, { timestamp: 30 });
    expect(codeStep0).not.toBe(codeStep1);
  });
 
  test('verifyTotp accepts the correct current code', () => {
    const secret = Buffer.from('12345678901234567890', 'utf8');
    const timestamp = 1000000;
    const code = totp(secret, { timestamp });
    const result = verifyTotp(code, secret, { timestamp });
    expect(result.valid).toBe(true);
  });
 
  test('verifyTotp rejects a code from far outside the window', () => {
    const secret = Buffer.from('12345678901234567890', 'utf8');
    const oldCode = totp(secret, { timestamp: 1000000 });
    const result = verifyTotp(oldCode, secret, { timestamp: 1000000 + 3000, window: 1 });
    expect(result.valid).toBe(false);
  });
});
