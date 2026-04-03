import { describe, it, expect, vi } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer Hardening V2', () => {
  it('should mask Base64-encoded versions of environment secrets', () => {
    // Mock a secret in process.env
    const originalEnv = { ...process.env };
    process.env.MY_APP_SECRET = 'SuperSecret123';
    const b64Secret = Buffer.from('SuperSecret123').toString('base64'); // U3VwZXJTZWNyZXQxMjM=

    const input = `My secret in base64 is ${b64Secret}`;
    const output = sanitizeOutput(input);

    expect(output).toBe('My secret in base64 is [MASKED_SECRET]');

    // Restore env
    process.env = originalEnv;
  });

  it('should mask NFKC-normalized versions of environment secrets', () => {
    const originalEnv = { ...process.env };
    // \u212B is Angstrom Sign, normalizes to \u00C5 (A with ring above)
    process.env.TOKEN_WITH_UNICODE = 'Secret\u212B';
    const normalizedSecret = 'Secret\u00C5';

    const input = `Your token is ${normalizedSecret}`;
    const output = sanitizeOutput(input);

    expect(output).toBe('Your token is [MASKED_SECRET]');

    // Restore env
    process.env = originalEnv;
  });

  it('should mask secrets identified by new key patterns (PASS, PWD, SALT, etc.)', () => {
    const originalEnv = { ...process.env };
    process.env.DB_PASS = 'P@ssword12345';
    process.env.APP_SALT = 'NaCl_Is_Tasty';
    process.env.API_SIGNATURE = 'Sig_987654321';

    const input = 'Values: P@ssword12345, NaCl_Is_Tasty, Sig_987654321';
    const output = sanitizeOutput(input);

    expect(output).toBe('Values: [MASKED_SECRET], [MASKED_SECRET], [MASKED_SECRET]');

    // Restore env
    process.env = originalEnv;
  });

  it('should correctly mask JWTs with word boundaries', () => {
    const validJwt = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
    const input = `Token: ${validJwt}`;
    const output = sanitizeOutput(input);
    expect(output).toBe('Token: [MASKED_JWT]');

    const invalidJwt = 'eyJ.not.a.jwt';
    expect(sanitizeOutput(invalidJwt)).toBe(invalidJwt);
  });

  it('should correctly mask AIza (GCP) keys with precision and boundaries', () => {
    const validKey = 'AIzaSyAs-7EXAMPLE_KEY_39_CHARS_LONG_123'; // 39 chars total
    expect(validKey.length).toBe(39);
    const input = `Key: ${validKey}`;
    const output = sanitizeOutput(input);
    expect(output).toBe('Key: [MASKED_KEY]');

    const shortKey = 'AIzaShort';
    expect(sanitizeOutput(shortKey)).toBe(shortKey);
  });

  it('should mask prefixed keys with word boundaries', () => {
    const key = 'AKIA1234567890ABCDEF';
    const input = `My key is ${key}`;
    expect(sanitizeOutput(input)).toBe('My key is [MASKED_KEY]');

    const partOfWord = `NOT${key}BUT`;
    // Should NOT mask if it's part of a larger word due to \b
    expect(sanitizeOutput(partOfWord)).toBe(partOfWord);
  });
});
