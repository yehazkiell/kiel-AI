import { describe, it, expect } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer - IPv6 Masking', () => {
  it('should mask various IPv6 formats', () => {
    const cases = [
      ['::1', '[MASKED_IP]'],
      ['2001:db8::1', '[MASKED_IP]'],
      ['::ffff:127.0.0.1', '[MASKED_IP]'],
      ['2001:0db8:85a3:0000:0000:8a2e:0370:7334', '[MASKED_IP]'],
      ['fe80::1%eth0', '[MASKED_IP]'],
      ['[::1]', '[[MASKED_IP]]'],
    ];

    for (const [input, expected] of cases) {
      expect(sanitizeOutput(input)).toBe(expected);
    }
  });

  it('should mask multiple IPs in one string', () => {
    const input = 'Connect from 127.0.0.1 and ::1';
    expect(sanitizeOutput(input)).toBe('Connect from [MASKED_IP] and [MASKED_IP]');
  });

  it('should NOT mask CJK characters as binary data', () => {
    const cjkOutput = '你好，世界！这是一段中文文本。';
    const result = sanitizeOutput(cjkOutput);
    expect(result).not.toBe('[BINARY DATA MASKED]');
    expect(result).toContain('你好');
  });

  it('should mask Base64 encoded secrets', () => {
    const secretValue = 'top-secret-token-123';
    process.env.TEST_TOKEN_MASK = secretValue;

    const encoded = Buffer.from(secretValue).toString('base64');
    const input = `The encoded secret is ${encoded}`;
    const result = sanitizeOutput(input);

    expect(result).toContain('[MASKED_SECRET]');
    expect(result).not.toContain(encoded);

    delete process.env.TEST_TOKEN_MASK;
  });

  it('should mask binary data', () => {
    const binaryInput = 'Normal text' + String.fromCharCode(0, 1, 2, 3, 4, 5, 6, 7, 8);
    const result = sanitizeOutput(binaryInput);
    expect(result).toBe('[BINARY DATA MASKED]');
  });

  describe('Secret Masking Hardening', () => {
    it('should mask JSON-escaped secrets with special characters', () => {
      const secretWithSpecialChars = 'secret\nwith\rchars"and\\slashes';
      process.env.MY_HARD_SECRET = secretWithSpecialChars;

      const jsonEscaped = JSON.stringify(secretWithSpecialChars).slice(1, -1);
      const logEntry = `{"message": "Logging secret: ${jsonEscaped}"}`;

      const sanitized = sanitizeOutput(logEntry);
      expect(sanitized).toContain('[MASKED_SECRET]');
      expect(sanitized).not.toContain('secret\\nwith\\rchars\\"and\\\\slashes');

      delete process.env.MY_HARD_SECRET;
    });

    it('should mask new sensitive keywords (PASSPHRASE, SESSION_COOKIE)', () => {
      process.env.MY_PASSPHRASE = 'super-secret-passphrase';
      process.env.SESSION_COOKIE = 'session-token-12345';

      const output = 'Using passphrase super-secret-passphrase and cookie session-token-12345';
      const sanitized = sanitizeOutput(output);

      expect(sanitized).toBe('Using passphrase [MASKED_SECRET] and cookie [MASKED_SECRET]');

      delete process.env.MY_PASSPHRASE;
      delete process.env.SESSION_COOKIE;
    });

    it('should normalize bare carriage return \\r to \\n', () => {
      const input = 'line1\rline2\r\nline3';
      const sanitized = sanitizeOutput(input);
      expect(sanitized).toBe('line1\nline2\nline3');
    });

    it('should mask secrets even if they contain bare \\r', () => {
      const secretValue = 'v-e-r-y-s-e-c-r-e-t\r-v-a-l-u-e';
      process.env.CR_SECRET = secretValue;

      const output = `The value is: ${secretValue}`;
      const sanitized = sanitizeOutput(output);

      expect(sanitized).toBe('The value is: [MASKED_SECRET]');
      expect(sanitized).not.toContain('v-e-r-y');

      delete process.env.CR_SECRET;
    });
  });
});
