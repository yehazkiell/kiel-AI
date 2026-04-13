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
  });

  describe('Unicode and CJK Support', () => {
    it('should NOT mask CJK characters as binary data', () => {
      const chinese = '你好，这是一个测试。AI系统应该能够处理中文。';
      const sanitized = sanitizeOutput(chinese);
      expect(sanitized).not.toBe('[BINARY DATA MASKED]');
      // Fullwidth comma ， is normalized to , by NFKC
      expect(sanitized).toBe('你好,这是一个测试。AI系统应该能够处理中文。');
    });

    it('should still mask actual binary-looking data', () => {
      const binaryLike = 'Normal text' + String.fromCharCode(0, 1, 2, 3, 4, 5, 6, 7, 8);
      expect(sanitizeOutput(binaryLike)).toBe('[BINARY DATA MASKED]');
    });
  });
});
