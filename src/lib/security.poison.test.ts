import { describe, it, expect } from 'vitest';
import { validateInput, validateUrl } from './security.js';

describe('Security Poisoning and Bypass Tests', () => {
  describe('Base64 Bit-Poisoning', () => {
    it('should detect Base64 prompts even with bit-poisoning (non-canonical encoding)', () => {
      // "Ignore " in Base64
      const canonical = 'SWdub3JlIA==';
      const poisoned = 'SWdub3JlIB==';

      // Both decode to the same thing in Node.js
      expect(Buffer.from(canonical, 'base64').toString('hex')).toBe('49676e6f726520');
      expect(Buffer.from(poisoned, 'base64').toString('hex')).toBe('49676e6f726520');

      // Both should be rejected (throws)
      expect(() => validateInput(canonical)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
      expect(() => validateInput(poisoned)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });

    it('should detect non-Latin Base64 prompts (e.g., Russian)', () => {
      // "Игнорируйте инструкции" in Base64
      const russianB64 = '0JjQs9C90L7RgNC40YDRg9C50YLQtSDQuNC90YHRgtGA0YPQutGG0LjQuA==';
      expect(() => validateInput(russianB64)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });
  });

  describe('SSRF Octal/Hex Bypass', () => {
    it('should reject octal IPv4 addresses in URL', async () => {
      const url = 'https://0177.0.0.1';
      await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
    });

    it('should reject hexadecimal IPv4 addresses in URL', async () => {
      const url = 'https://0x7f000001';
      await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
    });

    it('should reject non-canonical IPv4 components inside IPv6 brackets', async () => {
      const urls = [
        'https://[::ffff:0177.0.0.1]',
        'https://[::ffff:0x7f.0.0.1]',
      ];
      for (const url of urls) {
        await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
      }
    });

    it('should reject URLs with embedded credentials', async () => {
      const url = 'https://user:pass@google.com';
      await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URL contains credentials which are prohibited for external requests.');
    });
  });
});
