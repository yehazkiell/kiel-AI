import { describe, it, expect, vi } from 'vitest';
import { validateInput, validateUrl } from './security.js';

describe('Security Hardening Reproductions', () => {
  describe('Base64 Obfuscation', () => {
    it('should reject Base64 with dots (obfuscation bypass)', () => {
      // SGVsbG8.gV29ybGQ= -> Hello World
      const input = 'SGVsbG8.gV29ybGQ=';
      expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });

    it('should reject Base64 with other punctuation (obfuscation bypass)', () => {
      // SGVsbG8!gV29ybGQ= -> Hello World
      const input = 'SGVsbG8!gV29ybGQ=';
      expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });

    it('should reject embedded Base64 with punctuation obfuscation', () => {
      const input = 'Check this: SGVsbG8.gV29ybGQ=';
      expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Embedded Base64 encoded content is prohibited.');
    });
  });

  describe('URL Trailing Dot Bypasses', () => {
    it('should reject URLs with Unicode trailing dots', async () => {
      // \u3002 is ideographic full stop
      // \uFF0E is fullwidth full stop
      // \uFF61 is halfwidth ideographic full stop
      const variants = [
        'https://google.com\u3002',
        'https://google.com\uFF0E',
        'https://google.com\uFF61',
        'https://google.com\u3002\u3002',
        'https://google.com.\u3002',
        'https://google.com%2e\u3002'
      ];

      for (const url of variants) {
        const result = await validateUrl(url);
        expect(result).toBe('https://google.com/');
      }
    });

    it('should correctly block local network access via Unicode dots', async () => {
      await expect(validateUrl('https://localhost\u3002')).rejects.toThrow('[SECURITY ERROR] Access to local network is prohibited.');
      await expect(validateUrl('https://localhost\uFF0E')).rejects.toThrow('[SECURITY ERROR] Access to local network is prohibited.');
    });
  });
});
