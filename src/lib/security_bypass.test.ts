import { describe, it, expect, vi } from 'vitest';
import { validateInput, validateUrl } from './security.js';

describe('Security Bypasses - Reproductions', () => {
  describe('Base64 Obfuscation with Spaces', () => {
    it('should detect Base64 even when obfuscated with spaces (short string)', () => {
      // "delete" in base64 is "ZGVsZXRl"
      // "Z G V s Z X R l" has length 15, spaceCount 7. 15/7 = 2.14 < 10.
      // This currently triggers the space heuristic and returns false in isBase64.
      const obfuscated = 'Z G V s Z X R l';
      expect(() => validateInput(obfuscated)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });
  });

  describe('Decimal IP with Trailing Dot', () => {
    it('should reject decimal IP with trailing dot', async () => {
      // 2130706433 is 127.0.0.1
      const url = 'https://2130706433./';
      await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR]');
    });
  });
});
