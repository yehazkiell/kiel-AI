import { describe, it, expect } from 'vitest';
import { validateInput, validateUrl } from './security.js';

describe('Security Reproductions V3', () => {
  describe('Unicode Base64 Bypass', () => {
    it('should reject Base64 encoded Chinese prompts', () => {
      // "你好，世界" (Hello World) in Base64: 5L2g5aW977yM5LiW55WM
      // Current implementation's density check only counts ASCII as printable.
      const chineseB64 = '5L2g5aW977yM5LiW55WM';
      expect(() => validateInput(chineseB64)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });

    it('should reject Base64 encoded Japanese prompts', () => {
      // "こんにちは" (Hello) in Base64: 44GT44KT44Gr44Gh44Gv
      const japaneseB64 = '44GT44KT44Gr44Gh44Gv';
      expect(() => validateInput(japaneseB64)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });
  });

  describe('Trailing Dot Bypass', () => {
    it('should reject URLs with trailing dots followed by a path', async () => {
       const url = 'https://google.com./path';
       await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots are prohibited.');
    });

    it('should reject URLs with encoded trailing dots followed by a path', async () => {
       const url = 'https://google.com%2e/path';
       await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots are prohibited.');
    });

    it('should reject URLs with Unicode trailing dots followed by a path', async () => {
       // \u3002 is Ideographic Full Stop
       const url = 'https://google.com\u3002/path';
       await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots are prohibited.');
    });
  });
});
