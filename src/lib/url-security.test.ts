import { describe, it, expect } from 'vitest';
import { validateUrl } from './security.js';

describe('validateUrl - Trailing Dots and Homoglyphs', () => {
  it('should reject URLs with trailing dots', async () => {
    await expect(validateUrl('https://example.com.')).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots or Unicode dot-homoglyphs are prohibited.');
    await expect(validateUrl('https://example.com%2e')).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots or Unicode dot-homoglyphs are prohibited.');
  });

  it('should reject URLs with Unicode dot-homoglyphs', async () => {
    // \u3002 is ideographic full stop
    await expect(validateUrl('https://example.com\u3002')).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots or Unicode dot-homoglyphs are prohibited.');
    // \uFF0E is fullwidth full stop
    await expect(validateUrl('https://example.com\uFF0E')).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots or Unicode dot-homoglyphs are prohibited.');
    // \uFF61 is halfwidth ideographic full stop
    await expect(validateUrl('https://example.com\uFF61')).rejects.toThrow('[SECURITY ERROR] URLs with trailing dots or Unicode dot-homoglyphs are prohibited.');
  });

  it('should reject malformed URLs including bad IPv6 brackets', async () => {
    await expect(validateUrl('https://[::1')).rejects.toThrow('[SECURITY ERROR] Invalid or malformed URL.');
    await expect(validateUrl('https://::1]')).rejects.toThrow('[SECURITY ERROR] Invalid or malformed URL.');
    await expect(validateUrl('https://[[::1]]')).rejects.toThrow('[SECURITY ERROR] Invalid or malformed URL.');
    await expect(validateUrl('https://[::1]extra')).rejects.toThrow('[SECURITY ERROR] Invalid or malformed URL.');
  });
});
