import { describe, it, expect } from 'vitest';
import { validateUrl } from './security.js';

describe('Decimal IP Bypass Reproduction', () => {
  it('should reject private decimal IPv4 with trailing dots', async () => {
    // 2130706433 is 127.0.0.1
    // It is currently rejected but with the wrong error message (Private IP instead of Non-canonical)
    await expect(validateUrl('https://2130706433.'))
      .rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });

  it('should reject public decimal IPv4 with trailing dots', async () => {
    // 134744072 is 8.8.8.8
    // This is expected to FAIL current implementation (it will pass validateUrl)
    await expect(validateUrl('https://134744072.'))
      .rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });

  it('should reject single-part decimal IPv4 without dots', async () => {
    await expect(validateUrl('https://134744072'))
      .rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });
});
