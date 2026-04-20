import { describe, it, expect, vi } from 'vitest';
import { validateUrl } from './security.js';

// Mock DNS lookup to return a public IP for testing valid URLs
vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockImplementation(async (host) => {
    if (host === 'google.com') return [{ address: '8.8.8.8' }];
    throw new Error('DNS lookup failed');
  }),
}));

describe('validateUrl SSRF hardening - Trailing Dots', () => {
  it('should reject URLs with trailing dots in hostname', async () => {
    await expect(validateUrl('https://google.com.')).rejects.toThrow('[SECURITY ERROR] Hostnames with trailing dots are prohibited.');
  });

  it('should reject URLs with encoded trailing dots', async () => {
    // Note: URL constructor might decode %2e to . or keep it
    await expect(validateUrl('https://google.com%2e')).rejects.toThrow('[SECURITY ERROR] Hostnames with trailing dots are prohibited.');
  });

  it('should reject URLs with multiple trailing dots', async () => {
    await expect(validateUrl('https://google.com..')).rejects.toThrow('[SECURITY ERROR] Hostnames with trailing dots are prohibited.');
  });

  it('should reject URLs with Unicode full stop (\\u3002)', async () => {
    await expect(validateUrl('https://google.com\u3002')).rejects.toThrow('[SECURITY ERROR] Hostnames with trailing dots are prohibited.');
  });

  it('should reject URLs with Unicode fullwidth full stop (\\uFF0E)', async () => {
    await expect(validateUrl('https://google.com\uFF0E')).rejects.toThrow('[SECURITY ERROR] Hostnames with trailing dots are prohibited.');
  });

  it('should reject URLs with Unicode halfwidth ideographic full stop (\\uFF61)', async () => {
    await expect(validateUrl('https://google.com\uFF61')).rejects.toThrow('[SECURITY ERROR] Hostnames with trailing dots are prohibited.');
  });

  it('should accept valid URLs without trailing dots', async () => {
    const url = 'https://google.com';
    const validated = await validateUrl(url);
    expect(validated).toBe('https://google.com/');
  });
});
