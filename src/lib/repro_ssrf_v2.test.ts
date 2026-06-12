import { describe, it, expect } from 'vitest';
import { validateUrl } from './security.js';

describe('validateUrl SSRF bypasses', () => {
  it('should reject IPv4-mapped decimal IP', async () => {
    const url = 'https://[::ffff:2130706433]';
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });

  it('should reject IPv4-mapped hex IP', async () => {
    const url = 'https://[::ffff:0x7f000001]';
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });

  it('should reject loopback IPv6 [::1]', async () => {
    const url = 'https://[::1]';
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
  });

  it('should allow valid public IPv6', async () => {
    const url = 'https://[2001:4860:4860::8888]';
    const result = await validateUrl(url);
    expect(result).toBe('https://[2001:4860:4860::8888]/');
  });
});
