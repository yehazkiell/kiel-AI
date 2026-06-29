import { describe, it, expect, vi } from 'vitest';
import { validateUrl } from './security.js';

describe('validateUrl Sentinel Hardening', () => {
  it('should reject non-canonical IPv4 in IPv6-mapped format (decimal)', async () => {
    // 2130706433 is 127.0.0.1
    const url = 'https://[::ffff:2130706433]';
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });

  it('should reject non-canonical IPv4 in IPv6-mapped format (hex)', async () => {
    // 0x7f000001 is 127.0.0.1
    const url = 'https://[::ffff:0x7f000001]';
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });

  it('should reject non-canonical IPv4 in IPv6-mapped format (octal components)', async () => {
    const url = 'https://[::ffff:0177.0.0.1]';
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });
});
