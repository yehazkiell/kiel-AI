import { describe, it, expect, vi } from 'vitest';
import { validateUrl } from './security.js';
import * as dns from 'node:dns/promises';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockResolvedValue([{ address: '8.8.8.8', family: 4 }])
}));

describe('SSRF Decimal/IPv6 Bypass Repro', () => {
  it('should reject decimal IPv4 with trailing dot', async () => {
    // 2130706433 is 127.0.0.1
    const url = 'https://2130706433.';
    // We expect it to be rejected by non-canonical check OR trailing dot check
    await expect(validateUrl(url)).rejects.toThrow(/\[SECURITY ERROR\]/);
  });

  it('should reject IPv4-mapped decimal IPv4', async () => {
    const url = 'https://[::ffff:2130706433]';
    await expect(validateUrl(url)).rejects.toThrow(/\[SECURITY ERROR\]/);
  });

  it('should reject IPv4-mapped hex IPv4', async () => {
    const url = 'https://[::ffff:0x7f000001]';
    await expect(validateUrl(url)).rejects.toThrow(/\[SECURITY ERROR\]/);
  });
});
