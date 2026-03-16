import { describe, it, expect, vi } from 'vitest';
import { validateUrl } from './security.js';

describe('SSRF Edge Cases', () => {
  describe('validateUrl IPv6 Hardening', () => {
    it('should reject Discard prefix (100::/64) even if normalized to 100::', async () => {
      // 100::1 is normalized to 100::1 by URL parser
      await expect(validateUrl('https://[100::1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      // 0100::1 is normalized to 100::1 by URL parser
      await expect(validateUrl('https://[0100::1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject IPv4-mapped IPv6 with leading zeros in hex', async () => {
      // 127.0.0.1 in hex is 7f00:0001
      await expect(validateUrl('https://[::ffff:7f00:0001]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[::ffff:0a00:0001]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject expanded IPv4-mapped IPv6 addresses', async () => {
      await expect(validateUrl('https://[0:0:0:0:0:ffff:127.0.0.1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[0:0:0:0:0:ffff:7f00:1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject IPv4-Compatible IPv6 (deprecated but dangerous)', async () => {
      await expect(validateUrl('https://[::127.0.0.1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[::0a00:0001]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject expanded IPv4-Compatible IPv6 addresses', async () => {
      await expect(validateUrl('https://[0:0:0:0:0:0:127.0.0.1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[0:0:0:0:0:0:7f00:1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject NAT64 Well-Known Prefix (64:ff9b::/96) to private IPs', async () => {
      await expect(validateUrl('https://[64:ff9b::127.0.0.1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[64:ff9b::7f00:1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject NAT64 Translation Prefix (64:ff9b:1::/48)', async () => {
      // This is currently checked with startsWith('64:ff9b:1:')
      // but '64:ff9b:1::' itself should be blocked.
      await expect(validateUrl('https://[64:ff9b:1::]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[64:ff9b:1:0:0:0:0:1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject all of Reserved IPv6 (0100::/8)', async () => {
      await expect(validateUrl('https://[100:1::1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject Unique Local Addresses (fc00::/7)', async () => {
      await expect(validateUrl('https://[fc00::1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject Link-Local Addresses (fe80::/10)', async () => {
      await expect(validateUrl('https://[fe80::1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[febf::ffff]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });

    it('should reject Multicast Addresses (ff00::/8)', async () => {
      await expect(validateUrl('https://[ff00::1]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
      await expect(validateUrl('https://[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]')).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    });
  });
});
