import { describe, it, expect, vi } from 'vitest';
import { validateUrl } from './security.js';

describe('SSRF Zero-Padding and Decimal IP Hardening', () => {
  it('should reject decimal IPv4 addresses (long integer format)', async () => {
    const urls = [
      'https://2130706433',      // 127.0.0.1
      'https://16843009',        // 1.1.1.1
      'https://0x7f000001',      // 127.0.0.1 (already handled but good to keep)
      'https://3232235777',      // 192.168.1.1
    ];
    for (const url of urls) {
      await expect(validateUrl(url)).rejects.toThrow(/\[SECURITY ERROR\] (Access to private IP addresses is prohibited|URLs with non-canonical IPv4 components are prohibited)/);
    }
  });

  it('should reject short-form IPv4 addresses', async () => {
    const urls = [
      'https://127.1',           // 127.0.0.1
      'https://10.1',            // 10.0.0.1
      'https://172.16.1',        // 172.16.0.1
    ];
    for (const url of urls) {
      await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    }
  });

  it('should reject zero-padded (not just leading zero) components if they are octal-like', async () => {
    // Current regex is /^0\d+/ which covers leading zero.
    // "127.0.0.01" -> Node.js might treat as 127.0.0.1
    const urls = [
      'https://127.0.0.01',
      'https://010.0.0.1',
    ];
    for (const url of urls) {
      await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
    }
  });

  it('should handle homoglyph dots and separators in host extraction', async () => {
     // If validateUrl uses manual host extraction, it must be robust.
     const url = 'https://example.com\uFF0Eevil.com';
     // If it extracts example.com and checks it, but then URL() sees example.com.evil.com
     // Actually URL() normalizes \uFF0E to .
     const result = await validateUrl(url);
     expect(result).toContain('example.com.evil.com');
  });
});
