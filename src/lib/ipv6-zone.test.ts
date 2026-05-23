import { describe, it, expect } from 'vitest';
import { validateUrl } from './security.js';

describe('validateUrl - IPv6 Zone Identifiers', () => {
  it('should reject link-local IPv6 with zone identifiers', async () => {
    // fe80::1%eth0 or fe80::1%25eth0
    const urls = [
      'https://[fe80::1%eth0]',
      'https://[fe80::1%25eth0]',
      'https://[fe80::1%1]'
    ];
    for (const url of urls) {
      // In Node.js v22.22.1, these are mostly caught by URL parser first.
      // We accept either rejection as long as it's safe.
      await expect(validateUrl(url)).rejects.toThrow(/\[SECURITY ERROR\]/);
    }
  });
});
