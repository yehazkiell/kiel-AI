import { describe, it, expect, vi } from 'vitest';
import { validateUrl } from './security.js';
import * as dns from 'node:dns/promises';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockResolvedValue([{ address: '8.8.8.8', family: 4 }])
}));

describe('SSRF Octal Bypass Repro', () => {
  it('should reject octal IPv4 with fullwidth digits', async () => {
    // \uFF10 is fullwidth ZERO
    const url = 'https://\uFF10177.0.0.1';
    // This should be rejected as octal
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });

  it('should handle backslashes as separators in rawHost extraction', async () => {
    // If \ is not a separator, rawHost might be extracted incorrectly
    // https://0177.0.0.1\@google.com/
    // Current logic: split('://')[1] -> 0177.0.0.1\@google.com/
    // split(/[/?#]/)[0] -> 0177.0.0.1\@google.com
    // split('@').pop() -> google.com
    // rawHost = google.com (Passes octal check)
    // new URL('https://0177.0.0.1\@google.com/') -> host is 127.0.0.1
    const url = 'https://0177.0.0.1\\@google.com/';
    await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
  });
});
