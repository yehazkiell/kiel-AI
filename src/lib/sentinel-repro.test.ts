import { describe, it, expect } from 'vitest';
import { validateUrl } from './security.js';
import { sanitizeOutput } from './sanitizer.js';

describe('Sentinel URL Validation Hardening Repro', () => {
  it('should reject URLs with username or password', async () => {
    await expect(validateUrl('https://user:pass@google.com')).rejects.toThrow('[SECURITY ERROR]');
  });

  it('should reject hostnames with trailing dots (rejection instead of stripping)', async () => {
    // Current behavior might be stripping, but it should REJECT
    await expect(validateUrl('https://google.com.')).rejects.toThrow('[SECURITY ERROR]');
  });

  it('should reject hostnames with Unicode full stops', async () => {
    // \u3002 is IDEOGRAPHIC FULL STOP
    await expect(validateUrl('https://google.com\u3002')).rejects.toThrow('[SECURITY ERROR]');
  });
});

describe('Sentinel Sanitizer Hardening Repro', () => {
  it('should mask double-escaped secrets', () => {
    const secret = 'my\nsecret';
    process.env.MY_SECRET_TOKEN = secret;

    // Double escaped: my\\nsecret
    const input = 'Log entry: my\\\\nsecret';
    const sanitized = sanitizeOutput(input);
    expect(sanitized).toBe('Log entry: [MASKED_SECRET]');

    delete process.env.MY_SECRET_TOKEN;
  });
});
