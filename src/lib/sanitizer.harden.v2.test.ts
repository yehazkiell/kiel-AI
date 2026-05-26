import { describe, it, expect, vi } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer Hardening - Secret Masking', () => {
  it('should mask double-JSON-escaped secrets', () => {
    // Mock process.env to include a secret with a backslash
    vi.stubEnv('MY_SECRET_KEY', 'my\\secret');

    // We need to re-import or handle the fact that env is already loaded
    // But sanitizeOutput also checks process.env directly.

    const output = 'Here is the secret: my\\\\secret';
    const sanitized = sanitizeOutput(output);

    expect(sanitized).toContain('[MASKED_SECRET]');
    expect(sanitized).not.toContain('my\\\\secret');
  });

  it('should mask lowercase URL-encoded secrets', () => {
    vi.stubEnv('URL_SECRET', 'hello/world');
    // encodeURIComponent('hello/world') is 'hello%2Fworld'
    // Lowercase version is 'hello%2fworld'

    const output = 'Secret in URL: hello%2fworld';
    const sanitized = sanitizeOutput(output);

    expect(sanitized).toContain('[MASKED_SECRET]');
    expect(sanitized).not.toContain('hello%2fworld');
  });
});
