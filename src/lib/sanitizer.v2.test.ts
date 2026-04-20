import { describe, it, expect, beforeEach, vi } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('sanitizeOutput hardening', () => {
  beforeEach(() => {
    vi.stubEnv('SECRET_TOKEN', 'super-secret-123\nwith-newline');
  });

  it('should mask double-escaped secrets in JSON output', () => {
    const secret = 'super-secret-123\nwith-newline';
    // Standard escaped version that might appear in a JSON log
    const escapedSecret = secret.replace('\n', '\\n');
    // Double escaped version that might appear if logs are re-serialized
    const doubleEscapedSecret = secret.replace('\n', '\\\\n');

    const output = `Log entry: ${escapedSecret} and ${doubleEscapedSecret}`;
    const sanitized = sanitizeOutput(output);

    expect(sanitized).not.toContain('super-secret-123');
    expect(sanitized).toContain('[MASKED_SECRET]');
    // Check if both variants are masked
    expect(sanitized).toBe('Log entry: [MASKED_SECRET] and [MASKED_SECRET]');
  });

  it('should mask secrets with different newline escapes', () => {
    vi.stubEnv('DB_PASSWORD', 'pass\r\nword');
    const secret = 'pass\r\nword';

    // JSON.stringify will escape \r\n as \\r\\n
    const jsonEscaped = JSON.stringify(secret).slice(1, -1); // "pass\\r\\nword"

    // Double escaped
    const doubleEscaped = jsonEscaped.replace(/\\/g, '\\\\'); // "pass\\\\r\\\\nword"

    const output = `Secrets: ${jsonEscaped} and ${doubleEscaped}`;
    const sanitized = sanitizeOutput(output);

    expect(sanitized).toBe('Secrets: [MASKED_SECRET] and [MASKED_SECRET]');
  });
});
