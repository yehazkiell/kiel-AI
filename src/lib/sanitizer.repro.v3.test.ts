import { describe, it, expect } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer - Lowercase URL-Encoded Masking Hardening', () => {
  it('should mask lowercase URL-encoded secrets', () => {
    const secretWithSpaces = 'secret value with / and +';
    process.env.MY_URL_SECRET = secretWithSpaces;

    // Standard encodeURIComponent uses uppercase (e.g., %20, %2F)
    const standardEncoded = encodeURIComponent(secretWithSpaces);
    // Some loggers or systems might use lowercase (e.g., %20, %2f)
    const lowercaseEncoded = standardEncoded.replace(/%[0-9A-F]{2}/g, (match) => match.toLowerCase());

    expect(standardEncoded).toContain('%2F');
    expect(lowercaseEncoded).toContain('%2f');

    const output = `Standard: ${standardEncoded}, Lowercase: ${lowercaseEncoded}`;
    const sanitized = sanitizeOutput(output);

    expect(sanitized).toBe('Standard: [MASKED_SECRET], Lowercase: [MASKED_SECRET]');

    delete process.env.MY_URL_SECRET;
  });
});
