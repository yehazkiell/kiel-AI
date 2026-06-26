import { describe, it, expect, vi } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer Hardening', () => {
  it('should prevent partial disclosure by sorting secrets by length descending', () => {
    // We mock process.env for the test
    const originalEnv = { ...process.env };
    process.env.A_SECRET = 'password';
    process.env.B_SECRET_LONG = 'password123';

    const input = 'My secret is password123';
    const output = sanitizeOutput(input);

    expect(output).toBe('My secret is [MASKED_SECRET]');
    expect(output).not.toContain('123');

    // Restore env
    process.env = originalEnv;
  });

  it('should mask AKIA (AWS Access Key ID) patterns', () => {
    const input = 'My AWS key is AKIA1234567890ABCDEF';
    const output = sanitizeOutput(input);
    expect(output).toBe('My AWS key is [MASKED_KEY]');
  });

  it('should mask IPv6 addresses before IPv4 to prevent partial disclosure in mapped addresses', () => {
    // ::ffff:127.0.0.1 contains 127.0.0.1.
    // If we mask IPv4 first, it might leave ::ffff:[MASKED_IP]
    const input = 'Connect to ::ffff:127.0.0.1';
    const output = sanitizeOutput(input);
    expect(output).toBe('Connect to [MASKED_IP]');
  });

  it('should mask IPv6 with zone identifiers', () => {
    const input = 'Connect to fe80::1%eth0';
    const output = sanitizeOutput(input);
    expect(output).toBe('Connect to [MASKED_IP]');
  });
});
