import { describe, it, expect } from 'vitest';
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

  it('should mask secrets containing characters that get stripped during sanitization', () => {
    const originalEnv = { ...process.env };
    // \u200B is Zero Width Space, which is stripped by sanitizeOutput
    process.env.STRIPPED_SECRET = 'secret\u200Bvalue';
    // Multiple spaces are collapsed to single space
    process.env.COLLAPSED_SECRET = 'secret  collapsed';

    const input1 = 'My secret is secret\u200Bvalue';
    const input2 = 'My secret is secret  collapsed';

    expect(sanitizeOutput(input1)).toBe('My secret is [MASKED_SECRET]');
    expect(sanitizeOutput(input2)).toBe('My secret is [MASKED_SECRET]');

    process.env = originalEnv;
  });

  it('should mask secrets with new sensitive keywords', () => {
    const originalEnv = { ...process.env };
    process.env.DB_PASS = 'highly_sensitive_pass';
    process.env.APP_SALT = 'pepper_and_salt_123';
    process.env.USER_SESSION = 'session_token_xyz';
    process.env.PROVIDER_ID = 'provider_secret_999';

    expect(sanitizeOutput('Pass: highly_sensitive_pass')).toBe('Pass: [MASKED_SECRET]');
    expect(sanitizeOutput('Salt: pepper_and_salt_123')).toBe('Salt: [MASKED_SECRET]');
    expect(sanitizeOutput('Session: session_token_xyz')).toBe('Session: [MASKED_SECRET]');
    expect(sanitizeOutput('Provider: provider_secret_999')).toBe('Provider: [MASKED_SECRET]');

    process.env = originalEnv;
  });

  it('should mask secrets escaped in JSON format', () => {
    const originalEnv = { ...process.env };
    process.env.JSON_SECRET = 'secret"with\nnewlines';

    const input = JSON.stringify({ message: 'secret"with\nnewlines' });
    const output = sanitizeOutput(input);

    expect(output).toBe('{"message":"[MASKED_SECRET]"}');

    process.env = originalEnv;
  });
});
