import { describe, it, expect } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer v2 Hardening', () => {
  it('should mask new sensitive keywords', () => {
    const originalEnv = { ...process.env };
    process.env.DB_PASS = 'secret_password_123';
    process.env.APP_SALT = 'random_salt_value';
    process.env.USER_SESSION = 'session_id_xyz';
    process.env.SITE_COOKIE = 'cookie_value_123';
    process.env.PROVIDER_ID = 'provider_secret_key';
    process.env.WALLET_MNEMONIC = 'twelve word mnemonic phrase here...';
    process.env.LICENSE_KEY = 'license-123-456-789';

    const input = 'Logs: pass=secret_password_123, salt=random_salt_value, sess=session_id_xyz, cookie=cookie_value_123, prov=provider_secret_key, mnemonic=twelve word mnemonic phrase here..., lic=license-123-456-789';
    const output = sanitizeOutput(input);

    expect(output).toContain('pass=[MASKED_SECRET]');
    expect(output).toContain('salt=[MASKED_SECRET]');
    expect(output).toContain('sess=[MASKED_SECRET]');
    expect(output).toContain('cookie=[MASKED_SECRET]');
    expect(output).toContain('prov=[MASKED_SECRET]');
    expect(output).toContain('mnemonic=[MASKED_SECRET]');
    expect(output).toContain('lic=[MASKED_SECRET]');

    process.env = originalEnv;
  });

  it('should mask secrets with multiple spaces or invisible characters by pre-sanitizing them', () => {
    const originalEnv = { ...process.env };
    // Secret with multiple spaces and an invisible character
    process.env.MY_ACCESS_TOKEN = 'secret  with\u200Bspaces';

    // Output sanitization will collapse '  ' to ' ' and strip \u200B
    const input = 'Token: secret  with\u200Bspaces';
    const output = sanitizeOutput(input);

    // After output sanitization, input becomes 'Token: secret withspaces'
    // Pre-sanitized secret also becomes 'secret withspaces'
    expect(output).toBe('Token: [MASKED_SECRET]');

    process.env = originalEnv;
  });

  it('should mask JSON-escaped secrets with special characters', () => {
    const originalEnv = { ...process.env };
    process.env.MY_PRIVATE_KEY = 'line1\nline2\tpart2';

    // Input with JSON-escaped version of the secret
    const input = '{"key": "line1\\nline2\\tpart2"}';
    const output = sanitizeOutput(input);

    expect(output).toBe('{"key": "[MASKED_SECRET]"}');

    process.env = originalEnv;
  });
});
