import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer - Secret Masking Bypasses', () => {
  const originalEnv = { ...process.env };

  beforeAll(() => {
    process.env.OPENAI_API_KEY = 'sk-1234567890abcdef';
    process.env.MY_SECRET_WITH_SPACES = 'secret    with    spaces';
    process.env.MY_SECRET_WITH_NEWLINE = 'secret\r\nwith\r\nnewlines';
    process.env.MY_UNICODE_SECRET = 'a\u0308'; // a + diaeresis (decomposed)
    process.env.MY_LONG_UNICODE_SECRET = 'secret_with_\u0061\u0308';
    process.env.MY_MOCKED_SECRET = 'test_secret_value';
  });

  afterAll(() => {
    process.env = originalEnv;
  });

  it('should mask secret with internal spaces', () => {
    const output = 'My secret is secret    with    spaces';
    const sanitized = sanitizeOutput(output);
    expect(sanitized).toContain('[MASKED_SECRET]');
  });

  it('should mask secret with newlines', () => {
    const output = 'My secret is secret\r\nwith\r\nnewlines';
    const sanitized = sanitizeOutput(output);
    expect(sanitized).toContain('[MASKED_SECRET]');
  });

  it('should mask long secret with unicode homoglyphs/normalization', () => {
    const output = 'My secret is secret_with_\u00e4'; // ä (precomposed)
    const sanitized = sanitizeOutput(output);
    expect(sanitized).toContain('[MASKED_SECRET]');
  });

  it('should mask basic secret', () => {
    const output = 'My secret is test_secret_value';
    const sanitized = sanitizeOutput(output);
    expect(sanitized).toContain('[MASKED_SECRET]');
  });
});
