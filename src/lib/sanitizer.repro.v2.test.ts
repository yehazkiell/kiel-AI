import { describe, it, expect, afterEach } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer - Normalization Bypass Reproduction', () => {
  const originalEnv = { ...process.env };

  afterEach(() => {
    process.env = { ...originalEnv };
  });

  it('should mask secrets with multiple spaces even if they are collapsed in output', () => {
    const secretWithSpaces = 'my   super   secret';
    process.env.SECRET_WITH_SPACES = secretWithSpaces;

    const input = `Here is the secret: ${secretWithSpaces}`;
    const output = sanitizeOutput(input);

    expect(output).toContain('[MASKED_SECRET]');
    expect(output).not.toContain('super');
  });

  it('should mask secrets with Unicode homoglyphs after NFKC normalization', () => {
    const secretWithUnicode = 'key-\u212B-value';
    process.env.SECRET_WITH_UNICODE = secretWithUnicode;

    const input = `Your key is: ${secretWithUnicode}`;
    const output = sanitizeOutput(input);

    expect(output).toContain('[MASKED_SECRET]');
    expect(output).not.toContain('key-');
  });

  it('should mask secrets with many newlines even after normalization', () => {
    const secretWithManyNewlines = 'topsecret\n\n\n\nvalue';
    process.env.MY_LONG_SECRET = secretWithManyNewlines;

    const input = `Here is the secret: ${secretWithManyNewlines}`;
    const output = sanitizeOutput(input);

    expect(output).toContain('[MASKED_SECRET]');
    expect(output).not.toContain('topsecret');
  });

  it('should mask secrets with leading/trailing whitespace even after output trim', () => {
    const secretWithPadding = '  padded_secret  ';
    process.env.MY_PADDED_SECRET = secretWithPadding;

    const input = `Your secret is ${secretWithPadding}`;
    const output = sanitizeOutput(input);

    expect(output).toContain('[MASKED_SECRET]');
    expect(output).not.toContain('padded_secret');
  });
});
