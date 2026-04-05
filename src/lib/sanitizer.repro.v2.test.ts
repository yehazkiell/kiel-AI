import { describe, it, expect } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sanitizer - Normalization Bypass Reproduction', () => {
  it('should mask secrets with multiple spaces even if they are collapsed in output', () => {
    // Secret with multiple spaces
    const secretWithSpaces = 'my   super   secret';
    process.env.SECRET_WITH_SPACES = secretWithSpaces;

    // The output sanitizer collapses spaces: `replace(/[ \t]+/g, ' ')`
    // If we log the secret directly, it becomes 'my super secret' in the sanitized output.
    const input = `Here is the secret: ${secretWithSpaces}`;
    const output = sanitizeOutput(input);

    expect(output).toContain('[MASKED_SECRET]');
    expect(output).not.toContain('super');

    delete process.env.SECRET_WITH_SPACES;
  });

  it('should mask secrets with Unicode homoglyphs after NFKC normalization', () => {
    // Secret with a character that changes under NFKC normalization
    // \u212B is the Angstrom sign, which normalizes to \u00C5 (Latin Capital Letter A with Ring Above)
    const secretWithUnicode = 'key-\u212B-value';
    process.env.SECRET_WITH_UNICODE = secretWithUnicode;

    const input = `Your key is: ${secretWithUnicode}`;
    const output = sanitizeOutput(input);

    expect(output).toContain('[MASKED_SECRET]');
    expect(output).not.toContain('key-');

    delete process.env.SECRET_WITH_UNICODE;
  });
});
