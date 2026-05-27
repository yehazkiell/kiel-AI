import { describe, it, expect } from 'vitest';
import { validateInput } from './security.js';

describe('Base64 Mixed Alphabet Hardening', () => {
  it('should reject mixed standard and URL-safe Base64 strings', () => {
    // SGVsbG8_V29ybGQv -> "Hello?World/"
    // Contains '_' (URL-safe) and '/' (standard)
    const mixed = 'SGVsbG8_V29ybGQv';

    expect(() => validateInput(mixed)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  });

  it('should reject embedded mixed-alphabet Base64', () => {
    const mixed = 'SGVsbG8_V29ybGQv';
    const input = `Please process this data: ${mixed}`;
    expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Embedded Base64 encoded content is prohibited.');
  });
});
