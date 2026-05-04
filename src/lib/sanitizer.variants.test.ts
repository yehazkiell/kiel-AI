import { describe, it, expect } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Secret variant masking', () => {
  it('should mask non-canonical Base64 variants of secrets', () => {
    // "Sentinel" -> U2VudGluZWw= (8 bytes -> 64 bits. 64 % 6 = 4 bits used, 2 bits padding)
    process.env.DUMMY_PASSWORD = 'Sentinel';

    // U2VudGluZWw -> 'w' is idx 48 (110000).
    // baseIdx = 48 & (0x3F << 2) = 48.
    // Variants: idx 48(w), 49(x), 50(y), 51(z)

    expect(sanitizeOutput('U2VudGluZWw')).toBe('[MASKED_SECRET]');
    expect(sanitizeOutput('U2VudGluZWx')).toBe('[MASKED_SECRET]');
    expect(sanitizeOutput('U2VudGluZWy')).toBe('[MASKED_SECRET]');
    expect(sanitizeOutput('U2VudGluZWz')).toBe('[MASKED_SECRET]');
  });

  it('should mask standard unpadded Base64 of secrets', () => {
    process.env.DUMMY_PASSWORD = 'Sentinel';
    expect(sanitizeOutput('U2VudGluZWw')).toBe('[MASKED_SECRET]');
  });

  it('should mask non-canonical URL-safe Base64 variants of secrets', () => {
    // "Secret!" -> U2VjcmV0IQ== (7 bytes -> 56 bits. 56 % 6 = 2 bits used, 4 bits padding)
    process.env.DUMMY_TOKEN = 'Secret!';

    // U2VjcmV0IQ -> 'Q' is idx 16 (010000).
    // baseIdx = 16 & (0x3F << 4) = 16.
    // Variants: idx 16 to 31 (Q to f)

    expect(sanitizeOutput('U2VjcmV0IQ')).toBe('[MASKED_SECRET]');
    expect(sanitizeOutput('U2VjcmV0IR')).toBe('[MASKED_SECRET]');
    expect(sanitizeOutput('U2VjcmV0If')).toBe('[MASKED_SECRET]');
  });
});
