import { describe, it, expect } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('Sentinel Sanitizer Hardening', () => {
  it('should mask non-canonical Base64 variants of secrets', () => {
    // A secret with 1 byte remainder: "hello" (length 5) -> "aGVsbG8=" (canonical)
    // Actually "hello" is 5 bytes. 5 % 3 = 2.
    // "hell" is 4 bytes. 4 % 3 = 1.

    process.env.MY_SECRET_TOKEN = 'secret'; // length 6. 6 % 3 = 0. Canonical only.
    process.env.MY_SECRET_KEY = 'secret1'; // length 7. 7 % 3 = 1. Non-canonical variants possible.

    // Canonical: c2VjcmV0MQ==
    // Last char 'Q' is index 16 (010000).
    // 1 byte remainder: bits are (byte << 0) -> (0x31 << 0) = 00110001
    // B64 chars:
    // 1: (001100) -> 12 -> 'M' (wait, secret1 is: s=115, e=101, c=99, r=114, e=101, t=116, 1=49)
    // secret1 -> [115, 101, 99, 114, 101, 116, 49]
    // B64 groups:
    // [115, 101, 99] -> [01110011, 01100101, 01100011] -> [011100, 110110, 010101, 100011] -> [28, 54, 21, 35] -> c2Vj
    // [114, 101, 116] -> [01110010, 01100101, 01110100] -> [011100, 100110, 010101, 110100] -> [28, 38, 21, 52] -> cmV0
    // [49] -> [00110001] -> [001100, 01xxxx] -> [12, 16|x] -> M + (Q or R or S...)
    // Canonical 'secret1' -> c2VjcmV0MQ==

    const canonical = 'c2VjcmV0MQ==';
    const nonCanonical = 'c2VjcmV0MR=='; // Q is 16 (010000), R is 17 (010001)

    const output = `Leaks: ${canonical} and ${nonCanonical}`;
    const sanitized = sanitizeOutput(output);

    expect(sanitized).toBe('Leaks: [MASKED_SECRET] and [MASKED_SECRET]');

    delete process.env.MY_SECRET_TOKEN;
    delete process.env.MY_SECRET_KEY;
  });
});
