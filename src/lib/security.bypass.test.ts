import { describe, it, expect } from 'vitest';
import { validateInput } from './security.js';

describe('Base64 bypass', () => {
  it('should detect Base64 even with modified padding bits', () => {
    // "Hello" is SGVsbG8=
    // SGVsbG8 (bits: ...111100) -> Hello
    // SGVsbG9 (bits: ...111101) -> Hello
    const payload = 'SGVsbG9';

    // validateInput should throw for Base64
    expect(() => validateInput(payload)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  });
});
