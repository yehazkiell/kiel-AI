import { describe, it, expect } from 'vitest';
import { sanitizeInput, getPromptHash } from './security.js';

describe('Security Utilities', () => {
  describe('sanitizeInput', () => {
    it('should normalize unicode and trim whitespace', () => {
      const input = '  Hello \u004E\u0303  '; // N + ~ normalized
      const result = sanitizeInput(input);
      expect(result).toBe('Hello Ñ');
    });

    it('should remove control characters', () => {
      const input = 'Hello\x00World\x1F';
      const result = sanitizeInput(input);
      expect(result).toBe('HelloWorld');
    });

    it('should enforce maximum length', () => {
      const input = 'A'.repeat(10);
      const result = sanitizeInput(input, 5);
      expect(result).toBe('AAAAA');
      expect(result.length).toBe(5);
    });

    it('should return empty string for non-string input', () => {
      // @ts-expect-error - testing invalid input
      expect(sanitizeInput(null)).toBe('');
      // @ts-expect-error - testing invalid input
      expect(sanitizeInput(undefined)).toBe('');
    });
  });

  describe('getPromptHash', () => {
    it('should generate a consistent SHA-256 hash', () => {
      const input = 'test prompt';
      const hash = getPromptHash(input);
      expect(hash).toHaveLength(64);
      expect(getPromptHash(input)).toBe(hash);
      expect(getPromptHash('other')).not.toBe(hash);
    });
  });
});
