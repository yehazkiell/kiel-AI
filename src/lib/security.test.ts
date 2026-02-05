import { describe, it, expect } from 'vitest';
import { sanitizeInput, getPromptHash, sanitizeOutput } from './security.js';
import { env } from '../config/env.js';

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

  describe('sanitizeOutput', () => {
    it('should mask emails', () => {
      const input = 'Contact me at admin@example.com or user.name+tag@sub.domain.org';
      const result = sanitizeOutput(input);
      expect(result).toBe('Contact me at [MASKED_EMAIL] or [MASKED_EMAIL]');
    });

    it('should mask IPv4 addresses', () => {
      const input = 'Server is at 192.168.1.1 and 8.8.8.8';
      const result = sanitizeOutput(input);
      expect(result).toBe('Server is at [MASKED_IP] and [MASKED_IP]');
    });

    it('should mask JWT-like tokens', () => {
      const token = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
      const input = `Token: ${token}`;
      const result = sanitizeOutput(input);
      expect(result).toContain('[MASKED_JWT]');
    });

    it('should mask common API key patterns', () => {
      const input = 'OpenAI: sk-abcdefghijklmnopqrstuvwxyz0123456789, Anthropic: sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123456789';
      const result = sanitizeOutput(input);
      expect(result).toContain('[MASKED_KEY]');
    });

    it('should mask specific environment secrets', () => {
      const input = `My keys are ${env.OPENAI_API_KEY} and ${env.ANTHROPIC_API_KEY}`;
      const result = sanitizeOutput(input);
      expect(result).toBe('My keys are [MASKED_SECRET] and [MASKED_SECRET]');
    });

    it('should normalize unicode and remove hidden characters', () => {
      const input = 'Hello\u200BWorld\uFEFF';
      const result = sanitizeOutput(input);
      expect(result).toBe('HelloWorld');
    });

    it('should return empty string for non-string input', () => {
      // @ts-expect-error - testing invalid input
      expect(sanitizeOutput(null)).toBe('');
    });
  });
});
