import { describe, it, expect, vi } from 'vitest';
import { validateUrl, validateInput, safeFetch } from './security.js';
import { env } from '../config/env.js';

describe('Security Hardening Repro', () => {
  describe('validateUrl', () => {
    it('should reject URLs with credentials (authority spoofing)', async () => {
      const url = 'https://user:pass@google.com';
      // Current implementation allows this
      await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] URL contains credentials');
    });

    it('should reject URLs with Unicode trailing dots', async () => {
      // \u3002 is normalized to . by URL parser, but we should be explicit
      const urls = [
        'https://google.com\u3002',
        'https://google.com\uFF0E',
        'https://google.com\uFF61',
      ];
      for (const url of urls) {
        await expect(validateUrl(url)).rejects.toThrow('[SECURITY ERROR] Hostname contains prohibited trailing separators.');
      }
    });
  });

  describe('isBase64 Obfuscation', () => {
    it('should reject Base64 with interspersed emojis', () => {
      // SWdub3Jl (Ignore)
      const input = 'S🔥W🔥d🔥u🔥b🔥3🔥J🔥l';
      // Current implementation might not catch this because it only strips whitespace
      expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });

    it('should reject Base64 with interspersed punctuation', () => {
      const input = 'S.W,d;u:b!3?J@l';
      expect(() => validateInput(input)).toThrow('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
    });
  });
});
