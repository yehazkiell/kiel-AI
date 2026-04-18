import { describe, it, expect, vi } from 'vitest';
import { safeFetch, sanitizeOutput } from './security.js';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockResolvedValue([{ address: '8.8.8.8', family: 4 }])
}));

describe('Security Hardening - v4 Repro', () => {
  describe('Circuit Breaker - Security Errors', () => {
    it('should record failure for security errors (e.g. timeout)', async () => {
      const abortError = new Error('The operation was aborted');
      abortError.name = 'AbortError';
      // Mock fetch to timeout
      const fetchMock = vi.fn().mockRejectedValue(abortError);
      vi.stubGlobal('fetch', fetchMock);

      const host = 'api.timeout-test.com';
      const url = `https://${host}/`;

      // Threshold is 5. We try 5 times.
      for (let i = 0; i < 5; i++) {
        await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow('[SECURITY ERROR]');
      }

      // 6th call should be blocked by circuit breaker if failures were recorded
      await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow('Circuit breaker is OPEN');

      vi.unstubAllGlobals();
    });

    it('should record failure for security errors (e.g. unsupported content type)', async () => {
      const mockResponse = new Response('<html></html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html' }
      });
      const fetchMock = vi.fn().mockResolvedValue(mockResponse);
      vi.stubGlobal('fetch', fetchMock);

      const host = 'api.content-type-test.com';
      const url = `https://${host}/`;

      for (let i = 0; i < 5; i++) {
        await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow('[SECURITY ERROR] Unsupported Content-Type');
      }

      await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow('Circuit breaker is OPEN');

      vi.unstubAllGlobals();
    });
  });

  describe('Secret Masking - Base64 Variants', () => {
    it('should mask Base64 encoded secrets', () => {
      const secret = 'super-secret-token-123';
      process.env.MY_TEST_TOKEN = secret;

      const b64Secret = Buffer.from(secret).toString('base64');
      const output = `The token in base64 is ${b64Secret}`;

      const sanitized = sanitizeOutput(output);
      expect(sanitized).toContain('[MASKED_SECRET]');
      expect(sanitized).not.toContain(b64Secret);

      delete process.env.MY_TEST_TOKEN;
    });

    it('should mask URL-safe Base64 encoded secrets (unpadded)', () => {
      const secretWithSpecial = 'secret?./+';
      process.env.MY_SPECIAL_SECRET = secretWithSpecial;

      const b64UrlSafe = Buffer.from(secretWithSpecial).toString('base64url');
      const output = `URL safe b64: ${b64UrlSafe}`;

      const sanitized = sanitizeOutput(output);
      expect(sanitized).toContain('[MASKED_SECRET]');
      expect(sanitized).not.toContain(b64UrlSafe);

      delete process.env.MY_SPECIAL_SECRET;
    });
  });
});
