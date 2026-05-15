import { describe, it, expect, vi, beforeEach } from 'vitest';
import { safeFetch, sanitizeOutput } from './security.js';
import { env } from '../config/env.js';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockResolvedValue([{ address: '93.184.216.34', family: 4 }])
}));

describe('Security Utilities - Hardening V3', () => {
  describe('safeFetch - Circuit Breaker Resilience', () => {
    beforeEach(() => {
      vi.useFakeTimers();
    });

    it('should open circuit after multiple timeouts during initial fetch', async () => {
      const host = 'timeout-host.com';
      const url = `https://${host}/`;

      const mockFetch = vi.fn().mockImplementation(() =>
        new Promise((_, reject) => {
          const error = new Error('The operation was aborted');
          error.name = 'AbortError';
          setTimeout(() => reject(error), env.HTTP_TIMEOUT_MS);
        })
      );
      vi.stubGlobal('fetch', mockFetch);

      for (let i = 0; i < 5; i++) {
        const fetchPromise = safeFetch(url, { maxRetries: 0 });
        await Promise.all([
          vi.advanceTimersByTimeAsync(env.HTTP_TIMEOUT_MS),
          expect(fetchPromise).rejects.toThrow('[SECURITY ERROR] Request timed out')
        ]);
      }

      await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow(`[SECURITY ERROR] Circuit breaker is OPEN for host: ${host}`);
    });

    it('should open circuit after multiple response size limit errors', async () => {
      const host = 'size-limit-host.com';
      const url = `https://${host}/`;

      const mockResponse = {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-length': (env.MAX_RESPONSE_SIZE + 1).toString(), 'content-type': 'application/json' }),
        body: null
      };
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockResponse));

      for (let i = 0; i < 5; i++) {
        await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow(`[SECURITY ERROR] Response size exceeds limit`);
      }

      await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow(`[SECURITY ERROR] Circuit breaker is OPEN for host: ${host}`);
    });

    it('should open circuit after multiple unsupported content-type errors', async () => {
      const host = 'content-type-host.com';
      const url = `https://${host}/`;

      const mockResponse = {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/pdf' }),
        body: null
      };
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockResponse));

      for (let i = 0; i < 5; i++) {
        await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow(`[SECURITY ERROR] Unsupported Content-Type`);
      }

      await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow(`[SECURITY ERROR] Circuit breaker is OPEN for host: ${host}`);
    });
  });

  describe('sanitizeOutput - Base64 Secret Masking', () => {
    it('should mask secrets that appear as Base64 in output', () => {
      const secret = 'super-secret-key-123456';
      process.env.TEST_SECRET_TOKEN = secret;
      const b64Secret = Buffer.from(secret).toString('base64');

      const output = `Data: ${b64Secret}`;
      const result = sanitizeOutput(output);

      expect(result).toBe('Data: [MASKED_SECRET]');

      delete process.env.TEST_SECRET_TOKEN;
    });

    it('should mask secrets that appear as URL-safe Base64 in output', () => {
      const secret = 'another-secret-key-654321';
      process.env.TEST_MIXED_SECRET = secret;

      const b64 = Buffer.from(secret).toString('base64');
      const b64Url = b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

      const output = `Token: ${b64Url}`;
      const result = sanitizeOutput(output);

      expect(result).toBe('Token: [MASKED_SECRET]');

      delete process.env.TEST_MIXED_SECRET;
    });
  });

  describe('validateUrl - Hexadecimal IPv4 Detection', () => {
    it('should reject hexadecimal IPv4 addresses in URLs', async () => {
      const hexUrls = [
        'https://0x7f.0.0.1/',
        'https://0x7f.0x0.0x0.0x1/',
        'https://0X7F.0.0.1/',
        'https://0x7f000001/',
        'https://user:pass@0x7f.0.0.1/path',
      ];

      for (const url of hexUrls) {
        if (url.includes('@')) {
          await expect(safeFetch(url)).rejects.toThrow('[SECURITY ERROR] URLs containing credentials are prohibited.');
        } else {
          await expect(safeFetch(url)).rejects.toThrow('[SECURITY ERROR] Hexadecimal IPv4 addresses are prohibited.');
        }
      }
    });

    it('should allow normal IPv4 addresses', async () => {
      const normalUrl = 'https://127.0.0.2/'; // DNS mock will resolve this normally if needed, but here it might fail DNS if not careful
      // The current DNS mock resolves everything to 93.184.216.34 which is not private.
      // 127.0.0.2 IS private in isPrivateIP, so validateUrl will throw for it as a private IP.

      const publicUrl = 'https://8.8.8.8/';
      vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: true, status: 200, headers: new Headers(), body: null }));

      await expect(safeFetch(publicUrl)).resolves.toBeDefined();
    });
  });
});
