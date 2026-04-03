import { describe, it, expect, vi, beforeEach } from 'vitest';
import { safeFetch } from './security.js';
import { env } from '../config/env.js';
import * as dns from 'node:dns/promises';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as any)
}));

describe('Security Utilities - Hardening', () => {
  beforeEach(() => {
    vi.mocked(dns.lookup).mockResolvedValue([{ address: '8.8.8.8', family: 4 }] as any);
  });

  describe('safeFetch - Circuit Breaker Hardening', () => {
    it('should NOT open circuit for 404 (client) errors', async () => {
      const mockResponse = new Response('Not Found', { status: 404 });
      const fetchMock = vi.fn().mockResolvedValue(mockResponse);
      vi.stubGlobal('fetch', fetchMock);

      // Threshold is 5. We trigger 10 404s.
      for (let i = 0; i < 10; i++) {
        const response = await safeFetch('https://api.responsive.com/404', { maxRetries: 0 });
        expect(response.status).toBe(404);
      }

      // 11th call should still be allowed (not blocked by circuit breaker)
      const response = await safeFetch('https://api.responsive.com/404', { maxRetries: 0 });
      expect(response.status).toBe(404);
      expect(fetchMock).toHaveBeenCalledTimes(11);

      vi.unstubAllGlobals();
    });

    it('should STILL open circuit for 500 (server) errors', async () => {
      const mockResponse = new Response('Server Error', { status: 500 });
      const fetchMock = vi.fn().mockResolvedValue(mockResponse);
      vi.stubGlobal('fetch', fetchMock);

      // Threshold is 5.
      for (let i = 0; i < 5; i++) {
        const response = await safeFetch('https://api.failing.com/500', { maxRetries: 0 });
        expect(response.status).toBe(500);
      }

      // 6th call should be blocked
      await expect(safeFetch('https://api.failing.com/500')).rejects.toThrow(/Circuit breaker is OPEN/);
      expect(fetchMock).toHaveBeenCalledTimes(5);

      vi.unstubAllGlobals();
    });

    it('should STILL open circuit for 429 (rate limit) errors', async () => {
        const mockResponse = new Response('Too Many Requests', { status: 429 });
        const fetchMock = vi.fn().mockResolvedValue(mockResponse);
        vi.stubGlobal('fetch', fetchMock);

        // Threshold is 5.
        for (let i = 0; i < 5; i++) {
          const response = await safeFetch('https://api.ratelimit.com/429', { maxRetries: 0 });
          expect(response.status).toBe(429);
        }

        // 6th call should be blocked
        await expect(safeFetch('https://api.ratelimit.com/429')).rejects.toThrow(/Circuit breaker is OPEN/);
        expect(fetchMock).toHaveBeenCalledTimes(5);

        vi.unstubAllGlobals();
      });
  });

  describe('safeFetch - Response Size Hardening', () => {
    it('should reject large responses even without Content-Length header', async () => {
      // Create a stream that emits more than MAX_RESPONSE_SIZE
      const largeChunk = new Uint8Array(env.MAX_RESPONSE_SIZE + 100).fill(65);
      const stream = new ReadableStream({
        start(controller) {
          controller.enqueue(largeChunk);
          controller.close();
        }
      });

      const mockResponse = new Response(stream, {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
        // No Content-Length
      });

      vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockResponse));

      const response = await safeFetch('https://api.large.com/stream');

      // The error happens when consuming the body
      await expect(response.text()).rejects.toThrow(/Response size exceeds limit/);

      vi.unstubAllGlobals();
    });

    it('should allow responses within limit without Content-Length', async () => {
        const smallChunk = new Uint8Array(1024).fill(65);
        const stream = new ReadableStream({
          start(controller) {
            controller.enqueue(smallChunk);
            controller.close();
          }
        });

        const mockResponse = new Response(stream, {
          status: 200,
          headers: { 'Content-Type': 'application/json' }
        });

        vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockResponse));

        const response = await safeFetch('https://api.small.com/stream');
        const text = await response.text();
        expect(text.length).toBe(1024);

        vi.unstubAllGlobals();
      });
  });
});
