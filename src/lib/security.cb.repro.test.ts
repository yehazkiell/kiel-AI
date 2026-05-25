import { describe, it, expect, vi, beforeEach } from 'vitest';
import { safeFetch } from './security.js';
import { env } from '../config/env.js';
import * as dns from 'node:dns/promises';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockResolvedValue([{ address: '8.8.8.8', family: 4 }])
}));

describe('Security Utilities - Circuit Breaker Bypass Repro', () => {
  beforeEach(() => {
    vi.mocked(dns.lookup).mockResolvedValue([{ address: '8.8.8.8', family: 4 }]);
    vi.clearAllMocks();
  });

  it('should open circuit for unsupported Content-Type', async () => {
    const mockResponse = new Response('{}', {
      status: 200,
      headers: { 'Content-Type': 'application/xml' } // Unsupported
    });
    const fetchMock = vi.fn().mockResolvedValue(mockResponse);
    vi.stubGlobal('fetch', fetchMock);

    // Threshold is 5.
    for (let i = 0; i < 5; i++) {
      try {
        await safeFetch('https://api.unsupported.com/xml', { maxRetries: 0 });
      } catch (err: any) {
        expect(err.message).toContain('[SECURITY ERROR] Unsupported Content-Type');
      }
    }

    // 6th call should be blocked by circuit breaker
    await expect(safeFetch('https://api.unsupported.com/xml', { maxRetries: 0 }))
        .rejects.toThrow(/Circuit breaker is OPEN/);

    vi.unstubAllGlobals();
  });

  it('should open circuit for oversized Content-Length', async () => {
    const mockResponse = new Response('{}', {
      status: 200,
      headers: {
        'Content-Type': 'application/json',
        'Content-Length': (env.MAX_RESPONSE_SIZE + 1).toString()
      }
    });
    const fetchMock = vi.fn().mockResolvedValue(mockResponse);
    vi.stubGlobal('fetch', fetchMock);

    for (let i = 0; i < 5; i++) {
      try {
        await safeFetch('https://api.oversized.com/too-big', { maxRetries: 0 });
      } catch (err: any) {
        expect(err.message).toContain('[SECURITY ERROR] Response size exceeds limit');
      }
    }

    await expect(safeFetch('https://api.oversized.com/too-big', { maxRetries: 0 }))
        .rejects.toThrow(/Circuit breaker is OPEN/);

    vi.unstubAllGlobals();
  });
});
