import { describe, it, expect, vi, beforeEach } from 'vitest';
import { safeFetch } from './security.js';
import { logger } from './logger.js';

// Mock fetch
global.fetch = vi.fn();

describe('safeFetch circuit breaker with security errors', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // Reset circuits by using a different host each time if possible,
    // but here we can just rely on the test order if we don't have a reset tool.
  });

  it('should open circuit after multiple security errors (e.g. size limit)', async () => {
    const host = 'oversized.com';
    const url = `https://${host}/large`;

    // Mock response with large content-length
    (global.fetch as any).mockResolvedValue({
      ok: true,
      status: 200,
      headers: new Map([
        ['content-type', 'application/json'],
        ['content-length', '999999999'] // exceeds default MAX_RESPONSE_SIZE
      ]),
      body: null
    });

    // We need to trigger it CIRCUIT_THRESHOLD times
    // Default threshold is 5
    for (let i = 0; i < 5; i++) {
        await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow('[SECURITY ERROR] Response size exceeds limit');
    }

    // The 6th time should throw Circuit breaker is OPEN
    await expect(safeFetch(url, { maxRetries: 0 })).rejects.toThrow(`[SECURITY ERROR] Circuit breaker is OPEN for host: ${host}`);
  });
});
