import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { safeFetch } from './security.js';
import { env } from '../config/env.js';
import * as dns from 'node:dns/promises';

vi.mock('node:dns/promises', () => ({
  lookup: vi.fn().mockResolvedValue([{ address: '8.8.8.8', family: 4 }])
}));

describe('safeFetch - Timeout Hardening', () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it('should continue to enforce timeout during stream consumption', async () => {
    // Mock a response with a stream that never ends
    let streamCancelled = false;
    const slowStream = new ReadableStream({
      async pull(controller) {
        // Just hang, never close or enqueue
        await new Promise(resolve => setTimeout(resolve, 100000));
        controller.enqueue(new Uint8Array([1]));
      },
      cancel() {
        streamCancelled = true;
      }
    });

    const mockResponse = new Response(slowStream, {
      status: 200,
      headers: { 'Content-Type': 'application/json' }
    });

    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(mockResponse));

    const response = await safeFetch('https://api.example.com');
    expect(response.status).toBe(200);

    // Now try to consume the body
    const consumePromise = response.arrayBuffer();

    // Advance time past the timeout. We await both the timer advance and the rejection
    // of the consumePromise simultaneously to avoid "Unhandled Rejection" in Vitest.
    await Promise.all([
      vi.advanceTimersByTimeAsync(env.HTTP_TIMEOUT_MS + 1000),
      expect(consumePromise).rejects.toThrow(/Request timed out/)
    ]);

    expect(streamCancelled).toBe(true);
  }, 10000);
});
