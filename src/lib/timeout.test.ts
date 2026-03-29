import { describe, it, expect, vi } from 'vitest';
import { safeFetch } from './security.js';

describe('safeFetch - Timeout Protection', () => {
  it('should timeout if response body consumption is slow', async () => {
    const stream = new ReadableStream({
      async start(controller) {
        controller.enqueue(new TextEncoder().encode('chunk1'));
        // Wait longer than HTTP_TIMEOUT_MS (30000ms by default, but we can't easily wait that long in tests)
        // We'll mock the timer or use a shorter timeout if we could, but let's check the code.
      }
    });

    // Actually, looking at safeFetch, the AbortController is passed to fetch().
    // According to MDN and Node.js implementation, fetch(url, { signal })
    // usually only covers the initial request and header reception.
    // However, if the signal is aborted, the body stream should also be closed.
  });
});
