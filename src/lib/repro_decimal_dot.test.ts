import { describe, it, expect, vi } from 'vitest';
import { validateUrl } from './security.js';

describe('validateUrl SSRF bypass', () => {
  it('should reject decimal IP with trailing dots', async () => {
    // 2130706433 is 127.0.0.1
    const url = 'https://2130706433.';

    // If it bypasses the initial check, it might be resolved or blocked later.
    // Let's see what happens.
    try {
        const result = await validateUrl(url);
        console.log('Result:', result);
    } catch (e) {
        console.log('Error:', e.message);
    }
  });

  it('should reject decimal IP with multiple trailing dots', async () => {
    const url = 'https://2130706433..';
    try {
        const result = await validateUrl(url);
        console.log('Result:', result);
    } catch (e) {
        console.log('Error:', e.message);
    }
  });
});
