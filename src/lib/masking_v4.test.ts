import { describe, it, expect, vi } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';

describe('sanitizeOutput secret masking', () => {
  it('should mask URL-safe Base64 variants of secrets', () => {
    // Secret that produces different standard vs URL-safe Base64
    // "subjects? > 1" -> c3ViamVjdHM/ID4gMQ== (standard)
    // "subjects? > 1" -> c3ViamVjdHM_ID4gMQ (URL-safe)
    const secret = 'subjects? > 1';
    process.env.MY_SECRET_TOKEN = secret;

    const output = 'Here is the URL-safe secret: c3ViamVjdHM_ID4gMQ';
    const sanitized = sanitizeOutput(output);

    expect(sanitized).toContain('[MASKED_SECRET]');
    expect(sanitized).not.toContain('c3ViamVjdHM_ID4gMQ');
  });
});
