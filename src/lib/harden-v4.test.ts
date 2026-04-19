import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { sanitizeOutput } from './sanitizer.js';
import { logger } from './logger.js';

describe('Hardening V4 - Secret Masking & Logger Pass', () => {
  describe('Secret Masking Hardening', () => {
    it('should mask double-escaped JSON secrets in logs', () => {
      const secret = 'sec\nret';
      process.env.MY_NEWLINE_SECRET = secret;

      const reSerialized = 'Log: sec\\\\nret';
      const sanitized = sanitizeOutput(reSerialized);

      expect(sanitized).toBe('Log: [MASKED_SECRET]');
      delete process.env.MY_NEWLINE_SECRET;
    });

    it('should mask tab-escaped secrets', () => {
      const secret = 'sec\tret';
      process.env.MY_TAB_SECRET = secret;

      const log = 'Data: sec\\tret';
      const sanitized = sanitizeOutput(log);

      expect(sanitized).toBe('Data: [MASKED_SECRET]');
      delete process.env.MY_TAB_SECRET;
    });

    it('should mask double-escaped tab secrets', () => {
        const secret = 'sec\tret';
        process.env.MY_TAB_SECRET = secret;

        const reSerialized = 'Data: sec\\\\tret';
        const sanitized = sanitizeOutput(reSerialized);

        expect(sanitized).toBe('Data: [MASKED_SECRET]');
        delete process.env.MY_TAB_SECRET;
    });
  });

  describe('Logger Defense-in-Depth', () => {
    beforeEach(() => {
      vi.spyOn(console, 'log').mockImplementation(() => {});
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('should catch secrets that escape individual field sanitization', () => {
      const secret = 'ultra-secret-key';
      process.env.ULTRA_SECRET = secret;

      logger.info('Message', { leak: secret });

      const lastCall = (console.log as any).mock.calls[0][0];
      expect(lastCall).not.toContain(secret);
      expect(lastCall).toContain('[MASKED_SECRET]');

      delete process.env.ULTRA_SECRET;
    });
  });
});
