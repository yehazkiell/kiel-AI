import { env } from '../config/env.js';
import { sanitizeOutput } from './sanitizer.js';

type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const levels: Record<LogLevel, number> = {
  debug: 0,
  info: 1,
  warn: 2,
  error: 3,
};

/**
 * Secure Structured Logger for Kiel-AI.
 * Outputs JSON logs, respects LOG_LEVEL, and automatically masks sensitive data.
 */
export const logger = {
  log: (level: LogLevel, message: string, meta?: any) => {
    try {
      if (levels[level] < levels[env.LOG_LEVEL]) return;

      let sanitizedMeta = undefined;
      if (meta) {
        try {
          // Truncate long strings and handle circular references during serialization
          const stringified = JSON.stringify(meta, (_key, value) => {
            if (typeof value === 'string' && value.length > 1024) {
              return value.substring(0, 1024) + '... [TRUNCATED]';
            }
            return value;
          });
          sanitizedMeta = JSON.parse(sanitizeOutput(stringified));
        } catch (e) {
          sanitizedMeta = { error: 'Failed to sanitize metadata', details: '[REDACTED]' };
        }
      }

      const logEntry = {
        timestamp: new Date().toISOString(),
        level: level.toUpperCase(),
        message: sanitizeOutput(message),
        ...(sanitizedMeta && { meta: sanitizedMeta }),
      };

      const output = JSON.stringify(logEntry);
      if (level === 'error') {
        console.error(output);
      } else if (level === 'warn') {
        console.warn(output);
      } else {
        console.log(output);
      }
    } catch (err) {
      // Fallback to avoid crashing the app during a logging attempt
      console.error('[SECURITY ERROR] Logger failed to process entry securely', err);
    }
  },
  debug: (msg: string, meta?: any) => logger.log('debug', msg, meta),
  info: (msg: string, meta?: any) => logger.log('info', msg, meta),
  warn: (msg: string, meta?: any) => logger.log('warn', msg, meta),
  error: (msg: string, meta?: any) => logger.log('error', msg, meta),
};
