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
    if (levels[level] < levels[env.LOG_LEVEL]) return;

    const logEntry = {
      timestamp: new Date().toISOString(),
      level: level.toUpperCase(),
      message: sanitizeOutput(message),
      ...(meta && { meta: JSON.parse(sanitizeOutput(JSON.stringify(meta))) }),
    };

    const output = JSON.stringify(logEntry);
    if (level === 'error') {
      console.error(output);
    } else if (level === 'warn') {
      console.warn(output);
    } else {
      console.log(output);
    }
  },
  debug: (msg: string, meta?: any) => logger.log('debug', msg, meta),
  info: (msg: string, meta?: any) => logger.log('info', msg, meta),
  warn: (msg: string, meta?: any) => logger.log('warn', msg, meta),
  error: (msg: string, meta?: any) => logger.log('error', msg, meta),
};
