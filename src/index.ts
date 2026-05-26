import { env } from './config/env.js';
import { sanitizeOutput, monitorEventLoopLag } from './lib/security.js';
import { logger } from './lib/logger.js';

/**
 * Kiel-AI Entry Point
 *
 * Initializes the system after validating environment configuration.
 * Sentinel ensures that the application does not start with invalid or missing secrets.
 */

async function bootstrap() {
  // Global Error Handlers to prevent sensitive data leakage and ensure fail-safe state
  process.on('uncaughtException', (err) => {
    logger.error('Uncaught Exception detected', {
      error: sanitizeOutput(err instanceof Error ? err.message : String(err)),
      stack: env.NODE_ENV === 'production' ? '[REDACTED]' : sanitizeOutput(err instanceof Error ? err.stack || '' : ''),
    });
    process.exit(1);
  });

  process.on('unhandledRejection', (reason) => {
    logger.error('Unhandled Rejection detected', {
      reason: sanitizeOutput(reason instanceof Error ? reason.message : String(reason)),
    });
  });

  // Runtime Hardening: Freeze global prototypes to mitigate prototype pollution
  Object.freeze(Object.prototype);
  Object.freeze(Array.prototype);
  Object.freeze(String.prototype);

  logger.info('Sentinel: Security foundation verified and runtime hardened.');

  // Initialize event loop monitoring
  monitorEventLoopLag();
  logger.info('Sentinel: Event loop monitoring active.');

  logger.info(`Kiel-AI starting in [${env.NODE_ENV}] mode on port ${env.PORT}...`);

  // Core orchestration components (Router, Planner, Executor) will be initialized here.
}

bootstrap().catch((err: Error | unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  logger.error('Failed to bootstrap Kiel-AI', { error: sanitizeOutput(message) });
  process.exit(1);
});
