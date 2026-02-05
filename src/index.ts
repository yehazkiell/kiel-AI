import { env } from './config/env.js';
import { sanitizeOutput } from './lib/security.js';

/**
 * Kiel-AI Entry Point
 *
 * Initializes the system after validating environment configuration.
 * Sentinel ensures that the application does not start with invalid or missing secrets.
 */

async function bootstrap() {
  console.log('🛡️ Sentinel: Security foundation verified.');
  console.log(`🚀 Kiel-AI starting in [${env.NODE_ENV}] mode on port ${env.PORT}...`);

  // Core orchestration components (Router, Planner, Executor) will be initialized here.
}

bootstrap().catch((err: Error | unknown) => {
  const message = err instanceof Error ? err.message : String(err);
  console.error('[CRITICAL ERROR] Failed to bootstrap Kiel-AI:', sanitizeOutput(message));
  process.exit(1);
});
