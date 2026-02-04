import { env } from './config/env.js';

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

bootstrap().catch((err) => {
  console.error('[CRITICAL ERROR] Failed to bootstrap Kiel-AI:', err.message);
  process.exit(1);
});
