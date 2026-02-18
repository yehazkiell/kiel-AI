/**
 * Environment variable validation for Kiel-AI.
 * Ensures all mandatory keys are present and follow expected formats.
 * Fails-safe by exiting the process if configuration is invalid.
 */

const requiredEnvVars = [
  'OPENAI_API_KEY',
  'ANTHROPIC_API_KEY',
  'GEMINI_API_KEY'
];

export const validateEnv = () => {
  const missing = requiredEnvVars.filter((key) => {
    const value = process.env[key];
    return !value || value.trim() === '' || value.includes('your_');
  });

  if (missing.length > 0) {
    console.error(`[SECURITY ERROR] Missing or invalid mandatory environment variables: ${missing.join(', ')}`);
    console.error('Please ensure all API keys are correctly set in your environment.');
    process.exit(1);
  }

  const portStr = process.env.PORT || '3000';
  const port = parseInt(portStr, 10);
  if (isNaN(port) || port <= 0 || port > 65535) {
    console.error(`[SECURITY ERROR] Invalid PORT configuration: ${portStr}`);
    process.exit(1);
  }

  const nodeEnv = process.env.NODE_ENV || 'development';
  if (!['development', 'production', 'test'].includes(nodeEnv)) {
    console.error(`[SECURITY ERROR] Invalid NODE_ENV: ${nodeEnv}`);
    process.exit(1);
  }

  const strategy = process.env.DEFAULT_AGENT_STRATEGY || 'single-model';
  if (!['single-model', 'multi-agent'].includes(strategy)) {
    console.error(`[SECURITY ERROR] Invalid DEFAULT_AGENT_STRATEGY: ${strategy}`);
    process.exit(1);
  }

  const maxInputLengthStr = process.env.MAX_INPUT_LENGTH || '4096';
  const maxInputLength = parseInt(maxInputLengthStr, 10);
  if (isNaN(maxInputLength) || maxInputLength <= 0) {
    console.error(`[SECURITY ERROR] Invalid MAX_INPUT_LENGTH: ${maxInputLengthStr}`);
    process.exit(1);
  }

  const maxOutputLengthStr = process.env.MAX_OUTPUT_LENGTH || '8192';
  const maxOutputLength = parseInt(maxOutputLengthStr, 10);
  if (isNaN(maxOutputLength) || maxOutputLength <= 0) {
    console.error(`[SECURITY ERROR] Invalid MAX_OUTPUT_LENGTH: ${maxOutputLengthStr}`);
    process.exit(1);
  }

  const maxResponseSizeStr = process.env.MAX_RESPONSE_SIZE || '2097152';
  const maxResponseSize = parseInt(maxResponseSizeStr, 10);
  if (isNaN(maxResponseSize) || maxResponseSize <= 0) {
    console.error(`[SECURITY ERROR] Invalid MAX_RESPONSE_SIZE: ${maxResponseSizeStr}`);
    process.exit(1);
  }

  const httpTimeoutStr = process.env.HTTP_TIMEOUT_MS || '30000';
  const httpTimeout = parseInt(httpTimeoutStr, 10);
  if (isNaN(httpTimeout) || httpTimeout <= 0) {
    console.error(`[SECURITY ERROR] Invalid HTTP_TIMEOUT_MS: ${httpTimeoutStr}`);
    process.exit(1);
  }

  const logLevel = process.env.LOG_LEVEL || 'info';
  if (!['debug', 'info', 'warn', 'error'].includes(logLevel)) {
    console.error(`[SECURITY ERROR] Invalid LOG_LEVEL: ${logLevel}`);
    process.exit(1);
  }

  if (nodeEnv === 'production' && logLevel === 'debug') {
    console.warn(
      '[SECURITY WARNING] Debug logging is enabled in production. Forcing "info" level.',
    );
  }

  const envValues = {
    PORT: port,
    NODE_ENV: nodeEnv as 'development' | 'production' | 'test',
    OPENAI_API_KEY: process.env.OPENAI_API_KEY!.trim(),
    ANTHROPIC_API_KEY: process.env.ANTHROPIC_API_KEY!.trim(),
    GEMINI_API_KEY: process.env.GEMINI_API_KEY!.trim(),
    DEFAULT_AGENT_STRATEGY: strategy as 'single-model' | 'multi-agent',
    MAX_INPUT_LENGTH: maxInputLength,
    MAX_OUTPUT_LENGTH: maxOutputLength,
    MAX_RESPONSE_SIZE: maxResponseSize,
    HTTP_TIMEOUT_MS: httpTimeout,
    LOG_LEVEL: (nodeEnv === 'production' && logLevel === 'debug'
      ? 'info'
      : logLevel) as 'debug' | 'info' | 'warn' | 'error',
  };

  return Object.freeze(envValues);
};

export const env = validateEnv();
