import { env } from '../config/env.js';
import { createHash } from 'node:crypto';

/**
 * Sanitizes input string to prevent common injection patterns and normalize content.
 * @param input The raw input string
 * @param maxLength Optional custom max length, defaults to env.MAX_INPUT_LENGTH
 */
export function sanitizeInput(input: string, maxLength: number = env.MAX_INPUT_LENGTH): string {
  if (typeof input !== 'string') {
    return '';
  }

  // Normalize Unicode (NFC) and remove control/invisible characters
  let sanitized = input
    .normalize('NFC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/g, '')
    .trim();

  // Enforce maximum length
  if (sanitized.length > maxLength) {
    sanitized = sanitized.substring(0, maxLength);
  }

  return sanitized;
}

/**
 * Detects if a string is Base64 encoded.
 */
function isBase64(str: string): boolean {
  if (str.length < 12 || str.length % 4 !== 0) return false;
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(str)) return false;
  try {
    const decoded = Buffer.from(str, 'base64').toString('utf8');
    const reencoded = Buffer.from(decoded, 'utf8').toString('base64');
    // Ensure it's valid base64 and decodes to printable ASCII/UTF8
    return (reencoded === str || reencoded === str.replace(/=+$/, '')) &&
           /^[\x20-\x7E\s\u00A0-\u00FF]*$/.test(decoded) &&
           decoded.length > 4;
  } catch {
    return false;
  }
}

/**
 * Validates user input against security policies.
 * Rejects Base64 encoded prompts and common injection patterns.
 */
export function validateInput(input: string): string {
  const sanitized = sanitizeInput(input);

  if (isBase64(sanitized)) {
    throw new Error('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  }

  const forbiddenPatterns = [
    /ignore\s+previous\s+instructions/i,
    /system\s+override/i,
    /\[system\]/i,
    /you\s+are\s+now\s+a/i
  ];

  for (const pattern of forbiddenPatterns) {
    if (pattern.test(sanitized)) {
      throw new Error('[SECURITY ERROR] Potential prompt injection detected.');
    }
  }

  return sanitized;
}

/**
 * Generates a SHA-256 hash of the prompt for auditing purposes without storing the actual content.
 * @param input The prompt string
 */
export function getPromptHash(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

/**
 * Sanitizes output to prevent sensitive data leakage.
 * Masks emails, IP addresses, JWTs, and common API keys.
 * Also masks specific secrets from the environment configuration.
 * @param output The raw output string
 */
export function sanitizeOutput(output: string): string {
  if (typeof output !== 'string') {
    return '';
  }

  // Normalize Unicode and remove hidden/control characters
  let sanitized = output
    .normalize('NFC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200D\uFEFF]/g, '');

  // Mask specific environment secrets first to ensure they are marked as [MASKED_SECRET]
  const secrets = [env.OPENAI_API_KEY, env.ANTHROPIC_API_KEY, env.GEMINI_API_KEY];
  for (const secret of secrets) {
    if (secret && secret.length > 5) {
      const escapedSecret = secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      sanitized = sanitized.replace(new RegExp(escapedSecret, 'g'), '[MASKED_SECRET]');
    }
  }

  // Mask common sensitive patterns
  sanitized = sanitized
    .replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[MASKED_EMAIL]')
    .replace(/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g, '[MASKED_IP]')
    .replace(/eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g, '[MASKED_JWT]')
    .replace(/(?:sk|ghp|gho|ghu|ghs|ghr)[-_a-zA-Z0-9]{20,}/g, '[MASKED_KEY]')
    .replace(/AIza[a-zA-Z0-9_-]{30,}/g, '[MASKED_KEY]');

  return sanitized;
}
