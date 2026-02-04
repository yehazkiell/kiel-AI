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
 * Generates a SHA-256 hash of the prompt for auditing purposes without storing the actual content.
 * @param input The prompt string
 */
export function getPromptHash(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}
