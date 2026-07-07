import { env } from '../config/env.js';

/**
 * Sanitizes input string to prevent common injection patterns and normalize content.
 */
export function sanitizeInput(input: string, maxLength: number = env.MAX_INPUT_LENGTH): string {
  if (typeof input !== 'string') return '';
  if (input.length > maxLength * 4) {
    throw new Error('[SECURITY ERROR] Input length exceeds safe limits.');
  }
  let sanitized = input
    .normalize('NFKC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u2028\u2029\u3164\uFFA0\uFEFF\uFFF9-\uFFFB]/g, '')
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/[ \t]*\n[ \t]*/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
  return sanitized.length > maxLength ? sanitized.substring(0, maxLength) : sanitized;
}

/**
 * Sanitizes output to prevent sensitive data leakage.
 * Automatically masks all string-based secrets from the environment configuration.
 */
export function sanitizeOutput(output: string): string {
  if (typeof output !== 'string') return '';
  // Early length check to prevent resource exhaustion during regex processing
  if (output.length > env.MAX_OUTPUT_LENGTH * 4) {
    output = output.substring(0, env.MAX_OUTPUT_LENGTH * 4);
  }
  // Detect binary data using control character ratio.
  // We exclude common whitespace (tab, newline, carriage return).
  const controlChars = output.match(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g) || [];
  if (output.length > 0 && (controlChars.length / output.length) > 0.1) return '[BINARY DATA MASKED]';

  let sanitized = output
    .normalize('NFKC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u2028\u2029\u3164\uFFA0\uFEFF\uFFF9-\uFFFB]/g, '')
    .replace(/\r\n?/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/[ \t]*\n[ \t]*/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/\n\s*at\s+.*(?:\n|$)/g, '\n[STACK_TRACE_REMOVED]\n')
    .trim();

  // Mask sensitive values from environment variables (both validated and raw process.env)
  const secretKeyPattern = /PASS|KEY|SECRET|TOKEN|AUTH|CREDENTIAL|PRIVATE|SIG|URL|URI|DSN|CONNECTION|CERT|THUMBPRINT|ACCOUNT|SALT|SESSION|COOKIE|ACCESS|PROVIDER|BASE|MNEMONIC|LICENSE|PASSPHRASE/i;
  const sensitiveValues = new Set<string>();

  // Collect sensitive values from validated env and process.env
  const allEnvSources = [env, process.env];
  for (const source of allEnvSources) {
    for (const [key, value] of Object.entries(source)) {
      if (secretKeyPattern.test(key) && typeof value === 'string' && value.length > 5) {
        // Original secret
        sensitiveValues.add(value);

        // Normalize secret to match how output is processed (NFKC + char stripping)
        const normalized = value.normalize('NFKC')
          .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u2028\u2029\u3164\uFFA0\uFEFF\uFFF9-\uFFFB]/g, '');

        if (normalized.length > 5) {
          sensitiveValues.add(normalized);

          // Whitespace collapsed version (matching the output's whitespace normalization)
          const cleanValue = normalized
            .replace(/\r\n?/g, '\n')
            .replace(/[ \t]+/g, ' ')
            .replace(/[ \t]*\n[ \t]*/g, '\n')
            .replace(/\n{3,}/g, '\n\n');

          if (cleanValue.length > 5) {
            sensitiveValues.add(cleanValue);
            // Variant that reflects the final .trim() on the output
            const trimmed = cleanValue.trim();
            if (trimmed.length > 5) {
              sensitiveValues.add(trimmed);
            }
          }
        }
      }
    }
  }

  // Generate variants for each collected sensitive value (JSON-escaped, URL-encoded)
  const allVariants = new Set<string>();
  for (const value of sensitiveValues) {
    allVariants.add(value);

    // Mask JSON-escaped versions (for structured logs)
    const jsonEscaped = JSON.stringify(value).slice(1, -1);
    if (jsonEscaped.length > 5) allVariants.add(jsonEscaped);

    // Mask URL-encoded versions (standard uppercase and lowercase variants)
    const urlEncoded = encodeURIComponent(value);
    if (urlEncoded.length > 5) {
      allVariants.add(urlEncoded);
      const urlEncodedLower = urlEncoded.toLowerCase();
      if (urlEncodedLower.length > 5) allVariants.add(urlEncodedLower);
    }

    // Mask Base64 variants (standard, unpadded, and URL-safe)
    const base64Standard = Buffer.from(value).toString('base64');
    if (base64Standard.length > 5) {
      allVariants.add(base64Standard);
      const base64Unpadded = base64Standard.replace(/=+$/, '');
      if (base64Unpadded.length > 5) allVariants.add(base64Unpadded);

      // URL-safe Base64 (base64url)
      const base64Url = base64Standard.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
      if (base64Url.length > 5) allVariants.add(base64Url);
    }

    // Mask Hexadecimal variants (lowercase and uppercase)
    const hexStandard = Buffer.from(value).toString('hex');
    if (hexStandard.length > 5) {
      allVariants.add(hexStandard);
      const hexUpper = hexStandard.toUpperCase();
      if (hexUpper.length > 5) allVariants.add(hexUpper);
    }
  }

  // Sort all variants by length descending to prevent partial disclosure
  const sortedSecrets = Array.from(allVariants).sort((a, b) => b.length - a.length);

  for (const value of sortedSecrets) {
    const escaped = value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    sanitized = sanitized.replace(new RegExp(escaped, 'g'), '[MASKED_SECRET]');
  }

  sanitized = sanitized
    .replace(/[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/g, '[MASKED_EMAIL]')
    // Mask IPv6 first (including IPv4-mapped and zone IDs) to prevent partial IPv4 matching
    .replace(/(?:(?:[a-fA-F0-9]{1,4}:){1,4}:(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|:(?::[a-fA-F0-9]{1,4}){0,4}:(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|(?:[a-fA-F0-9]{1,4}:){7}[a-fA-F0-9]{1,4}|(?:[a-fA-F0-9]{1,4}:){1,6}:[a-fA-F0-9]{1,4}|(?:[a-fA-F0-9]{1,4}:){1,5}(?::[a-fA-F0-9]{1,4}){1,2}|(?:[a-fA-F0-9]{1,4}:){1,4}(?::[a-fA-F0-9]{1,4}){1,3}|(?:[a-fA-F0-9]{1,4}:){1,3}(?::[a-fA-F0-9]{1,4}){1,4}|(?:[a-fA-F0-9]{1,4}:){1,2}(?::[a-fA-F0-9]{1,4}){1,5}|[a-fA-F0-9]{1,4}:(?::[a-fA-F0-9]{1,4}){1,6}|:(?::[a-fA-F0-9]{1,4}){1,7}|(?:[a-fA-F0-9]{1,4}:){1,7}:|::)(?:%[a-zA-Z0-9]+)?/g, '[MASKED_IP]')
    .replace(/\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b/g, '[MASKED_IP]')
    .replace(/eyJ[a-zA-Z0-9_-]{10,}\.eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}/g, '[MASKED_JWT]')
    .replace(/(?:sk|ghp|gho|ghu|ghs|ghr|AKIA)[-_a-zA-Z0-9]{16,}/g, '[MASKED_KEY]')
    .replace(/AIza[a-zA-Z0-9_-]{30,}/g, '[MASKED_KEY]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[^]+?-----END [A-Z ]*PRIVATE KEY-----/g, '[MASKED_SSH_KEY]');

  if (sanitized.length > env.MAX_OUTPUT_LENGTH) {
    return sanitized.substring(0, env.MAX_OUTPUT_LENGTH) + '... [TRUNCATED]';
  }
  return sanitized;
}
