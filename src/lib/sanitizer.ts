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
    .replace(/\r\n/g, '\n')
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
  const controlCharCount = (output.match(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g) || []).length;
  if (output.length > 0 && (controlCharCount / output.length) > 0.1) return '[BINARY DATA MASKED]';

  let sanitized = output
    .normalize('NFKC')
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u115F\u1160\u200B-\u200F\u202A-\u202E\u2060-\u206F\u2028\u2029\u3164\uFFA0\uFEFF\uFFF9-\uFFFB]/g, '')
    .replace(/\r\n/g, '\n')
    .replace(/[ \t]+/g, ' ')
    .replace(/[ \t]*\n[ \t]*/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .replace(/\n\s*at\s+.*(?:\n|$)/g, '\n[STACK_TRACE_REMOVED]\n')
    .trim();

  // Mask sensitive values from environment variables (both validated and raw process.env)
  const secretKeyPattern = /PASS|KEY|SECRET|TOKEN|AUTH|CREDENTIAL|PRIVATE|SIG|URL|URI|DSN|CONNECTION|CERT|THUMBPRINT|ACCOUNT|SALT|SESSION|COOKIE|ACCESS|PROVIDER|MNEMONIC|LICENSE|PASSPHRASE/i;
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
            .replace(/\r\n/g, '\n')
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
    if (jsonEscaped.length > 5) {
      allVariants.add(jsonEscaped);

      // Mask double-escaped versions (for re-serialized or transport logs)
      const doubleEscaped = jsonEscaped.replace(/\\/g, '\\\\');
      if (doubleEscaped.length > 5) {
        allVariants.add(doubleEscaped);
      }

      // Explicitly mask escaped common control characters to ensure coverage in logs
      const furtherEscaped = jsonEscaped
        .replace(/\n/g, '\\n')
        .replace(/\r/g, '\\r')
        .replace(/\t/g, '\\t');
      if (furtherEscaped !== jsonEscaped && furtherEscaped.length > 5) {
        allVariants.add(furtherEscaped);
        const doubleFurtherEscaped = furtherEscaped.replace(/\\/g, '\\\\');
        if (doubleFurtherEscaped.length > 5) {
          allVariants.add(doubleFurtherEscaped);
        }
      }
    }

    // Mask URL-encoded versions
    const urlEncoded = encodeURIComponent(value);
    if (urlEncoded.length > 5) allVariants.add(urlEncoded);

    // Mask Base64-encoded versions (Standard and URL-safe)
    const b64 = Buffer.from(value).toString('base64');
    if (b64.length > 5) {
      allVariants.add(b64);
      // Unpadded variant
      const unpadded = b64.replace(/=+$/, '');
      allVariants.add(unpadded);

      // Generate non-canonical variants for unpadded Base64 (modified padding bits)
      // Base64 groups 3 bytes into 4 chars. If (length * 6) % 8 != 0, there are padding bits.
      // For unpadded Base64 with 2 padding bits (e.g. 1 byte -> 2 chars), 4 variants exist.
      // For unpadded Base64 with 4 padding bits (e.g. 2 bytes -> 3 chars), 16 variants exist.
      // We only care about variants that Node.js decodes to the same buffer.
      const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
      const lastChar = unpadded[unpadded.length - 1];
      const lastCharIdx = alphabet.indexOf(lastChar);
      if (lastCharIdx !== -1) {
        const remainingBits = (value.length * 8) % 6;
        if (remainingBits !== 0) {
          const paddingBits = 6 - remainingBits;
          const numVariants = Math.pow(2, paddingBits);
          const baseIdx = lastCharIdx & (0x3F << paddingBits);
          for (let i = 0; i < numVariants; i++) {
            const variantChar = alphabet[baseIdx | i];
            allVariants.add(unpadded.slice(0, -1) + variantChar);
          }
        }
      }

      // URL-safe variants
      const b64Url = b64.replace(/\+/g, '-').replace(/\//g, '_');
      allVariants.add(b64Url);
      const unpaddedUrl = b64Url.replace(/=+$/, '');
      allVariants.add(unpaddedUrl);

      // Non-canonical URL-safe variants
      const urlAlphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
      const lastCharUrl = unpaddedUrl[unpaddedUrl.length - 1];
      const lastCharIdxUrl = urlAlphabet.indexOf(lastCharUrl);
      if (lastCharIdxUrl !== -1) {
        const remainingBits = (value.length * 8) % 6;
        if (remainingBits !== 0) {
          const paddingBits = 6 - remainingBits;
          const numVariants = Math.pow(2, paddingBits);
          const baseIdx = lastCharIdxUrl & (0x3F << paddingBits);
          for (let i = 0; i < numVariants; i++) {
            const variantChar = urlAlphabet[baseIdx | i];
            allVariants.add(unpaddedUrl.slice(0, -1) + variantChar);
          }
        }
      }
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
