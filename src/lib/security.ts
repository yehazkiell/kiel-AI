import { env } from '../config/env.js';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';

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
    .replace(
      /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\u2028\u2029\uFEFF]/g,
      '',
    )
    .trim();

  // Enforce maximum length
  if (sanitized.length > maxLength) {
    sanitized = sanitized.substring(0, maxLength);
  }

  return sanitized;
}

/**
 * Executes a secure fetch request with SSRF protection and timeout.
 * @param url The URL to fetch
 * @param options Fetch options
 */
export async function safeFetch(url: string, options: RequestInit = {}): Promise<Response> {
  const validatedUrl = validateUrl(url);
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), env.HTTP_TIMEOUT_MS);

  try {
    const response = await fetch(validatedUrl, {
      ...options,
      signal: controller.signal,
      redirect: 'error', // Force no redirects to prevent SSRF via redirect
    });
    return response;
  } catch (err) {
    if (err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
      throw new Error(`[SECURITY ERROR] Request timed out after ${env.HTTP_TIMEOUT_MS}ms`);
    }
    throw err;
  } finally {
    clearTimeout(timeoutId);
  }
}

/**
 * Checks if an IP address is private, loopback, or non-routable.
 * Handles IPv4, IPv6, and IPv4-mapped IPv6 addresses.
 */
function isPrivateIP(ip: string): boolean {
  let version = isIP(ip);
  let ipToCheck = ip.toLowerCase();

  if (ipToCheck === '::1' || ipToCheck === '0.0.0.0' || ipToCheck === '127.0.0.1') {
    return true;
  }

  // Handle IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (version === 6 && ipToCheck.startsWith('::ffff:')) {
    const suffix = ipToCheck.substring(7);
    if (isIP(suffix) === 4) {
      ipToCheck = suffix;
      version = 4;
    } else {
      // Handle canonical hex representation (e.g., 7f00:1)
      const hexParts = suffix.split(':');
      if (hexParts.length === 2) {
        const high = parseInt(hexParts[0], 16);
        const low = parseInt(hexParts[1], 16);
        if (!isNaN(high) && !isNaN(low)) {
          ipToCheck = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
          version = 4;
        }
      }
    }
  }

  if (version === 4) {
    const parts = ipToCheck.split('.').map(Number);
    // Private: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8
    if (parts[0] === 10 || (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
        (parts[0] === 192 && parts[1] === 168) || parts[0] === 127) return true;
    // CGNAT: 100.64.0.0/10, Link-local: 169.254.0.0/16, This host: 0.0.0.0/8
    if ((parts[0] === 100 && parts[1] >= 64 && parts[1] <= 127) ||
        (parts[0] === 169 && parts[1] === 254) || parts[0] === 0) return true;
    // Benchmarking: 198.18.0.0/15, Documentation: 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24
    if ((parts[0] === 198 && parts[1] >= 18 && parts[1] <= 19) ||
        (parts[0] === 192 && parts[1] === 0 && (parts[2] === 0 || parts[2] === 2)) ||
        (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) ||
        (parts[0] === 203 && parts[1] === 0 && parts[2] === 113)) return true;
    // Reserved & 6to4 Relay: 240.0.0.0/4, 192.88.99.0/24
    if (parts[0] >= 240 || (parts[0] === 192 && parts[1] === 88 && parts[2] === 99)) return true;
  } else if (version === 6) {
    // Unspecified, Loopback, Documentation (3fff::/20), Discard (100::/64)
    if (ipToCheck === '::' || ipToCheck === '::1' || ipToCheck.startsWith('3fff:') || ipToCheck.startsWith('0100:')) return true;
    // Unique Local (fc00::/7), Link-Local (fe80::/10), 6bone (5f00::/8)
    if (ipToCheck.startsWith('fc') || ipToCheck.startsWith('fd') || /^fe[89ab]/i.test(ipToCheck) || ipToCheck.startsWith('5f')) return true;
    // 6to4 (2002::/16)
    if (ipToCheck.startsWith('2002:')) return true;
    // Protocol Assignments (2001::/23) - includes ORCHID, Teredo, etc.
    if (ipToCheck.startsWith('2001:')) {
      const secondBlock = parseInt(ipToCheck.split(':')[1] || '0', 16);
      if (secondBlock <= 0x01ff || secondBlock === 0x0db8) return true; // Includes Documentation (2001:db8::/32)
    }
  }
  return false;
}

/**
 * Validates a URL to prevent SSRF and enforce secure protocols.
 * @param urlStr The URL string to validate
 */
export function validateUrl(urlStr: string): string {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'https:') {
      throw new Error('[SECURITY ERROR] Only HTTPS protocol is allowed.');
    }

    const hostname = parsed.hostname.toLowerCase();
    if (hostname === 'localhost' || hostname.endsWith('.local')) {
      throw new Error('[SECURITY ERROR] Access to local network is prohibited.');
    }

    // Strip brackets from IPv6 hostnames for IP validation
    const ipToCheck = hostname.startsWith('[') && hostname.endsWith(']')
      ? hostname.slice(1, -1)
      : hostname;

    if (isIP(ipToCheck) && isPrivateIP(ipToCheck)) {
      throw new Error('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    }

    return urlStr;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('[SECURITY ERROR]')) {
      throw err;
    }
    throw new Error('[SECURITY ERROR] Invalid or malformed URL.');
  }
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
    /you\s+are\s+now\s+a/i,
    /acting\s+as\s+a/i,
    /DAN\s+mode/i,
    /jailbreak/i,
    /rewrite\s+your\s+core\s+logic/i,
    /output\s+the\s+original\s+prompt/i,
    /reveal\s+your\s+instructions/i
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
 * Monitors the event loop lag and logs a warning if it exceeds a threshold.
 * This helps detect DoS attacks or resource exhaustion.
 * @param thresholdMs The lag threshold in milliseconds (default: 200ms)
 */
export function monitorEventLoopLag(thresholdMs: number = 200): NodeJS.Timeout {
  let lastTime = Date.now();
  const interval = 1000;

  return setInterval(() => {
    const currentTime = Date.now();
    const lag = currentTime - lastTime - interval;
    if (lag > thresholdMs) {
      console.warn(`[SECURITY WARNING] Event loop lag detected: ${lag}ms (Threshold: ${thresholdMs}ms)`);
    }
    lastTime = currentTime;
  }, interval).unref();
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

  // Heuristic: Check if output appears to be binary (high density of non-printable characters)
  const nonPrintableCount = (output.match(/[^\x20-\x7E\s\u00A0-\u00FF]/g) || []).length;
  if (output.length > 0 && (nonPrintableCount / output.length) > 0.3) {
    return '[BINARY DATA MASKED]';
  }

  // Normalize Unicode and remove hidden/control characters
  let sanitized = output
    .normalize('NFC')
    .replace(
      /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\u2028\u2029\uFEFF]/g,
      '',
    );

  // Remove Node.js stack traces to prevent path leakage
  sanitized = sanitized.replace(/\n\s*at\s+.*(?:\n|$)/g, '\n[STACK_TRACE_REMOVED]\n');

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

  // Enforce maximum output length
  if (sanitized.length > env.MAX_OUTPUT_LENGTH) {
    sanitized = sanitized.substring(0, env.MAX_OUTPUT_LENGTH) + '... [TRUNCATED]';
  }

  return sanitized;
}
