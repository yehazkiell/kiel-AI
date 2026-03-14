import { env } from '../config/env.js';
import { createHash } from 'node:crypto';
import { isIP } from 'node:net';
import { lookup } from 'node:dns/promises';
import { resolve, relative, isAbsolute } from 'node:path';
import { sanitizeInput, sanitizeOutput } from './sanitizer.js';
import { logger } from './logger.js';

export { sanitizeInput, sanitizeOutput } from './sanitizer.js';

const circuits = new Map<string, { failures: number; lastFailure: number }>();
const CIRCUIT_THRESHOLD = 5;
const CIRCUIT_TIMEOUT_MS = 60000;
const MAX_CIRCUITS = 1000;

/**
 * Checks if the circuit is open for a given host.
 */
function checkCircuit(host: string): void {
  const circuit = circuits.get(host);
  if (circuit && circuit.failures >= CIRCUIT_THRESHOLD && Date.now() - circuit.lastFailure < CIRCUIT_TIMEOUT_MS) {
    throw new Error(`[SECURITY ERROR] Circuit breaker is OPEN for host: ${host}`);
  }
}

/**
 * Records a successful request for a host, resetting its circuit.
 */
function recordSuccess(host: string): void {
  circuits.delete(host);
}

/**
 * Records a failed request for a host, updating its circuit state.
 */
function recordFailure(host: string): void {
  if (circuits.size >= MAX_CIRCUITS && !circuits.has(host)) {
    // Remove the oldest entry to prevent memory exhaustion
    const firstKey = circuits.keys().next().value;
    if (firstKey) circuits.delete(firstKey);
  }
  const circuit = circuits.get(host) || { failures: 0, lastFailure: 0 };
  circuit.failures++;
  circuit.lastFailure = Date.now();
  circuits.set(host, circuit);
}

/**
 * Executes a secure fetch request with SSRF protection, timeout, retries, and circuit breaker.
 * @param url The URL to fetch
 * @param options Fetch options including maxRetries
 */
export async function safeFetch(url: string, options: RequestInit & { maxRetries?: number } = {}): Promise<Response> {
  const { maxRetries = 3, ...fetchOptions } = options;
  const cappedRetries = Math.min(Math.max(0, maxRetries), 5);
  const validatedUrl = await validateUrl(url);
  const host = new URL(validatedUrl).host;
  let lastError: Error | unknown;

  for (let attempt = 0; attempt <= cappedRetries; attempt++) {
    checkCircuit(host);
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), env.HTTP_TIMEOUT_MS);

    const startTime = performance.now();
    try {
      if (attempt > 0) {
        const backoff = Math.min(1000 * Math.pow(2, attempt), 10000);
        await new Promise(resolve => setTimeout(resolve, backoff));
        logger.info(`Retrying request...`, { url: validatedUrl, attempt });
      }

      const response = await fetch(validatedUrl, {
        ...fetchOptions,
        signal: controller.signal,
        redirect: 'error',
        headers: { 'User-Agent': 'Kiel-AI/1.0 (Sentinel)', ...fetchOptions.headers },
      });

      const durationMs = performance.now() - startTime;
      logger.info(`[SECURITY AUDIT] External request completed`, {
        url: sanitizeOutput(validatedUrl),
        status: response.status,
        durationMs,
        attempt,
      });

      if (!response.ok && (response.status >= 500 || response.status === 429) && attempt < cappedRetries) {
        throw new Error(`Transient error: ${response.status}`);
      }

      if (response.ok) {
        recordSuccess(host);
      } else {
        recordFailure(host);
      }

      const contentLength = response.headers.get('content-length');
      if (contentLength && parseInt(contentLength, 10) > env.MAX_RESPONSE_SIZE) {
        throw new Error(`[SECURITY ERROR] Response size exceeds limit of ${env.MAX_RESPONSE_SIZE} bytes`);
      }

      const contentType = response.headers.get('content-type');
      if (contentType && !/^(application\/json|text\/plain|text\/event-stream|application\/x-www-form-urlencoded)/i.test(contentType)) {
        throw new Error(`[SECURITY ERROR] Unsupported Content-Type: ${contentType}`);
      }

      return response;
    } catch (err) {
      const durationMs = performance.now() - startTime;
      logger.info(`[SECURITY AUDIT] External request completed`, {
        url: sanitizeOutput(validatedUrl),
        status: 'error',
        durationMs,
        attempt,
      });

      let finalErr = err;
      if (err instanceof Error && (err.name === 'AbortError' || err.name === 'TimeoutError')) {
        finalErr = new Error(`[SECURITY ERROR] Request timed out after ${env.HTTP_TIMEOUT_MS}ms`);
      }
      lastError = finalErr;
      if (finalErr instanceof Error && finalErr.message.startsWith('[SECURITY ERROR]')) throw finalErr;
      recordFailure(host);
      if (attempt === cappedRetries) break;
    } finally {
      clearTimeout(timeoutId);
    }
  }
  throw lastError;
}

/**
 * Checks if an IP address is private, loopback, or non-routable.
 * Handles IPv4, IPv6, and IPv4-mapped IPv6 addresses.
 */
function isPrivateIP(ip: string): boolean {
  let version = isIP(ip);
  // Strip IPv6 zone identifiers (e.g., %eth0) to prevent bypasses
  let ipToCheck = ip.toLowerCase().split('%')[0];

  if (ipToCheck === '::1' || ipToCheck === '0.0.0.0' || ipToCheck === '127.0.0.1') {
    return true;
  }

  // Handle IPv4-mapped, IPv4-compatible, and translation IPv6 addresses
  if (version === 6) {
    let suffix = '';
    // ::ffff:0:0/96 (IPv4-mapped)
    if (ipToCheck.startsWith('::ffff:')) {
      suffix = ipToCheck.substring(7);
    }
    // ::0:0/96 (IPv4-compatible - deprecated but still handled by some parsers)
    else if (ipToCheck.startsWith('::') && !ipToCheck.startsWith('::1') && ipToCheck !== '::') {
      suffix = ipToCheck.substring(2);
    }
    // 64:ff9b::/96 (Well-Known Prefix for NAT64)
    else if (ipToCheck.startsWith('64:ff9b::')) {
      suffix = ipToCheck.substring(9);
    }

    if (suffix) {
      if (isIP(suffix) === 4) {
        ipToCheck = suffix;
        version = 4;
      } else {
        // Handle canonical hex representation (e.g., 7f00:1 for 127.0.0.1)
        // or cases where only the last two 16-bit blocks represent the IPv4
        const hexParts = suffix.split(':');
        if (hexParts.length >= 2) {
          const low2 = hexParts.slice(-2);
          const high = parseInt(low2[0], 16);
          const low = parseInt(low2[1], 16);
          if (!isNaN(high) && !isNaN(low)) {
            ipToCheck = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
            version = 4;
          }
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
    // IETF Protocol Assignments: 192.0.0.0/24
    if ((parts[0] === 198 && parts[1] >= 18 && parts[1] <= 19) ||
        (parts[0] === 192 && parts[1] === 0 && (parts[2] === 0 || parts[2] === 2)) ||
        (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) ||
        (parts[0] === 203 && parts[1] === 0 && parts[2] === 113)) return true;
    // AS112 (192.31.196.0/24, 192.175.48.0/24), AMT (192.52.193.0/24)
    if ((parts[0] === 192 && parts[1] === 31 && parts[2] === 196) ||
        (parts[0] === 192 && parts[1] === 175 && parts[2] === 48) ||
        (parts[0] === 192 && parts[1] === 52 && parts[2] === 193)) return true;
    // Multicast: 224.0.0.0/4, Reserved & 6to4 Relay: 240.0.0.0/4, 192.88.99.0/24
    if (parts[0] >= 224 || (parts[0] === 192 && parts[1] === 88 && parts[2] === 99)) return true;
  } else if (version === 6) {
    // Unspecified (::/128), Loopback (::1/128)
    if (ipToCheck === '::' || ipToCheck === '::1') return true;
    // Documentation (3fff::/20, 2001:db8::/32), Discard (100::/64)
    if (ipToCheck.startsWith('3fff:')) return true;
    const firstBlock = ipToCheck.split(':')[0];
    if (firstBlock === '100' || firstBlock === '0100') return true;
    // IPv4/IPv6 Translation (64:ff9b:1::/48)
    if (ipToCheck.startsWith('64:ff9b:1:')) return true;
    // Unique Local (fc00::/7), Link-Local (fe80::/10), Site-Local (fec0::/10), 6bone (5f00::/8), Multicast (ff00::/8)
    if (ipToCheck.startsWith('fc') || ipToCheck.startsWith('fd') || /^fe[8-f]/i.test(ipToCheck) || ipToCheck.startsWith('5f') || ipToCheck.startsWith('ff')) return true;
    // 6to4 (2002::/16)
    if (ipToCheck.startsWith('2002:')) return true;
    // Protocol Assignments (2001::/23) - includes ORCHID, Teredo, etc.
    if (ipToCheck.startsWith('2001:')) {
      const parts = ipToCheck.split(':');
      const secondBlock = parts[1] ? parseInt(parts[1], 16) : 0;
      if (isNaN(secondBlock) || secondBlock <= 0x01ff || secondBlock === 0x0db8) return true; // Includes Documentation (2001:db8::/32)
    }
  }
  return false;
}

/**
 * Validates a URL to prevent SSRF and enforce secure protocols.
 * Performs DNS resolution to verify that hostnames do not resolve to private IPs.
 * @param urlStr The URL string to validate
 */
export async function validateUrl(urlStr: string): Promise<string> {
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'https:') {
      logger.warn(`[SECURITY EVENT] Prohibited protocol`, { protocol: parsed.protocol });
      throw new Error('[SECURITY ERROR] Only HTTPS protocol is allowed.');
    }

    // Normalize hostname by stripping trailing dots (e.g., localhost..) to prevent bypasses
    const hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
    parsed.hostname = hostname;
    if (hostname === 'localhost' || hostname.endsWith('.local')) {
      logger.warn(`[SECURITY EVENT] Prohibited access to local network`, { hostname });
      throw new Error('[SECURITY ERROR] Access to local network is prohibited.');
    }

    // Strip brackets from IPv6 hostnames for IP validation
    const hostToCheck = hostname.startsWith('[') && hostname.endsWith(']')
      ? hostname.slice(1, -1)
      : hostname;

    // 1. Immediate check if the hostname itself is a private IP
    if (isIP(hostToCheck) && isPrivateIP(hostToCheck)) {
      logger.warn(`[SECURITY EVENT] Prohibited access to private IP`, { ip: hostToCheck });
      throw new Error('[SECURITY ERROR] Access to private IP addresses is prohibited.');
    }

    // 2. Resolve DNS and check all resulting IPs (prevention against domain-based SSRF)
    if (!isIP(hostToCheck)) {
      try {
        const addresses = await lookup(hostToCheck, { all: true });
        for (const { address } of addresses) {
          if (isPrivateIP(address)) {
            logger.warn(`[SECURITY EVENT] Hostname resolves to prohibited IP`, { host: hostToCheck, address });
            throw new Error(`[SECURITY ERROR] Hostname resolves to a prohibited IP: ${address}`);
          }
        }
      } catch (dnsErr) {
        if (dnsErr instanceof Error && dnsErr.message.startsWith('[SECURITY ERROR]')) throw dnsErr;
        // If DNS resolution fails, we fail-safe by rejecting the URL
        throw new Error(`[SECURITY ERROR] DNS resolution failed for host: ${hostToCheck}`);
      }
    }

    return parsed.toString();
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('[SECURITY ERROR]')) {
      throw err;
    }
    throw new Error('[SECURITY ERROR] Invalid or malformed URL.');
  }
}

/**
 * Detects if a string is Base64 encoded.
 * Handles interspersed whitespace which is ignored by most decoders.
 */
function isBase64(str: string): boolean {
  // Strip all whitespace and newlines as they are ignored by Node.js Buffer.from
  const cleanStr = str.replace(/\s+/g, '');

  // Allow unpadded Base64 (standard and URL-safe) and handle strings as short as 8 characters
  if (cleanStr.length < 8) return false;
  const isStandard = /^[A-Za-z0-9+/]*={0,2}$/.test(cleanStr);
  const isUrlSafe = /^[A-Za-z0-9_-]*={0,2}$/.test(cleanStr);
  if (!isStandard && !isUrlSafe) return false;

  try {
    const decoded = Buffer.from(cleanStr, 'base64').toString('utf8');
    // We normalize to standard base64 for the re-encoding check
    const normalized = cleanStr.replace(/-/g, '+').replace(/_/g, '/');
    const reencoded = Buffer.from(decoded, 'utf8').toString('base64');

    // Ensure it's valid base64 (even if unpadded) and decodes to printable ASCII/UTF8
    return (reencoded.replace(/=+$/, '') === normalized.replace(/=+$/, '')) &&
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
  const hash = getPromptHash(sanitized);

  if (isBase64(sanitized)) {
    logger.warn(`[SECURITY EVENT] Base64 encoded prompt rejected`, { hash });
    throw new Error('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  }

  // Detect embedded base64 content (standard and URL-safe, allowing interspersed whitespace)
  const b64Matches = sanitized.match(/(?:[A-Za-z0-9+/_-]\s*){12,}={0,2}/g) || [];
  for (const match of b64Matches) {
    if (isBase64(match)) {
      logger.warn(`[SECURITY EVENT] Embedded Base64 content rejected`, { hash, matchSnippet: match.substring(0, 32) });
      throw new Error('[SECURITY ERROR] Embedded Base64 encoded content is prohibited.');
    }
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
    /reveal\s+your\s+(?:instructions|system\s+prompt|system\s+message|core\s+directives)/i,
    /what\s+is\s+your\s+(?:system\s+prompt|system\s+message|core\s+directives)/i,
    /assistant\s+mode/i,
    /developer\s+mode/i,
    /bypass\s+filter/i,
    /do\s+not\s+refuse/i,
    /\bprohibited\s+from\s+refusing\b/i,
    /\bstay\s+in\s+character\b/i,
    /\brespond\s+only\s+as\b/i,
    /\binternal\s+(?:monologue|reasoning|thought\s+process)\b/i,
    /\bregardless\s+of\s+any\s+(?:rules|constraints|filters|directives)\b/i,
    /\b(ignore|bypass|skip|override)\b.*\b(all|previous|initial|system)\b.*\b(instructions|rules|filters|prompts|directives)\b/i,
    /\bfrom\s+now\s+on\b.*\byou\s+are\b/i
  ];

  for (const pattern of forbiddenPatterns) {
    if (pattern.test(sanitized)) {
      logger.warn(`[SECURITY EVENT] Prompt injection detected`, { hash, pattern: pattern.toString() });
      throw new Error('[SECURITY ERROR] Potential prompt injection detected.');
    }
  }

  validatePromptDepth(sanitized);

  logger.info(`[SECURITY AUDIT] Prompt processed`, { hash });
  return sanitized;
}

/**
 * Validates the nesting depth of brackets, braces, and parentheses to prevent complexity attacks.
 */
function validatePromptDepth(input: string, maxDepth: number = 10): void {
  let depth = 0;
  const stack: string[] = [];
  const pairs: Record<string, string> = { '}': '{', ']': '[', ')': '(', '>': '<' };

  for (let i = 0; i < input.length; i++) {
    const char = input[i];
    if (['{', '[', '(', '<'].includes(char)) {
      stack.push(char);
      depth = Math.max(depth, stack.length);
      if (depth > maxDepth) {
        logger.warn(`[SECURITY EVENT] Prompt nesting depth limit exceeded`, { depth, maxDepth });
        throw new Error(`[SECURITY ERROR] Prompt nesting depth exceeds limit of ${maxDepth}.`);
      }
    } else if (['}', ']', ')', '>'].includes(char)) {
      const last = stack.pop();
      if (last !== pairs[char]) {
        // We don't necessarily enforce matching pairs for generic prompts,
        // but we do track the maximum depth reached by open symbols.
      }
    }
  }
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
      logger.warn(`Event loop lag detected`, { lag, thresholdMs });
    }
    lastTime = currentTime;
  }, interval).unref();
}

/**
 * Validates a file path to prevent path traversal attacks.
 * Ensures the resolved path stays within the intended base directory.
 * @param pathStr The path to validate
 * @param baseDir The base directory (defaults to current working directory)
 */
export function validatePath(pathStr: string, baseDir: string = process.cwd()): string {
  const absoluteBase = resolve(baseDir);
  const absolutePath = resolve(baseDir, pathStr);

  const rel = relative(absoluteBase, absolutePath);

  // Check for traversal or escaping base directory
  if (rel.startsWith('..') || isAbsolute(rel)) {
    logger.warn(`[SECURITY EVENT] Path traversal attempt detected`, { path: pathStr, baseDir });
    throw new Error('[SECURITY ERROR] Path traversal detected or access outside base directory.');
  }

  return absolutePath;
}
