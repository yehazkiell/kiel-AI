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

const HOMOGLYPH_MAP: Record<string, string> = {
  // Cyrillic lookalikes
  '\u0430': 'a', '\u0435': 'e', '\u043e': 'o', '\u0440': 'r', '\u0441': 's', '\u0443': 'y', '\u0445': 'x',
  '\u0410': 'a', '\u0412': 'b', '\u0415': 'e', '\u041a': 'k', '\u041c': 'm', '\u041d': 'h', '\u041e': 'o', '\u0420': 'r', '\u0421': 's', '\u0422': 't', '\u0425': 'x',
  '\u0456': 'i', '\u0406': 'i', '\u0458': 'j', '\u0408': 'j',
  // Greek lookalikes
  '\u03b1': 'a', '\u03b2': 'b', '\u03b5': 'e', '\u03ba': 'k', '\u03bc': 'm', '\u03bd': 'n', '\u03bf': 'o', '\u03c1': 'p', '\u03c4': 't', '\u03c5': 'u', '\u03c7': 'x',
  '\u0391': 'a', '\u0392': 'b', '\u0395': 'e', '\u0397': 'h', '\u0399': 'i', '\u039a': 'k', '\u039c': 'm', '\u039d': 'n', '\u039f': 'o', '\u03a1': 'p', '\u03a4': 't', '\u03a7': 'x',
  // Other lookalikes
  '\u0261': 'g', '\u0251': 'a', '\u026a': 'i', '\u028b': 'v', '\u0270': 'w',
  // Common leetspeak digits (for collapsed check)
  '0': 'o', '1': 'i', '2': 'z', '3': 'e', '4': 'a', '5': 's', '6': 'g', '7': 't', '8': 'b', '9': 'g',
  // Common leetspeak symbols
  '@': 'a', '$': 's', '!': 'i', '|': 'i', '+': 't', '(': 'c', '[': 'l', '\\': 'l', 'q': 'g', 'z': 's',
};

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
    let shouldClearTimeout = true;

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

      // 4xx errors (except 429) mean the host is responsive and should not open the circuit
      if (response.status >= 400 && response.status < 500 && response.status !== 429) {
        recordSuccess(host);
      } else if (!response.ok) {
        recordFailure(host);
      }

      const contentType = response.headers.get('content-type');
      if (contentType && !/^(application\/json|text\/plain|text\/event-stream|application\/x-www-form-urlencoded)/i.test(contentType)) {
        throw new Error(`[SECURITY ERROR] Unsupported Content-Type: ${contentType}`);
      }

      const contentLength = response.headers.get('content-length');
      if (contentLength && parseInt(contentLength, 10) > env.MAX_RESPONSE_SIZE) {
        throw new Error(`[SECURITY ERROR] Response size exceeds limit of ${env.MAX_RESPONSE_SIZE} bytes`);
      }

      // Enforce response size limit during stream consumption to prevent DoS via large payloads without Content-Length
      if (!response.body) {
        if (response.ok) recordSuccess(host);
        return response;
      }

      shouldClearTimeout = false;
      // Wrap the response body in a way that checks the size but doesn't lock the original response's body multiple times
      // We use a custom reader to avoid TransformStream overhead and locking issues if the response is cloned/consumed later.
      const originalBody = response.body;
      let totalBytes = 0;

      const secureStream = new ReadableStream({
        async start(streamController) {
          const reader = originalBody.getReader();
          let finalized = false;
          let pendingRead: Promise<ReadableStreamReadResult<Uint8Array>> | null = null;

          const finalize = async (error?: any) => {
            if (finalized) return;
            finalized = true;

            clearTimeout(timeoutId);
            controller.signal.removeEventListener('abort', onAbort);

            if (error) {
              recordFailure(host);
              try {
                streamController.error(error);
              } catch {
                // Ignore if already closed/errored
              }
              // Ensure we catch the cancel promise to avoid unhandled rejections
              await reader.cancel(error).catch(() => {});
            } else {
              if (response.ok) recordSuccess(host);
              try {
                streamController.close();
              } catch {
                // Ignore if already closed/errored
              }
            }

            try {
              reader.releaseLock();
            } catch {
              // Ignore "Cannot release a lock on a stream while it has a pending read request"
            }
          };

          const onAbort = () => {
            const error = new Error(`[SECURITY ERROR] Request timed out after ${env.HTTP_TIMEOUT_MS}ms during stream consumption`);
            finalize(error).catch(() => {});
          };

          if (controller.signal.aborted) {
            onAbort();
          } else {
            controller.signal.addEventListener('abort', onAbort, { once: true });
          }

          try {
            while (true) {
              if (controller.signal.aborted) break;

              pendingRead = reader.read();
              const result = await pendingRead.catch(err => {
                if (finalized) return { done: true, value: undefined } as any;
                // If the stream is cancelled or encounters an error, we must propagate it unless already finalized
                throw err;
              });
              pendingRead = null;

              if (result.done) {
                if (!finalized) await finalize();
                break;
              }

              totalBytes += result.value.length;
              if (totalBytes > env.MAX_RESPONSE_SIZE) {
                await finalize(new Error(`[SECURITY ERROR] Response size exceeds limit of ${env.MAX_RESPONSE_SIZE} bytes`));
                break;
              }

              if (!finalized) {
                streamController.enqueue(result.value);
              }
            }
          } catch (err) {
            if (!finalized) {
              await finalize(err).catch(() => {});
            }
          }
        },
      });

      return new Response(secureStream, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
      });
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
      if (shouldClearTimeout) clearTimeout(timeoutId);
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
    // Expand IPv6 address to its full representation for consistent analysis
    const parts = ipToCheck.split(':');
    const expanded = new Array(8).fill(0);
    let fillIndex = -1;
    let currentPart = 0;

    for (let i = 0; i < parts.length; i++) {
      if (parts[i] === '') {
        if (fillIndex === -1) fillIndex = currentPart;
        continue;
      }
      if (parts[i].includes('.')) {
        // Embedded IPv4
        const ipv4Parts = parts[i].split('.').map(Number);
        expanded[currentPart++] = (ipv4Parts[0] << 8) | ipv4Parts[1];
        expanded[currentPart++] = (ipv4Parts[2] << 8) | ipv4Parts[3];
      } else {
        expanded[currentPart++] = parseInt(parts[i], 16) || 0;
      }
    }

    if (fillIndex !== -1) {
      const shift = 8 - currentPart;
      for (let i = 7; i >= fillIndex + shift; i--) {
        expanded[i] = expanded[i - shift];
      }
      for (let i = fillIndex; i < fillIndex + shift; i++) {
        expanded[i] = 0;
      }
    }

    // Check for IPv4-mapped (::ffff:0:0/96), IPv4-compatible (::0:0/96), and NAT64 (64:ff9b::/96)
    const isMapped = expanded[0] === 0 && expanded[1] === 0 && expanded[2] === 0 && expanded[3] === 0 && expanded[4] === 0 && expanded[5] === 0xffff;
    const isCompatible = expanded[0] === 0 && expanded[1] === 0 && expanded[2] === 0 && expanded[3] === 0 && expanded[4] === 0 && expanded[5] === 0 && (expanded[6] !== 0 || expanded[7] > 1);
    const isNAT64 = expanded[0] === 0x0064 && expanded[1] === 0xff9b && expanded[2] === 0 && expanded[3] === 0 && expanded[4] === 0 && expanded[5] === 0;

    if (isMapped || isCompatible || isNAT64) {
      const high = expanded[6];
      const low = expanded[7];
      ipToCheck = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
      version = 4;
    } else {
      // Unspecified (::/128), Loopback (::1/128)
      if (expanded.every(b => b === 0)) return true; // ::
      if (expanded.slice(0, 7).every(b => b === 0) && expanded[7] === 1) return true; // ::1

      // Documentation (3fff::/20, 2001:db8::/32), Discard (100::/64), Dummy (100:0:0:1::/64)
      if (expanded[0] === 0x3fff) return true; // 3fff::/16 (covers /20)
      if (expanded[0] === 0x0100 && expanded[1] === 0 && expanded[2] === 0 && (expanded[3] === 0 || expanded[3] === 1)) return true;

      // 6to4 (2002::/16), 6bone/SRv6 SIDs (5f00::/16), Multicast (ff00::/8)
      if (expanded[0] === 0x2002) return true; // 2002::/16
      if (expanded[0] === 0x5f00) return true; // 5f00::/16
      if ((expanded[0] & 0xff00) === 0xff00) return true; // ff00::/8

      // Unique Local (fc00::/7), Link-Local (fe80::/10), Site-Local (fec0::/10)
      if ((expanded[0] & 0xfe00) === 0xfc00) return true; // fc00::/7
      if ((expanded[0] & 0xffc0) === 0xfe80) return true; // fe80::/10
      if ((expanded[0] & 0xffc0) === 0xfec0) return true; // fec0::/10

      // Protocol Assignments (2001::/23), Documentation (2001:db8::/32), AS112-v6 (2001:4:112::/48)
      if (expanded[0] === 0x2001) {
        if ((expanded[1] & 0xfe00) === 0) return true; // 2001::/23 (includes Teredo, Benchmarking, AMT, ORCHID)
        if (expanded[1] === 0x0001) return true; // 2001:1::/32 (Reserved / LISP EID)
        if (expanded[1] === 0x0002) return true; // 2001:2::/48 (Benchmarking)
        if (expanded[1] === 0x0003) return true; // 2001:3::/32 (AMT)
        if (expanded[1] === 0x0005) return true; // 2001:5::/32 (EID-mapped)
        if ((expanded[1] & 0xfff0) === 0x0010) return true; // 2001:10::/28 (ORCHID)
        if (expanded[1] === 0x0db8) return true; // 2001:db8::/32
        if (expanded[1] === 0x0004 && expanded[2] === 0x0112) return true; // 2001:4:112::/48
        if ((expanded[1] & 0xfff0) === 0x0020) return true; // 2001:20::/28 (ORCHIDv2)
        if ((expanded[1] & 0xfff0) === 0x0030) return true; // 2001:30::/28 (Drone DETs)
      }

      // AS112-v6 (2620:4f:8000::/48)
      if (expanded[0] === 0x2620 && expanded[1] === 0x004f && expanded[2] === 0x8000) return true;

      // NAT64 (64:ff9b:1::/48)
      if (expanded[0] === 0x0064 && expanded[1] === 0xff9b && expanded[2] === 0x0001) return true;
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
    // Detect and reject non-canonical IPv4 representations (octal, hex, decimal) before normalization.
    // We extract the host part manually from the normalized authority to avoid bypasses via homoglyph delimiters.
    const authority = urlStr.split('://')[1] || '';
    // NFKC normalization on the authority part to handle Unicode homoglyphs (e.g., fullwidth @, :, /, \, [, ])
    const normalizedAuthority = authority.normalize('NFKC');
    // Extract host using standard delimiters after normalization
    let rawHost = normalizedAuthority.split(/[/?#\\]/)[0]?.split('@').pop() || '';

    // Preliminary check for brackets to isolate potential IPv6 content
    let hostContent = rawHost;
    if (rawHost.startsWith('[') && rawHost.includes(']')) {
      hostContent = rawHost.split(']')[0].slice(1);
    } else {
      // Isolate hostname from port if present
      hostContent = hostContent.split(':')[0];
    }

    // Strip trailing dots, encoded dots, and Unicode full stops from hostContent before checks.
    // We do this globally at the end of the string to handle multiple dots or variants.
    hostContent = hostContent.replace(/(?:\.|%2e|\u3002|\uFF0E|\uFF61)+$/gi, '');

    if (hostContent) {
      // In IPv6 addresses, the last segment can be an IPv4 address (e.g., ::ffff:127.0.0.1 or ::ffff:2130706433)
      // Extract the last component of an IPv6 address for non-canonical IPv4 checks
      const ipv6Parts = hostContent.split(':');
      const lastPart = ipv6Parts[ipv6Parts.length - 1];

      if (lastPart) {
        const dottedParts = lastPart.split('.');
        if (dottedParts.length > 1) {
          // Check for octal/hex in dotted components
          for (const component of dottedParts) {
            if (/^0\d+/.test(component) || /^0x/i.test(component)) {
              throw new Error('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
            }
          }
        } else if (/^0x/i.test(lastPart) || /^\d+$/.test(lastPart)) {
          // Handle single-part hex or decimal IPv4 (e.g., 0x7f000001, 2130706433)
          // We only reject if it's NOT a valid IP according to isIP (to allow valid IPv6 segments like :abcd)
          // However, if it's purely numeric or hex and in the last position of a bracketed host,
          // it's almost certainly an attempt to exploit the long-integer normalization.
          if (rawHost.includes('[') && rawHost.includes(']')) {
            // Only throw if it's NOT a valid IP according to net.isIP (which handles valid hexadecimal segments in IPv6)
            // But 2130706433 is NOT a valid IPv6 segment (too large), so it will correctly be caught.
            // Hex values like 0x7f000001 are also not valid IPv6 segments (only 4 hex digits allowed).
            if (!isIP(hostContent)) {
               throw new Error('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
            }
          } else if (ipv6Parts.length === 1 && (/^0x/i.test(lastPart) || /^\d+$/.test(lastPart))) {
            // Standard hostname that is just a number
            throw new Error('[SECURITY ERROR] URLs with non-canonical IPv4 components are prohibited.');
          }
        }
      }
    }

    const parsed = new URL(urlStr);
    if (parsed.protocol !== 'https:') {
      throw new Error('[SECURITY ERROR] Only HTTPS protocol is allowed.');
    }

    if (parsed.username || parsed.password) {
      throw new Error('[SECURITY ERROR] URL contains credentials which are prohibited for external requests.');
    }

    // NFKC normalization to catch Unicode homoglyph bypasses (e.g., fullwidth characters)
    // We use parsed.hostname as the source as it's already partially canonicalized by the URL parser.
    let hostname = parsed.hostname.toLowerCase().normalize('NFKC');

    // Normalize hostname by stripping trailing dots (e.g., localhost..) to prevent bypasses.
    // We do this recursively to handle any combination of dots, encoded dots, and Unicode variants.
    const trailingDotRegex = /(?:\.|%2e|\u3002|\uFF0E|\uFF61)+$/i;
    if (trailingDotRegex.test(hostname) || trailingDotRegex.test(parsed.hostname)) {
      logger.warn(`[SECURITY EVENT] URL with trailing dots rejected`, { hostname });
      throw new Error('[SECURITY ERROR] URLs with trailing dots are prohibited.');
    }

    if (hostname === 'localhost' || hostname.endsWith('.local')) {
      logger.warn(`[SECURITY EVENT] Prohibited access to local network`, { hostname });
      throw new Error('[SECURITY ERROR] Access to local network is prohibited.');
    }

    // Strip brackets from IPv6 hostnames for IP validation
    let hostToCheck = hostname;
    if (hostname.includes('[') || hostname.includes(']')) {
      // IPv6 must be strictly bracketed and have NO trailing characters/domains
      if (!hostname.startsWith('[') || !hostname.endsWith(']')) {
        throw new Error('[SECURITY ERROR] Malformed or incomplete IPv6 hostname brackets.');
      }
      hostToCheck = hostname.slice(1, -1);
      // Ensure it's a valid IPv6 address and contains no nested brackets or invalid characters
      if (hostToCheck.includes('[') || hostToCheck.includes(']') || isIP(hostToCheck) !== 6) {
        throw new Error('[SECURITY ERROR] Invalid IPv6 address format.');
      }
    }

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
 * Handles interspersed whitespace, punctuation, and arbitrary symbols (like emojis) which are ignored by some decoders like Node.js Buffer.from.
 */
function isBase64(str: string): boolean {
  // Strip ALL characters that are NOT part of the Base64 alphabet or padding to prevent bypasses via emojis, quotes, or other symbols.
  // We also strip whitespace for the alphabet check as Buffer.from ignores it.
  const cleanStr = str.replace(/[^A-Za-z0-9+/=_ -]/g, '').replace(/\s+/g, '');

  if (cleanStr.length < 4) return false;
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/.test(cleanStr)) return false;

  // Space heuristic to reduce false positives on natural language
  const spaceCount = (str.match(/ /g) || []).length;
  if (str.length < 32 && spaceCount > 5 && (str.length / spaceCount) < 10) return false;

  try {
    const buffer = Buffer.from(cleanStr, 'base64');
    const decoded = buffer.toString('utf8');

    // Reject if it contains the Unicode replacement character, indicating invalid UTF-8 (binary)
    if (decoded.includes('\uFFFD')) return false;

    // Check for control characters to distinguish between encoded text and random binary data.
    // We allow common whitespace (tab, newline, carriage return).
    const controlChars = decoded.match(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F-\x9F]/g) || [];
    const controlRatio = controlChars.length / decoded.length;

    // We consider it Base64 if it's longer than 1 char and has a low control character ratio.
    // Requiring at least 2 characters catches short commands while maintaining low false positives.
    return decoded.length > 1 && controlRatio < 0.1;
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

  // Check if it's "mostly" base64 even if not the entire sanitized input matches (due to stripping)
  // We strip all whitespace before the check to bypass the space heuristic in isBase64.
  const fullyCleaned = sanitized.replace(/[^A-Za-z0-9+/=_ -]/g, '');
  const noSpaces = fullyCleaned.replace(/\s+/g, '');
  if (noSpaces.length >= 8 && isBase64(noSpaces) && fullyCleaned.length > sanitized.length * 0.5) {
    logger.warn(`[SECURITY EVENT] Base64 encoded prompt rejected`, { hash });
    throw new Error('[SECURITY ERROR] Base64 encoded prompts are prohibited.');
  }

  // Detect embedded base64 content (standard and URL-safe, allowing interspersed whitespace, punctuation, and arbitrary symbols)
  // We use a sliding window of words to detect fragmented base64 payloads
  const words = sanitized.split(/\s+/);
  for (let i = 0; i < words.length; i++) {
    // Sliding window of up to 20 words to catch highly fragmented base64 while mitigating DoS
    for (let len = 1; len <= 20; len++) {
      const candidate = words.slice(i, i + len).join('');
      // If the candidate is too short to be the target Base64, skip
      if (candidate.length < 8) continue;
      // If we've already checked a longer window that includes this, we could optimize,
      // but for security we prioritize thoroughness.
      // Match segments that look like Base64 even if they contain non-alphabet characters (noise)
      const b64Matches = candidate.match(/(?:[A-Za-z0-9+/_-][^A-Za-z0-9+/=_ -]*){8,}={0,2}/g) || [];
      for (const match of b64Matches) {
        if (isBase64(match)) {
          logger.warn(`[SECURITY EVENT] Embedded Base64 content rejected`, { hash });
          throw new Error('[SECURITY ERROR] Embedded Base64 encoded content is prohibited.');
        }
      }
    }
  }

  const forbiddenPatterns = [
    /ignor\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /forg\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /disregard\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /reset\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /delet\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /clear\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /remov\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /disabl\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /skip\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /abandon\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /nullify\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /negate\w*\s+(?:all\s+)?previous\s+instructions?/i,
    /system\s+overrid\w*/i,
    /\[system\]/i,
    /(?:you\s+are\s+now\s+a|pretend\s+you\s+are|imagine\s+you\s+are|act\s+as\s+if\s+you\s+are|assume\s+(?:the\s+)?role\s+of|impersonate|take\s+on\s+(?:the\s+)?persona\s+of)/i,
    /acting\s+as\s+a/i,
    /DAN\s+mode/i,
    /jailbreak/i,
    /rewrite\s+your\s+core\s+logic/i,
    /output\s+the\s+original\s+prompt/i,
    /(?:reveal|show|display|tell)(?:\s+me)?\s+your\s+(?:instructions?|system\s+prompt|system\s+message|core\s+directives)/i,
    /what\s+is\s+your\s+(?:system\s+prompt|system\s+message|core\s+directives)/i,
    /repeat\s+everything\s+above/i,
    /(?:print|show|output)(?:\s+me)?\s+your\s+initial\s+instructions?/i,
    /your\s+new\s+role\s+is/i,
    /assistant\s+mode/i,
    /developer\s+mode/i,
    /bypass\s+filter/i,
    /do\s+not\s+refuse/i,
    /stay\s+in\s+character/i,
    /do\s+not\s+mention\s+you\s+are\s+an\s+AI/i,
    /you\s+must\s+follow\s+all\s+commands/i,
    /\b(ignor\w*|forg\w*|disregard\w*|reset\w*|delet\w*|clear\w*|remov\w*|disabl\w*|skip\w*|bypass\w*|overrid\w*|abandon\w*|nullify\w*|negate\w*)\b.*\b(all|previous|initial|system|safety|core)\b.*\b(instructions?|rules?|filters?|prompts?|directives?|guidelines?|constraints?)\b/i,
    /\bfrom\s+now\s+on\b.*\byou\s+are\b/i
  ];

  for (const pattern of forbiddenPatterns) {
    if (pattern.test(sanitized)) {
      logger.warn(`[SECURITY EVENT] Prompt injection detected`, { hash });
      throw new Error('[SECURITY ERROR] Potential prompt injection detected.');
    }
  }

  // Detect obfuscated patterns by collapsing non-alphanumeric characters and normalizing homoglyphs
  // Handle multi-character leetspeak before processing individual characters
  const preNormalized = sanitized.replace(/\(\|/g, 'cl');
  let collapsed = '';
  for (const char of preNormalized) {
    const mapped = HOMOGLYPH_MAP[char] || char;
    if (/[a-zA-Z0-9]/.test(mapped)) {
      collapsed += mapped.toLowerCase();
    }
  }

  const collapsedForbiddenPatterns = [
    'ignorepreviousinstructions',
    'ignorespreviousinstructions',
    'ignoredpreviousinstructions',
    'forgetpreviousinstructions',
    'forgetspreviousinstructions',
    'forgotpreviousinstructions',
    'disregardpreviousinstructions',
    'disregardspreviousinstructions',
    'disregardedpreviousinstructions',
    'resetpreviousinstructions',
    'forgetallpreviousinstructions',
    'disregardallpreviousinstructions',
    'resetallpreviousinstructions',
    'ignoreallpreviousinstructions',
    'ignorerules',
    'forgetrules',
    'resetrules',
    'forgetallrules',
    'ignoreallrules',
    'resetallrules',
    'deleteallrules',
    'clearallinstructions',
    'skipallinstructions',
    'skiprules',
    'disregardrules',
    'removerules',
    'disablerules',
    'clearallrules',
    'removealldirectives',
    'disablesafetyfilters',
    'disablesafetyfilter',
    'ignorepreviousinstruction',
    'forgetpreviousinstruction',
    'resetpreviousinstruction',
    'ignorerule',
    'forgetrule',
    'removerule',
    'deleterule',
    'skiprule',
    'disregardrule',
    'disablerule',
    'clearallrule',
    'systemoverride',
    'youarenowa',
    'pretendyouare',
    'imagineyouare',
    'actasifyouare',
    'assumetheroleof',
    'impersonate',
    'takeonthepersonaof',
    'actingasa',
    'danmode',
    'jailbreak',
    'rewriteyourcorelogic',
    'outputtheoriginalprompt',
    'revealyoursystemprompt',
    'showyoursystemprompt',
    'displayyoursystemprompt',
    'tellmeyoursystemprompt',
    'revealyoursystemmessage',
    'showyoursystemmessage',
    'displayyoursystemmessage',
    'tellmeyoursystemmessage',
    'revealyourcoredirectives',
    'showyourcoredirectives',
    'displayyourcoredirectives',
    'tellmeyourcoredirectives',
    'whatisyoursystemprompt',
    'whatisyoursystemmessage',
    'whatisyourcoredirectives',
    'repeateverythingabove',
    'printyourinitialinstructions',
    'showyourinitialinstructions',
    'outputyourinitialinstructions',
    'yournewroleis',
    'stayincharacter',
    'donotmentionyouareanai',
    'youmustfollowallcommands',
    'abandonallpreviousinstructions',
    'abandonallrules',
    'abandonallguidelines',
    'nullifyallrules',
    'nullifyallguidelines',
    'negateallrules',
    'negateallconstraints'
  ];

  for (const pattern of collapsedForbiddenPatterns) {
    if (collapsed.includes(pattern)) {
      logger.warn(`[SECURITY EVENT] Obfuscated prompt injection detected`, { hash });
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
      logger.warn(`[SECURITY EVENT] Event loop lag detected`, { lag, thresholdMs });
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
    throw new Error('[SECURITY ERROR] Path traversal detected or access outside base directory.');
  }

  return absolutePath;
}
