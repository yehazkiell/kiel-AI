import { sanitizeOutput } from './src/lib/sanitizer.js';
import { env } from './src/config/env.js';

console.log('Testing IPv6 masking:');
console.log('::1 ->', sanitizeOutput('::1'));
console.log('2001:db8::1 ->', sanitizeOutput('2001:db8::1'));
console.log('::ffff:127.0.0.1 ->', sanitizeOutput('::ffff:127.0.0.1'));
console.log('2001:0db8:85a3:0000:0000:8a2e:0370:7334 ->', sanitizeOutput('2001:0db8:85a3:0000:0000:8a2e:0370:7334'));
