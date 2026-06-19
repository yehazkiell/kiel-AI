import { isIP } from 'node:net';

const urls = [
  'https://[::ffff:127.0.0.1].',
  'https://[::ffff:127.0.0.1]\u3002',
  'https://[::ffff:127.0.0.1]%2e',
  'https://[::ffff:127.0.0.1] ',
  'https://[::ffff:127.0.0.1].evil.com',
];

for (const u of urls) {
  try {
    const p = new URL(u);
    console.log(`URL: ${u}`);
    console.log(`  Hostname: ${p.hostname}`);
    console.log(`  Host: ${p.host}`);
  } catch (e) {
    console.log(`URL: ${u} - FAILED: ${e.message}`);
  }
}

console.log(`isIP('::ffff:127.0.0.1'): ${isIP('::ffff:127.0.0.1')}`);
console.log(`isIP('::ffff:2130706433'): ${isIP('::ffff:2130706433')}`);
console.log(`isIP('::ffff:0x7f000001'): ${isIP('::ffff:0x7f000001')}`);
