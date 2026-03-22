import { URL } from 'url';
import { isIP } from 'net';

const urls = [
  'https://[0:0:0:0:0:ffff:127.0.0.1]',
  'https://[::ffff:7f00:1]',
  'https://[0000:0000:0000:0000:0000:ffff:7f00:0001]',
  'https://localhost..',
  'https://127.0.0.1.',
];

for (const u of urls) {
  try {
    const p = new URL(u);
    console.log(`URL: ${u}`);
    console.log(`  Hostname: ${p.hostname}`);
  } catch (e) {
    console.log(`URL: ${u} -> FAILED: ${e.message}`);
  }
}

const ips = [
  '0:0:0:0:0:ffff:127.0.0.1',
  '::ffff:7f00:1',
  '2001:db8:0:0:0:0:0:1',
  '2001:db8::1'
];

for (const ip of ips) {
  console.log(`IP: ${ip}, Version: ${isIP(ip)}`);
}
