import { isIP } from 'node:net';

function test(urlStr: string) {
  try {
    const parsed = new URL(urlStr);
    console.log(`URL: ${urlStr} -> Hostname: ${parsed.hostname} -> isIP: ${isIP(parsed.hostname)}`);
  } catch (e) {
    console.log(`URL: ${urlStr} -> Invalid`);
  }
}

test('https://012.0.0.1');
test('https://0x7f.0.0.1');
test('https://2130706433');
test('https://[::ffff:127.0.0.1]');
test('https://[::ffff:7f00:1]');
test('https://[::127.0.0.1]');
