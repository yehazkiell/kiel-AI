import { URL } from 'url';
const urls = [
  'https://localhost%2e',
  'https://localhost%2e%2e',
  'https://localhost.',
  'https://localhost..',
];
for (const u of urls) {
  const p = new URL(u);
  console.log(`URL: ${u} -> Hostname: ${p.hostname}`);
}
