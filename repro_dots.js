const u = 'https://google.com\u3002';
const p = new URL(u);
console.log(`URL: ${u}`);
console.log(`  Hostname: ${p.hostname}`);

const u2 = 'https://google.com.';
const p2 = new URL(u2);
console.log(`URL: ${u2}`);
console.log(`  Hostname: ${p2.hostname}`);
