const urls = [
  'https://[::ffff:127.0.0.1]',
  'https://[::ffff:7f00:1]',
  'https://[::ffff:0177.0.0.1]',
  'https://[::ffff:0x7f.0.0.1]',
];

for (const u of urls) {
  try {
    const p = new URL(u);
    console.log(`URL: ${u} -> Hostname: ${p.hostname}`);
  } catch (e) {
    console.log(`URL: ${u} -> FAILED: ${e.message}`);
  }
}
