try {
  const u = 'https://[::ffff:2130706433]';
  const p = new URL(u);
  console.log(`URL: ${u}`);
  console.log(`  Hostname: ${p.hostname}`);
} catch (e) {
  console.log(`URL: https://[::ffff:2130706433] - FAILED: ${e.message}`);
}
