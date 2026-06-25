try {
  const u = 'https://\uFF3B::1\uFF3D';
  const p = new URL(u);
  console.log(`URL: ${u} -> Hostname: ${p.hostname}`);
} catch (e) {
  console.log(`URL: https://\uFF3B::1\uFF3D -> FAILED: ${e.message}`);
}

try {
  const u = 'https://::ffff:2130706433';
  const p = new URL(u);
  console.log(`URL: ${u} -> Hostname: ${p.hostname}`);
} catch (e) {
  console.log(`URL: ${u} -> FAILED: ${e.message}`);
}

try {
  const u = 'https://[::ffff:127.0.0.1]\uFF0Eevil.com';
  const p = new URL(u);
  console.log(`URL: ${u} -> Hostname: ${p.hostname}`);
} catch (e) {
  console.log(`URL: ${u} -> FAILED: ${e.message}`);
}
