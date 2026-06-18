try {
  const u = 'https://2130706433';
  const p = new URL(u);
  console.log(`URL: ${u} -> Hostname: ${p.hostname}`);
} catch (e) {
  console.log(`URL: https://2130706433 -> FAILED: ${e.message}`);
}
