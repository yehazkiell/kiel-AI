## 2026-03-29 - SSRF Hardening and Hostname Normalization
Kerentanan:
- SSRF melalui homoglyph Unicode (contoh: \u3002) yang dinormalisasi oleh parser URL tetapi tidak oleh sanitizer teks biasa.
- SSRF melalui trailing dots dan encoded dots (%2e) yang membingungkan logika pemblokiran IP privat.
- Bypassing validasi IPv6 melalui format bracket yang malformed.

Pelajaran:
- Gunakan `parsed.hostname` dari konstruktor `URL` sebagai source of truth karena Node.js menangani banyak variasi kanonikalisasi secara otomatis (hex, octal, shorthand IPv4, ideographic dots).
- Kanonikalisasi dan pembersihan trailing dots harus dilakukan secara rekursif dan setelah normalisasi Unicode.
- Validasi bracket IPv6 harus ketat; jika ada bracket, konten di dalamnya HARUS merupakan alamat IPv6 yang valid menurut `isIP(host, 6)`.

Pencegahan:
- Implementasi `while` loop untuk stripping trailing dots dan %2e secara menyeluruh.
- Integrasi `isIP` check langsung pada konten bracketed hostname.
- Penambahan range IANA special-purpose IPv6 (Benchmarking, AMT, Discard) yang eksplisit dalam `isPrivateIP`.
