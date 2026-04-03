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

## 2026-03-30 - Base64 Alphabet-Mixing Bypass Hardening
Kerentanan:
- `validateInput` dapat dilewati (bypassed) jika input Base64 mencampur karakter dari alfabet standard (`+`, `/`) dan URL-safe (`-`, `_`).
- Node.js `Buffer.from(str, 'base64')` bersifat permisif dan mendekode kedua alfabet tersebut secara bergantian, sementara pengecekan sebelumnya menggunakan regex terpisah untuk masing-masing alfabet.

Pelajaran:
- Pengecekan Base64 harus mencakup gabungan seluruh karakter yang valid untuk didekode oleh environment runtime.
- Jangan berasumsi bahwa encoder/decoder hanya akan menggunakan satu jenis alfabet jika spesifikasi (atau implementasi library) mengizinkan variasi.

Pencegahan:
- Menggunakan regex gabungan `[A-Za-z0-9+/_-]` untuk validasi awal Base64 di `isBase64`.
- Tetap mempertahankan verifikasi re-encoding untuk memastikan validitas data dan mengurangi false positive pada teks biasa.

## 2026-04-01 - Secret Masking Partial Disclosure Hardening
Kerentanan:
- Kebocoran data parsial (partial disclosure) pada `sanitizeOutput` jika sebuah rahasia pendek merupakan substring dari rahasia yang lebih panjang. Jika rahasia pendek diproses lebih dulu, sisa karakter dari rahasia panjang akan tetap terlihat (leak).

Pelajaran:
- Urutan pemrosesan (masking order) sangat krusial dalam sanitasi teks. Selalu prioritaskan string yang paling panjang (paling spesifik) untuk menghindari tabrakan substring.
- IPv6 harus selalu dimask sebelum IPv4 karena format IPv4-mapped IPv6 (::ffff:x.x.x.x) mengandung representasi IPv4 di dalamnya.

Pencegahan:
- Menambahkan logika sorting `sensitiveValues` berdasarkan panjang string secara descending sebelum melakukan penggantian regex.
- Memastikan regex IPv6 dijalankan sebelum IPv4 dalam rantai sanitasi.
- Menambahkan pola `AKIA` untuk mendeteksi AWS Access Keys yang seringkali memiliki prefix tetap.

## 2026-04-03 - Secret Masking and Regex Hardening V2
Kerentanan:
- Kebocoran rahasia lingkungan (env secrets) dalam format Base64 atau Unicode-normalized (NFKC) yang melewati filter sanitasi standar.
- Deteksi rahasia yang tidak akurat (false positives/negatives) pada pola JWT dan kunci API karena kurangnya batasan kata (word boundaries) atau presisi panjang karakter.

Pelajaran:
- Rahasia harus dimask dalam semua bentuk representasi yang mungkin bocor, termasuk versi ter-encode (Base64) dan ternormalisasi.
- Penggunaan word boundaries (`\b`) dalam regex keamanan sangat penting untuk mencegah penggantian (masking) yang tidak sengaja pada bagian kata lain yang valid, sekaligus meningkatkan akurasi deteksi kunci yang berdiri sendiri.

Pencegahan:
- Secara otomatis menyertakan varian Base64 dari setiap rahasia lingkungan ke dalam set `sensitiveValues` untuk pemaskeran.
- Menambahkan NFKC normalization pada rahasia sebelum dimasukkan ke `sensitiveValues`.
- Mengimplementasikan word boundaries pada regex JWT, AWS `AKIA`, dan GCP `AIza` (dengan presisi panjang 35-40 karakter).
- Memperluas `secretKeyPattern` untuk mencakup kata kunci tambahan seperti `PASS`, `PWD`, `SALT`, `HASH`, dan `SIGNATURE`.
