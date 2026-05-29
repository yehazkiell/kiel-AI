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

## 2026-04-03 - JSON-Escaped Secret Masking Hardening
Kerentanan:
- Kebocoran rahasia (secret leak) pada log terstruktur jika rahasia mengandung karakter yang secara otomatis di-escape oleh `JSON.stringify` (seperti `\n`, `\r`, `\t`).
- Logika penggantian string manual sebelumnya tidak mencakup seluruh variasi escape sequence JSON, sehingga rahasia yang di-escape tetap terlihat dalam metadata log.

Pelajaran:
- Gunakan alat yang sama dengan yang digunakan oleh sistem logging (`JSON.stringify`) untuk menghasilkan string pencarian (search string) bagi sanitasi.
- Jangan mengandalkan regex manual untuk format kompleks yang sudah memiliki standar implementasi runtime.

Pencegahan:
- Menggunakan `JSON.stringify(value).slice(1, -1)` untuk menghasilkan versi JSON-escaped dari setiap nilai sensitif sebelum melakukan masking.
- Memastikan urutan masking tetap memprioritaskan string terpanjang untuk mencegah partial disclosure.

## 2026-04-05 - Normalization-Aware Secret Masking Hardening
Kerentanan:
- Kebocoran rahasia (secret leak) jika rahasia mengandung spasi berlebih atau karakter Unicode yang dinormalisasi (NFKC) oleh sanitizer sebelum proses masking. Jika rahasia di lingkungan (env) adalah "my   secret" tetapi sanitizer mengubah output menjadi "my secret", maka string asli tidak akan cocok dan rahasia akan bocor.

Pelajaran:
- Sanitasi output seringkali bersifat destruktif atau transformatif (normalisasi spasi, Unicode, dll.).
- Strategi masking harus "normalization-aware": rahasia dari environment harus diekspansi ke dalam bentuk-bentuk yang mungkin dihasilkan oleh proses sanitasi sebelum dilakukan pencarian dan penggantian.

Pencegahan:
- Mengekspansi setiap rahasia menjadi beberapa varian: original, NFKC-normalized, dan whitespace-collapsed.
- Melakukan masking pada seluruh varian tersebut dalam output yang sudah disanitasi.
- Mempertahankan urutan masking berdasarkan panjang string (descending) pada seluruh kumpulan varian untuk mencegah partial disclosure.

## 2026-04-06 - Output Normalization Secret Masking Hardening
Kerentanan:
- Kebocoran rahasia (secret leak) jika rahasia mengandung pola yang diubah oleh aturan normalisasi output tambahan, seperti penggabungan newline berlebih (`\n{3,}` menjadi `\n\n`) atau penghapusan spasi di awal/akhir string (`.trim()`).
- Jika rahasia di environment mengandung 4 newline berturut-turut, tetapi output yang disanitasi hanya menyisakan 2 newline, maka pencarian string asli akan gagal dan rahasia tetap bocor di output.

Pelajaran:
- Ekspansi varian rahasia untuk masking harus mencakup SELURUH transformasi destruktif yang dilakukan oleh sanitizer output.
- Logika `.trim()` pada output akhir sangat sering menyebabkan kegagalan pencarian jika rahasia berada di posisi yang terkena trimming.

Pencegahan:
- Menambahkan aturan `.replace(/\n{3,}/g, '\n\n')` ke dalam proses pembuatan `cleanValue` bagi setiap rahasia sensitif.
- Menambahkan varian `.trim()` untuk setiap hasil pembersihan rahasia untuk memastikan kecocokan dengan output akhir yang sudah di-trim.
- Memastikan urutan masking tetap memprioritaskan string terpanjang di antara seluruh varian baru ini.

## 2026-04-07 - Safe Fetch Body Timeout and Input Normalization Hardening
Kerentanan:
- Denial of Service (DoS) melalui "Slow Loris" pada body response. Timeout request sebelumnya langsung dibersihkan (cleared) setelah header diterima, membiarkan konsumsi stream body tanpa batas waktu jika server pengirim sangat lambat.
- Ketidakkonsistenan pemrosesan input di mana `sanitizeInput` hanya melakukan trimming sementara `sanitizeOutput` melakukan normalisasi spasi internal, yang dapat menyebabkan bypass pada deteksi pola jika attacker menggunakan manipulasi spasi.

Pelajaran:
- Timeout dalam operasi I/O berbasis stream harus mencakup seluruh siklus hidup stream tersebut, bukan hanya jabat tangan (handshake) awal.
- Konsistensi antara pemrosesan input dan output (normalization parity) sangat penting untuk menjaga integritas filter keamanan.

Pencegahan:
- Mempertahankan `AbortController` timeout tetap aktif selama konsumsi `ReadableStream` di `safeFetch`.
- Menggunakan flag `shouldClearTimeout` untuk menunda pembersihan timeout hingga stream benar-benar selesai, gagal, atau dibatalkan.
- Menyamakan aturan normalisasi spasi dan newline antara `sanitizeInput` dan `sanitizeOutput`.

## 2026-04-09 - Robust Stream Finalization and Circuit Breaker Resilience
Kerentanan:
- Unhandled Rejection pada sistem pengujian (Vitest) saat stream dibatalkan karena timeout. Hal ini menunjukkan potensi "resource leak" atau "state inconsistency" jika error tidak ditangani secara atomik di seluruh bagian stream.
- Kegagalan Circuit Breaker untuk mencatat kegagalan yang terjadi selama konsumsi body stream (seperti timeout lambat atau pemutusan koneksi di tengah jalan).

Pelajaran:
- Implementasi wrapper `ReadableStream` harus memiliki satu titik penyelesaian tunggal (`finalize` helper) yang diproteksi oleh flag (`finalized`) untuk mencegah pemanggilan ganda pada `streamController.error` atau `close`.
- `AbortSignal` dapat terpicu saat operasi asinkron (`reader.read()`) sedang berjalan. Promise yang sedang "pending" harus ditangani (caught) agar tidak menyebabkan unhandled rejection saat reader dibatalkan.
- Circuit breaker harus diberitahu jika terjadi kegagalan di level body stream, bukan hanya di level header HTTP.

Pencegahan:
- Menggunakan pola `finalize` asinkron yang membersihkan timeout, menghapus listener, merilis lock reader, dan mencatat kegagalan ke circuit breaker dalam satu unit operasi.
- Menambahkan pemeriksaan `controller.signal.aborted` dan penanganan `.catch()` pada promise pembacaan stream individual.
- Menggunakan `{ once: true }` pada listener sinyal abort untuk menghindari eksekusi berulang.

## 2026-05-20 - Non-Canonical Encoding and IPv4 Representation Hardening
Kerentanan:
- Base64 Bit-Poisoning: Attacker dapat memodifikasi bit yang tidak digunakan dalam padding Base64 untuk mengubah checksum string tanpa mengubah hasil dekode, melewati pemeriksaan kesamaan re-encoding (`reencoded === original`).
- Non-Canonical IPv4 SSRF: Penggunaan format octal (e.g., `0177...`) atau hexadecimal (e.g., `0x7f...`) dalam URL yang dinormalisasi secara otomatis oleh parser `URL` atau sistem operasi, melewati filter hostname berbasis string sederhana.
- Credential Spoofing: URLs yang mengandung `user:pass@host` dapat digunakan untuk mengelabui filter atau melakukan eksploitasi pada provider hilir.

Pelajaran:
- Jangan mengandalkan round-trip equality (`reencoded === original`) untuk memvalidasi input yang didekode oleh parser permisif seperti `Buffer.from(..., 'base64')`. Gunakan analisis karakteristik data hasil dekode (seperti rasio karakter printable).
- Normalisasi parser (seperti `new URL()`) seringkali terjadi "terlambat" untuk beberapa jenis filter. Validasi host harus dilakukan pada representasi raw sebelum dan sesudah normalisasi.
- Tolak secara eksplisit komponen URL yang tidak diperlukan dan berisiko tinggi seperti credentials (username/password).

Pencegahan:
- Implementasi printability ratio check (>80%) pada buffer hasil dekode Base64.
- Ekstraksi host secara manual dari raw URL string untuk mendeteksi prefix `0` (octal) atau `0x` (hex) pada komponen IPv4.
- Pemeriksaan properti `parsed.username` dan `parsed.password` pada obyek `URL`.

## 2026-05-24 - Base64 Obfuscation and Symbol-Stripping Hardening
Kerentanan:
- Bypass deteksi Base64 melalui penyisipan karakter yang diabaikan oleh decoder (seperti emojis, tanda kutip, atau simbol lainnya).
- Deteksi embedded Base64 yang lemah terhadap payload yang sangat terfragmentasi oleh karakter non-alfabet.

Pelajaran:
- Implementasikan strategi whitelist (bukan blacklist) saat membersihkan string untuk deteksi encoding. Karakter apa pun di luar alfabet resmi harus dianggap sebagai "noise" dan dibersihkan sebelum validasi.
- Gunakan sliding window yang lebih agresif dengan regex yang mentoleransi "noise" di antara karakter alfabet untuk menangkap payload yang sengaja disamarkan.

Pencegahan:
- Penggunaan regex whitelist `/[^A-Za-z0-9+/=_ -]/g` di `isBase64` untuk memastikan hanya karakter relevan yang diperiksa.
- Penambahan logika "mostly Base64" di `validateInput` untuk menangkap input yang didominasi oleh karakter Base64 setelah dibersihkan (>50%).
- Pembaruan regex sliding window `/(?:[A-Za-z0-9+/_-][^A-Za-z0-9+/=_ -]*){16,}={0,2}/g` untuk mendeteksi segmen Base64 di tengah karakter sampah.

## 2026-05-28 - SSRF Hostname Extraction and Homoglyph Octal Hardening
Kerentanan:
- SSRF melalui homoglyph Unicode (contoh: fullwidth digits `\uFF10`) yang melewati deteksi octal/hex pada string mentah sebelum dinormalisasi oleh parser `URL`.
- Authority bypass melalui penggunaan backslash (`\\`) sebagai separator host dalam URL yang diperlakukan sebagai pemisah oleh beberapa parser/runtime, menyebabkan ekstraksi host manual yang tidak akurat.

Pelajaran:
- Normalisasi Unicode (NFKC) harus dilakukan SEBELUM melakukan pengecekan pola keamanan pada komponen raw URL seperti hostname.
- Karakter separator host dalam URL tidak terbatas pada `/`, `?`, dan `#`; backslash `\\` juga harus diperlakukan sebagai separator untuk menyelaraskan dengan perilaku parser URL Node.js.

Pencegahan:
- Memperbarui regex pemisah host menjadi `/[/?#\\]/` pada ekstraksi host manual di `validateUrl`.
- Melakukan `.normalize('NFKC')` pada hostname hasil ekstraksi sebelum validasi komponen non-kanonik (octal/hex).

## 2026-05-29 - Base64 Space Heuristic and URL Octal/Masking Hardening
Kerentanan:
- False Positives pada Base64: Kalimat bahasa manusia yang pendek dapat secara tidak sengaja menyerupai Base64 setelah pembersihan karakter non-alfabet, menyebabkan penolakan input yang valid.
- Single-part Octal SSRF: URL dengan host berupa satu angka octal panjang (e.g., `0177...`) dapat melewati filter komponen dotted-quad dan dinormalisasi menjadi IP privat oleh runtime.
- Lowercase URL-encoded Secret Leak: Rahasia yang di-encode menggunakan lowercase hex (e.g., `%2f`) dalam log atau oleh provider eksternal dapat lolos dari masking yang hanya mencari uppercase hex (standard `encodeURIComponent`).

Pelajaran:
- Gunakan heuristik distribusi spasi untuk membedakan antara encoding padat (Base64) dan bahasa alami pada string pendek.
- Validasi host mentah harus mencakup seluruh format angka non-kanonik (hex/octal) baik dalam bentuk dotted-quad maupun single-part.
- Masking secrets harus mencakup seluruh variasi encoding yang mungkin dihasilkan oleh berbagai sistem (case-insensitive hex encoding).

Pencegahan:
- Implementasi space-ratio heuristic di `isBase64` untuk string < 32 karakter dengan > 5 spasi.
- Perluasan regex deteksi octal `0\d+` untuk mencakup host single-part di `validateUrl`.
- Penambahan varian lowercase hex untuk URL-encoded secrets di `sanitizeOutput`.
