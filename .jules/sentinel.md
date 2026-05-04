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

## 2026-04-29 - URL Validation and Double-Escaped Masking Hardening
Kerentanan:
- SSRF melalui parser-differential di mana trailing dots (`.`) atau encoded dots (`%2e`) diabaikan oleh beberapa library fetch tetapi mungkin memiliki arti berbeda bagi infrastruktur downstream (DNS/Proxy). Stripping dots secara otomatis dapat menyembunyikan maksud jahat asal.
- Kebocoran rahasia (secret leak) pada log jika infrastruktur pengumpul log melakukan re-serialization atau double-escaping pada output JSON. Varian masking standar (`\n`) mungkin tidak cocok dengan versi double-escaped (`\\n`).
- Potensi authority spoofing atau kebocoran kredensial melalui URL yang mengandung komponen username/password.

Pelajaran:
- Fail-secure: lebih baik menolak input yang mencurigakan (strict rejection) daripada mencoba membersihkannya (stripping) jika pembersihan tersebut bersifat ambigu.
- Defense-in-depth pada logging: asumsikan log akan melewati berbagai lapisan transformasi (proxy, collector, aggregator). Masking harus mencakup variasi representasi escape yang umum.

Pencegahan:
- Mengubah logika trailing dots dari "stripping" menjadi "strict rejection" menggunakan regex `trailingDotRegex`.
- Menambahkan deteksi dan penolakan eksplisit untuk `parsed.username` dan `parsed.password` di `validateUrl`.
- Menambahkan varian double-escaped (`.replace(/\\/g, '\\\\')`) untuk setiap secret yang diidentifikasi di `sanitizeOutput`.

## 2026-05-01 - Base64 Obfuscation Bypass Hardening
Kerentanan:
- Base64 detection bypass menggunakan karakter yang diabaikan oleh Node.js `Buffer.from` (seperti emoji, simbol, atau karakter kontrol tertentu) untuk mengaburkan payload berbahaya.
- Ketidaksesuaian (parser-differential) antara karakter yang dianggap "noise" oleh validator keamanan dan karakter yang benar-benar diabaikan oleh runtime decoder.

Pelajaran:
- Validator keamanan HARUS menormalisasi input ke bentuk yang identik dengan apa yang akan diproses oleh runtime target. Jika runtime mengabaikan karakter non-alfabet, validator juga harus melakukannya sebelum melakukan pengecekan.
- Strategi "allow-list" pada karakter yang dipertimbangkan untuk validasi jauh lebih aman daripada "deny-list" karakter yang diketahui diabaikan.

Pencegahan:
- Mengupdate `isBase64` untuk menghapus semua karakter yang TIDAK ada dalam alfabet Base64 (`A-Z`, `a-z`, `0-9`, `+`, `/`, `=`, `_`, `-`) sebelum melakukan validasi.
- Menggunakan pendekatan pembersihan dua tahap untuk menghindari kesalahan interpretasi range regex: hapus karakter non-alfabet terlebih dahulu, kemudian hapus spasi dan tanda hubung jika bukan bagian dari alfabet utama.
- Verifikasi melalui re-encoding tetap dipertahankan sebagai pertahanan lapis kedua untuk validitas struktural.

## 2026-05-04 - Non-Canonical Base64 Detection and Masking Hardening
Kerentanan:
- Bypass deteksi Base64 melalui pengubahan bit padding pada karakter terakhir (non-canonical encoding). Node.js `Buffer.from` tetap mendekode string ini ke buffer yang sama, namun pembandingan string secara eksak (`reencoded === normalized`) akan gagal.
- Kebocoran rahasia (secret leak) jika output mengandung rahasia dalam bentuk non-canonical Base64 yang tidak terdaftar dalam varian masking.

Pelajaran:
- Pengecekan Base64 untuk tujuan keamanan tidak boleh mengandalkan kanonikalitas string jika runtime target (Node.js) bersifat permisif. Gunakan pembandingan buffer (`decoded.equals(redecoded)`) untuk memverifikasi stabilitas konten.
- Strategi masking yang komprehensif harus mencakup seluruh representasi string yang valid untuk didekode menjadi rahasia yang sama oleh runtime.

Pencegahan:
- Mengupdate `isBase64` untuk menggunakan `Buffer.equals()` pada hasil round-trip decoding guna mendeteksi seluruh variasi encoding yang menghasilkan buffer identik.
- Menambahkan generator varian non-canonical Base64 dalam `sanitizeOutput` dengan memanipulasi bit padding pada karakter terakhir untuk setiap rahasia yang terdeteksi.
- Mengurangi ambang batas panjang minimum Base64 menjadi 4 karakter untuk meningkatkan cakupan deteksi pada string pendek.
