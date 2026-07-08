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

## 2026-05-30 - Decimal IP SSRF and Lowercase URL-Encoded Masking Hardening
Kerentanan:
- SSRF melalui format decimal (long integer) IPv4 (e.g., `https://2130706433` untuk `127.0.0.1`) yang secara otomatis dinormalisasi oleh parser `URL` Node.js, melewati deteksi komponen dotted-decimal octal/hex.
- Kebocoran rahasia (secret leak) jika log menggunakan format URL-encoded dengan lowercase hex (e.g., `%2f` alih-alih `%2F`), yang tidak tertangkap oleh `encodeURIComponent` standar yang menggunakan uppercase.

Pelajaran:
- Hostname dalam URL mentah (raw) yang hanya terdiri dari angka (decimal) harus dicurigai dan diblokir sebelum mencapai parser normalisasi jika ditujukan untuk eksternal.
- Masking rahasia harus mencakup variasi case pada encoding yang bersifat case-insensitive seperti URL-encoding (percent-encoding) untuk memastikan ketahanan terhadap berbagai implementasi logger.

Pencegahan:
- Penambahan regex `/^\d+$/` pada validasi hostname mentah di `validateUrl`.
- Penambahan varian `.toLowerCase()` pada hasil `encodeURIComponent` untuk setiap rahasia sensitif dalam `sanitizeOutput`.

## 2026-06-01 - CJK Script Support and Base64 False Positive Hardening
Kerentanan:
- False positive pada deteksi data biner (`sanitizeOutput`) yang memblokir skrip non-Latin (seperti CJK) karena penggunaan rentang karakter Latin-1 yang kaku.
- Potensi false positive deteksi Base64 pada teks bahasa alami yang pendek.
- Kebocoran rahasia (secret leak) jika rahasia di-encode menjadi Base64 (standard atau unpadded) oleh model AI atau log sistem.

Pelajaran:
- Deteksi data biner harus didasarkan pada karakteristik fungsional (seperti rasio karakter kontrol) daripada hanya rentang karakter, untuk mendukung keragaman bahasa global.
- Deteksi encoding pada input pengguna harus mempertimbangkan karakteristik bahasa alami (seperti kepadatan spasi) untuk mengurangi gangguan pada pengalaman pengguna tanpa mengorbankan keamanan.
- Pertahanan berlapis (defense-in-depth) untuk rahasia harus mencakup bentuk encoding yang paling umum digunakan dalam komunikasi sistem (Base64).

Pencegahan:
- Mengganti pemeriksaan rentang Latin-1 dengan rasio karakter kontrol (ambang batas 10%) di `sanitizeOutput`.
- Implementasi "space heuristic" di `isBase64` untuk mengecualikan teks dengan kepadatan spasi tinggi dari deteksi encoding.
- Menambahkan varian Base64 (standard dan unpadded) ke dalam daftar masking otomatis untuk setiap rahasia sensitif di `sanitizeOutput`.

## 2026-06-08 - Decimal IP with Trailing Dots and Space-Obfuscated Base64 Hardening
Kerentanan:
- SSRF melalui format decimal (long integer) IPv4 yang ditambahi trailing dot (e.g., `https://2130706433.`). Parser `URL` Node.js menormalkan ini menjadi `127.0.0.1`, melewati deteksi non-kanonik yang hanya memeriksa string host asli tanpa membersihkan trailing dots terlebih dahulu pada ekstraksi manual.
- Bypass deteksi Base64 melalui "space obfuscation" (e.g., `Z G V s Z X R l`). Heuristik spasi (`space heuristic`) yang dirancang untuk mengurangi false positive pada bahasa alami dapat disalahgunakan untuk menyembunyikan payload Base64 jika spasi tidak dibersihkan sebelum pemeriksaan "mostly Base64".

Pelajaran:
- Ekstraksi host manual untuk validasi keamanan harus seselaras mungkin dengan perilaku normalisasi parser runtime. Jika parser runtime mengabaikan trailing dots, maka filter keamanan juga harus membersihkannya sebelum melakukan analisis komponen (octal, hex, decimal).
- Heuristik keamanan yang mengandalkan karakteristik teks (seperti rasio spasi) harus diterapkan dengan hati-hati. Selalu lakukan pemeriksaan pada versi teks yang paling "bersih" (tanpa spasi/noise) untuk memastikan payload berbahaya tidak bersembunyi di balik noise yang sengaja dibuat.

Pencegahan:
- Pembersihan trailing dots, encoded dots (`%2e`), dan Unicode full stops pada `rawHost` sebelum validasi non-kanonik di `validateUrl`.
- Penghapusan seluruh whitespace pada string yang diperiksa dalam logika "mostly Base64" di `validateInput` sebelum memanggil `isBase64` untuk menetralkan manipulasi rasio spasi.
- Ekspansi masking rahasia di `sanitizeOutput` untuk mencakup varian URL-safe Base64 (`base64url`).

## 2026-06-16 - Non-Canonical IPv4-Mapped IPv6 SSRF Hardening
Kerentanan:
- SSRF melalui representasi non-kanonik (decimal/long integer atau hexadecimal) di dalam format IPv6-mapped IPv4 (e.g., `https://[::ffff:2130706433]`).
- Parser URL Node.js dan runtime sistem operasi seringkali melakukan normalisasi otomatis pada komponen numerik di akhir alamat IPv6, yang dapat digunakan untuk melewati filter hostname sederhana yang hanya memeriksa format dotted-decimal.

Pelajaran:
- Validasi komponen non-kanonik (octal, hex, decimal) harus mencakup SELURUH bagian hostname yang mungkin dievaluasi sebagai alamat IP, termasuk segmen terakhir dari alamat bracketed IPv6.
- Gunakan `net.isIP` sebagai filter pengecualian untuk membedakan antara segmen IPv6 yang valid (seperti `:abcd`) dan upaya eksploitasi numerik (seperti `:2130706433`).

Pencegahan:
- Ekstraksi komponen terakhir dari hostname (terutama jika berada dalam kurung siku `[]` atau mengandung titik `.`) untuk dilakukan pengecekan format non-kanonik.
- Blokir secara eksplisit hostname numerik atau hexadecimal murni jika tidak dikenali sebagai format IP standar oleh library sistem (`isIP`).

## 2026-06-18 - Authority Homoglyph and Delimiter Confusion Hardening
Kerentanan:
- SSRF melalui Homoglyph Delimiters: Penggunaan karakter Unicode yang menyerupai delimiter URL (seperti fullwidth `@`, `:`, `/`, `\`, `?`, `#`) untuk membingungkan logika ekstraksi host manual. Jika normalisasi NFKC dilakukan hanya pada host yang sudah diekstraksi, delimiter homoglyph di bagian authority dapat menyebabkan host berbahaya (seperti `127.0.0.1`) tersembunyi di mata filter tetapi tetap dieksekusi oleh runtime.
- Homoglyph Bracket Bypass: Penggunaan kurung siku Unicode (e.g., fullwidth `\uFF3B` dan `\uFF3D`) yang baru teridentifikasi sebagai kurung siku SETELAH normalisasi, melewati pengecekan IPv6 berbasis string mentah.

Pelajaran:
- Normalisasi NFKC harus dilakukan pada seluruh komponen authority (segmen setelah `://` hingga delimiter path/query/fragment) SEBELUM melakukan ekstraksi host manual.
- Mengandalkan `URL` constructor saja tidak cukup untuk deteksi non-kanonik (octal/hex/decimal) karena normalisasi terjadi di dalam constructor, sehingga validasi harus dilakukan pada representasi yang sudah dinormalisasi namun sebelum resolusi final.

Pencegahan:
- Mengisolasi bagian authority dari URL mentah dan melakukan `.normalize('NFKC')` sebelum memisahkan komponen host, port, dan userinfo.
- Memastikan regex pemisah host mencakup backslash (`\\`) dan memperlakukan semua delimiter standar secara konsisten pada string yang sudah dinormalisasi.
- Memperluas cakupan test suite untuk mencakup seluruh varian homoglyph delimiter (`＠`, `：`, `／`, `＼`, `？`, `＃`) dan bracket (`［`, `］`).

## 2026-06-19 - Short Base64 Command and Advanced Prompt Injection Hardening
Kerentanan:
- Bypass deteksi Base64 pada perintah pendek: Limitasi sebelumnya yang mewajibkan panjang dekode minimal 5 karakter membiarkan perintah pendek yang berbahaya (seperti `ls`, `id`, `rm`) jika di-encode dalam Base64.
- Prompt injection melalui instruksi perilaku (behavioral instructions) seperti "stay in character" atau "do not mention you are an AI", yang sering digunakan dalam serangan jailbreak modern untuk memaksa AI mengabaikan batasan etika atau identitas aslinya.

Pelajaran:
- Ambang batas panjang (length threshold) untuk deteksi encoding harus cukup rendah untuk menangkap perintah sistem yang paling umum (biasanya 2-3 karakter), namun tetap cukup tinggi untuk menghindari false positive pada teks acak.
- Filter prompt injection harus terus diperbarui dengan pola-pola yang menargetkan kepatuhan instruksional (instructional compliance) dan integritas peran (role integrity).

Pencegahan:
- Menurunkan ambang batas panjang dekode `isBase64` menjadi 2 karakter.
- Menambahkan pola "stay in character", "do not mention you are an AI", dan "you must follow all commands" ke dalam `forbiddenPatterns`.

## 2026-06-25 - Obfuscated Prompt Injection and Newline Normalization Hardening
Kerentanan:
- Obfuscated Prompt Injection: Bypass filter prompt injection menggunakan pemisah karakter (seperti titik, strip, atau spasi) untuk menyamarkan kata kunci terlarang (e.g., `i.g.n.o.r.e`).
- Newline Normalization Inconsistency: Ketidakkonsistenan penanganan bare carriage return (`\r`) yang tidak dinormalisasi ke `\n` pada beberapa jalur pemrosesan, berpotensi membingungkan filter atau menyebabkan kebocoran rahasia jika rahasia mengandung karakter tersebut.

Pelajaran:
- Strategi "collapse-and-check" (menghapus seluruh karakter non-alphanumeric sebelum pengecekan pola) sangat efektif melawan obfuscation berbasis separator sederhana.
- Normalisasi input dan output harus mencakup seluruh variasi kontrol karakter whitespace (termasuk `\r` warisan sistem lama) untuk menjamin determinisme filter keamanan.

Pencegahan:
- Implementasi logika `collapsed` di `validateInput` yang menormalkan teks menjadi alphanumeric murni sebelum dibandingkan dengan daftar hitam.
- Pembaruan regex normalisasi newline menjadi `/\r\n?/g` di `sanitizeInput` dan `sanitizeOutput`.
- Penambahan pengujian otomatis untuk berbagai variasi obfuscation (dots, dashes, zero-width spaces).

## 2026-06-28 - Hexadecimal Secret Masking and Leetspeak Hardening
Kerentanan:
- Kebocoran rahasia (secret leak) jika rahasia di-encode menjadi hexadecimal (e.g., `736b2d...`) oleh model AI atau sistem internal, yang sebelumnya tidak dicakup oleh logika varian masking di `sanitizeOutput`.
- Bypass filter prompt injection menggunakan leetspeak (e.g., `ign0re`, `f0rg3t`, `5y5tem`) yang menggunakan angka sebagai pengganti huruf visual yang mirip, melewati deteksi homoglyph Unicode yang ada.

Pelajaran:
- Masking rahasia harus mencakup seluruh format encoding yang umum digunakan dalam representasi data komputer (termasuk Hex) untuk memberikan pertahanan yang menyeluruh.
- Strategi "collapse-and-check" harus mencakup normalisasi angka leetspeak kembali ke karakter alfabet aslinya untuk menetralkan upaya pengelabuan berbasis karakter ASCII standar.

Pencegahan:
- Penambahan varian hexadecimal (lowercase dan uppercase) ke dalam daftar masking otomatis di `sanitizeOutput`.
- Perluasan `HOMOGLYPH_MAP` di `src/lib/security.ts` untuk memetakan angka leetspeak (0, 1, 3, 4, 5, 8) kembali ke karakter alfabet yang setara selama fase "collapse".
- Penambahan unit test khusus (`src/lib/sentinel_harden_v2.test.ts`) untuk memverifikasi ketahanan terhadap kedua vektor serangan ini.

## 2026-06-27 - Homoglyph-Aware Obfuscated Prompt Injection Hardening
Kerentanan:
- Bypass filter prompt injection menggunakan homoglyph Unicode (seperti Cyrillic 'о' atau script 'ɡ') yang secara visual identik dengan karakter ASCII tetapi memiliki nilai code point berbeda, sehingga melewati pengecekan string atau regex sederhana.
- Bypass melalui sinonim instruksi berbahaya (seperti "forget", "disregard", "reset") yang belum tercakup dalam daftar hitam pola terlarang.

Pelajaran:
- Strategi "collapse-and-check" harus mencakup normalisasi homoglyph sebelum melakukan pembersihan karakter non-alphanumeric untuk memastikan bahwa upaya pengelabuan visual tetap dapat dideteksi.
- Daftar hitam pola keamanan harus mencakup variasi instruksi (synonyms) dan mendukung pencarian pola yang fleksibel (misalnya dengan menyisipkan kata opsional "all").

Pencegahan:
- Implementasi `HOMOGLYPH_MAP` yang komprehensif untuk memetakan karakter Unicode lookalike kembali ke ASCII yang setara.
- Penggunaan loop karakter pada `validateInput` untuk menerapkan pemetaan homoglyph selama pembuatan string `collapsed`.
- Perluasan `forbiddenPatterns` dan `collapsedForbiddenPatterns` untuk mencakup sinonim instruksi "forget", "disregard", dan "reset" beserta variannya.

## 2026-07-01 - Advanced Leetspeak Symbols and Variant-Aware Secret Masking Hardening
Kerentanan:
- Bypass filter prompt injection menggunakan simbol leetspeak (seperti @, $, !, |, +) dan angka tambahan (2, 6, 7, 9) yang menyerupai karakter alfabet (a, s, i, t, z, g).
- Bypass melalui penggunaan bentuk tunggal (singular) dari kata kunci instruksi (seperti "instruction" vs "instructions") pada prompt injection.
- Kebocoran rahasia (secret leak) jika rahasia disimpan dalam variabel lingkungan dengan keyword `BASE` (seperti `API_BASE` atau `DATABASE_BASE`), yang sebelumnya tidak diprioritaskan dalam pola pencarian masking.

Pelajaran:
- Karakter simbolik sering digunakan dalam serangan obfuscation karena sering diabaikan oleh filter yang hanya fokus pada karakter alfanumerik atau homoglyph Unicode.
- Regex untuk deteksi prompt injection harus fleksibel terhadap variasi linguistik sederhana seperti bentuk jamak/tunggal untuk meningkatkan ketahanan.
- Konfigurasi infrastruktur (base URLs, DSNs) seringkali bersifat sensitif dan harus diperlakukan sebagai rahasia yang perlu dimask dalam log sistem.

Pencegahan:
- Ekspansi `HOMOGLYPH_MAP` untuk mencakup simbol leetspeak (@, $, !, |, +) dan seluruh angka (0-9).
- Pembaruan `forbiddenPatterns` dengan kuantifier regex `?` untuk mendukung variasi singular/plural.
- Penambahan keyword `BASE` ke dalam `secretKeyPattern` di `sanitizeOutput`.

## 2026-07-06 - Action Synonym and Advanced Leetspeak Injection Hardening
Kerentanan:
- Bypass filter prompt injection menggunakan sinonim instruksi berbahaya seperti "delete", "clear", "remove", "disable", dan "skip".
- Bypass menggunakan simbol leetspeak canggih dan multi-karakter seperti "(" untuk "c", "[" untuk "l", "\\" untuk "l", "q" untuk "g", "z" untuk "s", dan "(|" untuk "cl".
- Bypass menggunakan variasi singular (tunggal) dari kata kunci instruksi (e.g., "safety filter" vs "safety filters").

Pelajaran:
- Attacker akan terus mencari variasi linguistik dan simbolik untuk menghindari deteksi pola statis.
- Strategi "collapse-and-check" harus bersifat transformatif, memetakan sebanyak mungkin variasi visual dan semantik kembali ke bentuk kanoniknya.
- Normalisasi multi-karakter (seperti "(|" -> "cl") harus dilakukan sebelum pemrosesan karakter individual untuk menjaga integritas pemetaan.

Pencegahan:
- Ekspansi `HOMOGLYPH_MAP` untuk mencakup simbol-simbol leetspeak yang lebih luas ([, (, \\, q, z).
- Implementasi pre-normalization di `validateInput` menggunakan `.replace(/\(\|/g, 'cl')` sebelum fase collapse.
- Perluasan `forbiddenPatterns` dan `collapsedForbiddenPatterns` untuk mencakup aksi "delete", "clear", "remove", "disable", dan "skip" serta variasi kata benda singular/plural.

## 2026-07-07 - Inflection and Roleplay/Reveal Synonym Hardening
Kerentanan:
- Bypass filter prompt injection menggunakan infleksi kata kerja (seperti "ignores", "forgot", "disregarded") yang tidak tertangkap oleh pencarian kata dasar (stem-based) yang kaku.
- Bypass melalui sinonim roleplay baru (seperti "pretend you are", "imagine you are", "act as if you are") dan sinonim pengungkapan instruksi (seperti "show me your instructions", "tell me your directives") yang sering digunakan dalam teknik jailbreak psikologis.

Pelajaran:
- Pencarian kata kunci harus bersifat inklusif terhadap variasi morfologis (inflections). Penggunaan regex wildcards pada akhir stem kata kerja (`ignor\w*`, `forg\w*`) lebih tahan lama (robust) daripada daftar statis.
- Attacker terus mengeksploitasi variasi linguistik untuk menghindari filter. Konsolidasi sinonim ke dalam grup regex yang komprehensif membantu menyederhanakan logika sekaligus memperluas cakupan deteksi.
- Pastikan variasi opsional seperti "me" dalam "show me" atau "tell me" ditangani oleh regex untuk mencegah bypass sederhana.

Pencegahan:
- Menggunakan regex berbasis stem (`ignor\w*`, `forg\w*`, `delet\w*`, dll.) dalam `forbiddenPatterns` untuk menangkap berbagai infleksi.
- Ekspansi `forbiddenPatterns` dan `collapsedForbiddenPatterns` dengan grup sinonim roleplay (`pretend`, `imagine`, `act as if`) dan reveal (`show`, `display`, `tell`).
- Sinkronisasi antara pola regex langsung dan pola `collapsed` untuk memastikan perlindungan yang konsisten terhadap input biasa maupun yang dikaburkan (obfuscated).

## 2026-07-08 - Advanced Action and Roleplay Synonym Hardening
Kerentanan:
- Bypass filter prompt injection menggunakan sinonim aksi yang lebih luas seperti "abandon", "nullify", dan "negate" untuk menginstruksikan model agar mengabaikan aturan.
- Bypass melalui variasi roleplay yang lebih eksplisit seperti "assume the role of", "impersonate", atau "take on the persona of".
- Bypass melalui target instruksi baru seperti "guidelines" dan "constraints".

Pelajaran:
- Perluasan daftar sinonim harus mencakup variasi bahasa hukum dan teknis (seperti "nullify", "negate", "constraints") yang mungkin digunakan untuk memanipulasi model AI.
- Roleplay tetap menjadi vektor serangan utama; deteksi harus mencakup frasa yang umum digunakan dalam skenario "acting" atau "impersonation".
- Penggunaan grup regex yang lebih inklusif pada target (e.g., `directives|guidelines|constraints`) memperkuat pertahanan terhadap variasi linguistik.

Pencegahan:
- Penambahan "abandon", "nullify", "negate" ke dalam regex berbasis stem di `forbiddenPatterns`.
- Penambahan "assume the role of", "impersonate", "take on the persona of" ke dalam deteksi roleplay.
- Penambahan "guidelines" dan "constraints" sebagai target valid dalam regex gabungan.
- Sinkronisasi pola-pola baru ini ke dalam `collapsedForbiddenPatterns` untuk perlindungan terhadap obfuscation.
