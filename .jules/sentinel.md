# Sentinel's Journal

## 2026-02-03 - Initializing Security Foundation
**Vulnerability:** Risk of sensitive data leakage due to lack of security configuration in a new repository.
**Learning:** Even empty repositories intended for sensitive AI orchestration need a security foundation from day one.
**Prevention:** Always initialize projects with .gitignore and SECURITY.md.

## 2026-02-03 - Added Robust Environment Validation
**Vulnerability:** Misconfiguration or missing API keys leading to runtime crashes or insecure defaults.
**Learning:** Hardening the application start-up process by validating environment variables prevents many common production issues.
**Prevention:** Implement strict validation for all mandatory configuration parameters and fail-safe immediately if any are invalid.

## 2026-02-03 - Finalized Functional Security Foundation
**Vulnerability:** Incomplete project structure and missing dependencies causing build failures and potential inconsistent environments.
**Learning:** A security foundation is only effective if it's integrated into a functional, buildable project.
**Prevention:** Ensure all security scripts have their required dependencies defined and provide a clear entry point for the application.

## 2026-02-03 - Hardened Environment Configuration
**Vulnerability:** Runtime modification of configuration and insecure logging levels in production.
**Learning:** Configurations should be immutable once validated to prevent accidental or malicious changes.
**Prevention:** Use `Object.freeze()` on configuration objects and enforce safe defaults for production environments.

## 2025-02-04 - Implemented Input Sanitization and Prompt Hashing
**Vulnerability:** Injection attacks via malicious prompts and lack of audit trails for AI inputs.
**Learning:** Normalizing unicode and removing control characters at the boundary is critical for AI backend stability.
**Prevention:** Always sanitize user input before processing and use one-way hashes to track prompts for security audits without storing PII.

## 2026-02-05 - Implemented Output Sanitization and Sensitive Data Masking
**Kerentanan:** Potensi kebocoran data sensitif (API key, email, IP, JWT) dalam log sistem atau output AI.
**Pelajaran:** Pemfilteran data sensitif harus dilakukan sedekat mungkin dengan titik keluaran (output) dan harus memprioritaskan rahasia spesifik dari environment sebelum pencocokan pola umum.
**Pencegahan:** Gunakan utilitas `sanitizeOutput` untuk semua pesan log dan respon yang mungkin mengandung data dinamis atau tidak tepercaya.

## 2026-02-06 - Implemented Input Validation and Runtime Hardening
**Kerentanan:** Serangan Prompt Injection melalui encoding Base64 dan manipulasi prototipe objek (Prototype Pollution).
**Pelajaran:** Keamanan input tidak cukup hanya dengan sanitasi; validasi aktif terhadap pola encoding dan kata kunci injeksi sangat penting. Pengerasan runtime melalui pembekuan prototipe global memberikan lapisan perlindungan tambahan terhadap kerentanan di tingkat dependensi.
**Pencegahan:** Selalu validasi input di batas sistem dan bekukan objek global selama proses bootstrap aplikasi.

## 2026-02-07 - Implemented SSRF Protection and HTTPS Enforcement
**Kerentanan:** Serangan Server-Side Request Forgery (SSRF) yang memungkinkan akses ke jaringan internal, localhost, atau layanan metadata cloud melalui manipulasi URL.
**Pelajaran:** Memvalidasi URL di tingkat aplikasi dengan memblokir rentang IP privat dan hostname lokal sangat penting untuk sistem orkestrasi yang melakukan permintaan eksternal. Penggunaan protokol HTTPS secara eksklusif mengurangi risiko intersepsi data.
**Pencegahan:** Selalu gunakan `validateUrl` sebelum melakukan permintaan HTTP ke URL yang diberikan oleh pengguna atau pihak eksternal. Pastikan untuk menangani format khusus seperti IPv6 dengan kurung siku saat melakukan validasi IP.

## 2026-02-08 - Enhanced Output Safety and Resource Protection
**Kerentanan:** Potensi kebocoran path internal melalui stack trace, DoS melalui output yang sangat besar, dan ketidakstabilan akibat output biner yang tidak terduga.
**Pelajaran:** Keamanan output harus mencakup pengendalian sumber daya (truncation) dan pencegahan kebocoran struktur sistem (stack trace removal). Heuristik pendeteksian data biner membantu menjaga integritas aliran data berbasis teks.
**Pencegahan:** Terapkan `MAX_OUTPUT_LENGTH` dan filter regex untuk stack trace dalam fungsi sanitasi output global. Gunakan rasio karakter non-printable untuk mendeteksi data yang tidak seharusnya dikirim ke pengguna atau log.

## 2026-02-09 - Implemented Safe Fetch with SSRF and Timeout Protection
**Kerentanan:** SSRF melalui redirect URL dan Resource Exhaustion akibat request yang menggantung (hanging requests).
**Pelajaran:** Validasi URL awal saja tidak cukup jika library HTTP mengikuti redirect secara otomatis ke lokasi internal. Menggunakan timeout yang ketat dan mematikan redirect otomatis adalah kunci ketahanan jaringan.
**Pencegahan:** Gunakan `safeFetch` yang menerapkan `validateUrl`, mematikan redirect otomatis (`redirect: 'error'`), dan menggunakan `AbortController` untuk menegakkan batas waktu permintaan.

## 2026-02-10 - SSRF Bypass via IPv4-mapped IPv6
Kerentanan: Node.js URL parser melakukan kanonikalisasi alamat IPv4-mapped IPv6 (misal: [::ffff:127.0.0.1] menjadi [::ffff:7f00:1]) yang dapat melewati filter IP sederhana berbasis string atau dot-notation.
Pelajaran: Selalu tangani representasi hex dari IPv4 yang di-map ke IPv6 dan pastikan rentang link-local/private IPv6 difilter secara menyeluruh (fe80::/10, fc00::/7).
Pencegahan: Mengimplementasikan parser cerdas di isPrivateIP yang mendeteksi prefix ::ffff: dan mengekstrak serta memvalidasi bagian IPv4 baik dalam format dot maupun hex.

## 2026-02-11 - Hardened Input/Output Sanitization and SSRF Protection
Kerentanan: Serangan spoofing tampilan melalui karakter Unicode Bidi (misal: RLO) dan potensi bypass SSRF melalui alamat yang tidak umum (unspecified, documentation, ORCHID).
Pelajaran: Penanganan Unicode harus melampaui normalisasi NFC; karakter yang memengaruhi urutan tampilan atau karakter yang tidak terlihat harus dihapus secara eksplisit untuk mencegah manipulasi instruksi. Filter IP harus mencakup seluruh rentang reservasi IANA, bukan hanya privat umum.
Pencegahan: Tambahkan range karakter Bidi dan invisible ke regex sanitasi global. Perbarui `isPrivateIP` untuk mencakup rentang IPv6 `::`, `2001:db8::/32`, dan `2001:10::/28`.

## 2026-02-12 - Exhaustive SSRF Protection and IP Blocklisting
Kerentanan: Bypass SSRF melalui rentang IP yang jarang digunakan namun tetap terarah ke infrastruktur internal atau khusus (seperti CGNAT, benchmarking ranges, 6bone, dan 6to4 relay).
Pelajaran: Daftar blokir IP privat standar (RFC1918) tidak cukup untuk sistem orkestrasi AI yang berhadapan dengan internet secara luas. Seluruh spektrum alamat non-routable dan reserved harus diblokir secara eksplisit.
Pencegahan: Gunakan pencocokan prefix IPv6 yang lebih cerdas untuk CIDR yang tidak sejajar dengan batas 16-bit (seperti /23) dan perluas blokir IPv4 untuk mencakup seluruh reservasi IANA termasuk Carrier-grade NAT (100.64.0.0/10) dan Benchmarking (198.18.0.0/15).

## 2026-02-13 - Implemented Event Loop Monitoring and Enhanced Prompt Security
Kerentanan: Serangan DoS melalui eksploitasi beban kerja (resource exhaustion) yang membekukan event loop, serta bypass filter melalui teknik jailbreak dan role-override yang lebih canggih.
Pelajaran: Keamanan sistem orkestrasi tidak hanya tentang data, tetapi juga tentang ketersediaan layanan (availability). Memantau latensi event loop secara real-time memungkinkan deteksi dini terhadap serangan DoS atau degradasi performa yang tidak normal.
Pencegahan: Gunakan `monitorEventLoopLag` untuk mendeteksi blocking operasional dan perkuat `validateInput` with regex yang mencakup pola perilaku (behavioral patterns) seperti 'acting as', 'DAN mode', dan permintaan untuk membocorkan instruksi inti.

## 2026-02-14 - Hardened Logger and Path Validation
Kerentanan: Path Traversal yang memungkinkan akses file di luar direktori kerja, serta DoS atau crash melalui manipulasi log metadata (circular references atau string sangat besar). Over-masking pada log yang menyembunyikan informasi non-sensitif (misal: NODE_ENV).
Pelajaran: Keamanan harus mencakup ketahanan komponen pendukung seperti logging. Sanitasi output yang terlalu agresif dapat menghambat debugging tanpa memberikan keuntungan keamanan tambahan.
Pencegahan: Terapkan `validatePath` sebelum operasi file, gunakan try-catch dan limitasi ukuran string dalam logger, serta persempit kriteria masking rahasia hanya pada kunci env yang relevan (mengandung KEY, SECRET, TOKEN, dll).

## 2026-02-16 - Hardened Input/Output Sanitization and Prompt Injection Detection
Kerentanan: Resource exhaustion melalui normalisasi Unicode pada string masif, log spoofing melalui manipulasi whitespace output, serta bypass prompt injection melalui Base64 tersemat atau alamat IPv6 terkompresi.
Pelajaran: Keamanan harus proaktif mencegah konsumsi sumber daya berlebih sebelum pemrosesan data. Normalisasi whitespace output mencegah serangan visual di log. Validasi IP harus menangani seluruh variasi notasi (termasuk kompresi ::) untuk mencegah bypass SSRF.
Pencegahan: Terapkan batas panjang awal pada input, normalisasi whitespace menyeluruh pada output, deteksi Base64 dalam prompt, and perkuat parsing blok IPv6 dalam `isPrivateIP`.

## 2026-02-17 - Hardened External Request Handling in safeFetch
Kerentanan: Serangan DoS melalui respon eksternal yang sangat besar (Response Size DoS) and peningkatan attack surface melalui pengolahan tipe konten yang tidak terduga dari API pihak ketiga.
Pelajaran: Membatasi timeout dan memblokir redirect SSRF tidak cukup jika endpoint yang sah namun terkompromi mengirimkan data berukuran gigabyte atau payload berbahaya dalam format yang tidak didukung.
Pencegahan: Terapkan batas `MAX_RESPONSE_SIZE` (default 2MB) and validasi `Content-Type` yang ketat (hanya JSON dan text) dalam `safeFetch`. Tambahkan `User-Agent` standar untuk memudahkan audit dan identifikasi request dari sistem orkestrasi.

## 2026-02-18 - Implemented Retry with Backoff and Circuit Breaker
Kerentanan: Ketidakstabilan sistem akibat kegagalan transien pada layanan eksternal (transient failures) and efek "noisy neighbor" yang dapat menghabiskan sumber daya saat layanan hilir mengalami degradasi (Resource Exhaustion).
Pelajaran: Sistem orkestrasi AI sangat bergantung pada ketersediaan API pihak ketiga. Tanpa mekanisme retry yang cerdas dan pembatas sirkuit (circuit breaker), kegagalan kecil dapat bereskalasi menjadi kegagalan sistem total.
Pencegahan: Implementasikan `safeFetch` dengan retry otomatis menggunakan exponential backoff untuk error transien (5xx, 429) and tambahkan host-based circuit breaker untuk menghentikan permintaan ke layanan yang gagal secara konsisten.

## 2026-02-19 - SSRF Bypass Protection and Circuit Breaker Hardening
**Kerentanan:** Bypass SSRF melalui alamat IPv4-compatible IPv6 (`::a.b.c.d`) and representasi hex-nya, serta potensi DoS (Resource Exhaustion) melalui pertumbuhan memori tak terbatas pada Map circuit breaker dan jumlah retry yang berlebihan.
**Pelajaran:** Pertahanan terhadap SSRF harus mencakup seluruh variasi notasi alamat IP yang didukung oleh runtime. Mekanisme keamanan internal (seperti circuit breaker) sendiri harus memiliki batas sumber daya untuk mencegah serangan DoS yang menargetkan komponen keamanan tersebut.
**Pencegahan:** Perluas deteksi alamat IPv4 dalam IPv6 di `isPrivateIP` untuk mencakup prefix `::` selain `::ffff:`. Terapkan `MAX_CIRCUITS` pada Map circuit breaker and gunakan mekanisme evakuasi (eviction) untuk menjaga penggunaan memori tetap konstan. Selalu batasi jumlah percobaan ulang (`maxRetries`) secara eksplisit di tingkat framework.

## 2026-02-20 - Implemented Traceability and Environment Hardening
**Kerentanan:** Kesulitan dalam pelacakan (traceability) permintaan antar komponen orkestrasi yang menyebabkan keterlambatan deteksi serangan, serta risiko kebocoran data melalui variabel lingkungan yang tidak terkelola (unmanaged env vars). Eksploitasi beban kerja melalui prompt yang sangat bersarang (deeply nested).
**Pelajaran:** Traceability melalui correlation ID yang dipropagasikan secara asinkron sangat penting untuk audit keamanan yang efektif. Pengetatan lingkungan eksekusi dengan melarang variabel yang tidak dikenal mencegah eksfiltrasi data melalui konfigurasi yang tidak terlihat.
**Pencegahan:** Gunakan `AsyncLocalStorage` untuk manajemen correlation ID global. Terapkan allowlist ketat pada variabel lingkungan di `validateEnv`. Tambahkan validasi kedalaman nesting (`validatePromptDepth`) pada seluruh input pengguna untuk mencegah serangan kompleksitas.

## 2026-02-22 - Exhaustive SSRF Protection via DNS Resolution and Multicast Blocking
Kerentanan: Bypass SSRF melalui domain yang diarahkan ke IP privat (DNS Rebinding dasar) and akses ke alamat multicast (IPv4/IPv6) yang dapat mengganggu protokol jaringan lokal.
Pelajaran: Validasi hostname saja tidak cukup jika tidak disertai resolusi DNS yang mendalam. Seluruh alamat IP yang dihasilkan dari satu hostname harus diperiksa. Pemblokiran IP harus mencakup spektrum multicast untuk mencegah eksploitasi service discovery di jaringan internal.
Pencegahan: Gunakan `validateUrl` versi asinkron yang melakukan `dns.lookup` with opsi `all: true`. Tambahkan rentang `224.0.0.0/4` and `ff00::/8` ke dalam filter `isPrivateIP`.

## 2026-02-23 - Hardened Secret Masking and Base64 Detection
Kerentanan: Kebocoran rahasia dalam log terstruktur (JSON) akibat karakter yang di-escape (seperti tanda kutip), serta bypass deteksi prompt injection melalui Base64 tanpa padding atau string pendek.
Pelajaran: Sanitasi teks mentah tidak cukup untuk melindungi log yang di-format ulang (seperti JSON) karena proses escaping mengubah representasi rahasia. Deteksi Base64 juga harus fleksibel terhadap variasi padding yang sering didukung oleh parser modern namun sering diabaikan oleh regex deteksi sederhana.
Pencegahan: Selalu sertakan versi rahasia yang telah di-escape (JSON-escaped) dalam daftar pencarian sanitizer. Gunakan logika deteksi Base64 yang memverifikasi kecocokan konten (bukan hanya panjang/padding) and mencakup panjang string yang lebih pendek yang masih mungkin berisi instruksi berbahaya.

## 2026-02-24 - Hardened URL-safe Base64 Detection and IPv6 Masking
Kerentanan: Bypass deteksi prompt injection melalui Base64 URL-safe (menggunakan `-` and `_`) serta kebocoran alamat IPv6 dalam output dan log sistem. Ketidakmampuan menjalankan tools di beberapa terminal akibat filter variabel lingkungan yang terlalu agresif.
Pelajaran: Keamanan harus mencakup seluruh variasi standar encoding yang umum digunakan (seperti URL-safe Base64) untuk mencegah bypass. PII masking harus mencakup spektrum alamat IP yang luas (v4 and v6). Kebijakan keamanan environment harus cukup fleksibel untuk mendukung operasional standar tanpa mengorbankan isolasi.
Pencegahan: Perbarui `isBase64` untuk menormalisasi karakter URL-safe sebelum verifikasi. Tambahkan regex IPv6 yang komprehensif ke `sanitizeOutput`. Izinkan variabel lingkungan umum seperti `COLOR` untuk memfasilitasi penggunaan tool pengembangan.

## 2026-02-28 - Hardened Base64 Detection against Whitespace Obfuscation
**Kerentanan:** Bypass deteksi prompt injection melalui penyisipan spasi atau karakter whitespace lainnya ke dalam payload Base64, yang tetap akan didekode oleh Node.js Buffer namun gagal dideteksi oleh regex atau fungsi validasi standar.
**Pelajaran:** Penyerang sering menggunakan obfuscation sederhana seperti whitespace untuk memecah pola yang dicari oleh sistem keamanan. Validasi harus melakukan normalisasi (stripping whitespace) sebelum melakukan pemeriksaan keamanan pada data yang di-encode.
**Pencegahan:** Selalu hapus semua karakter whitespace (`\s+`) dari string sebelum melakukan validasi `isBase64`. Perbarui regex pencocokan konten tersemat untuk mengizinkan spasi opsional di antara karakter Base64 agar deteksi tetap efektif terhadap payload yang terfragmentasi secara visual.

## 2026-03-04 - SSRF Bypass via Hostname Trailing Dots and IPv6 Zone IDs
Kerentanan: Bypass filter SSRF melalui penggunaan dot akhir pada hostname (misal: localhost.) yang melewati pemeriksaan string sederhana, serta penggunaan IPv6 Zone Identifiers (misal: fe80::1%eth0) yang dapat mengacaukan logika validasi IP.
Pelajaran: Objek URL di Node.js mempertahankan dot akhir pada hostname, yang berbeda dari perilaku resolusi DNS standar yang sering menganggapnya ekuivalen. Keamanan harus menormalisasi hostname dan IP sebelum melakukan pengecekan terhadap daftar blokir.
Pencegahan: Selalu hapus dot akhir dari hostname menggunakan .replace(/\.$/, '') and hapus Zone Identifier dari alamat IPv6 menggunakan .split('%')[0] sebelum melakukan validasi keamanan.

## 2026-03-07 - Hardened SSRF Normalization and Circuit Breaker Consistency
Kerentanan: Bypass SSRF melalui multiple trailing dots pada hostname (misal: `localhost..`) and inkonsistensi kunci circuit breaker akibat URL yang tidak ternormalisasi (misal: `api.com` vs `api.com.`).
Pelajaran: Normalisasi hostname harus agresif terhadap variasi trailing dots yang didukung oleh parser URL namun sering dilewati oleh regex sederhana. Menjamin bahwa fungsi validasi mengembalikan string URL kanonik sangat penting agar komponen hilir (seperti circuit breaker) menggunakan identitas yang konsisten.
Pencegahan: Gunakan `.replace(/\.+$/, '')` untuk menghapus seluruh trailing dots. Update objek `URL` with hostname yang telah dinormalisasi and kembalikan hasil `parsed.toString()` dari `validateUrl` untuk memastikan konsistensi di seluruh sistem.

## 2026-03-22 - Exhaustive IPv6 Bitwise Analysis and Unicode Sanitization Refinement
**Kerentanan:** Bypass SSRF melalui blok IPv6 khusus IANA yang kurang umum (seperti Dummy range atau SRv6 SIDs) and bypass sanitasi melalui karakter Unicode filler yang muncul setelah normalisasi.
**Pelajaran:** Analisis berbasis prefix string untuk IPv6 tidak cukup kuat menghadapi variasi kompresi. Penggunaan bitwise pada blok 16-bit yang telah diekspansi memberikan kepastian validasi. Sanitasi Unicode harus mempertimbangkan efek samping dari normalisasi NFKC/NFC yang dapat menghasilkan karakter filler baru.
**Pencegahan:** Gunakan ekspansi IPv6 penuh sebelum validasi bitwise and perbarui regex sanitasi untuk mencakup karakter filler pasca-normalisasi seperti `\u115F`, `\u1160`, `\u3164`, and `\uFFA0`.

## 2026-03-17 - Hardened Unicode Sanitization and IPv6 Analysis
Kerentanan: Bypass sanitasi melalui karakter Unicode yang berubah setelah normalisasi NFKC (misal: `\u3164` menjadi `\u1160`), serta bypass SSRF melalui encoding dot (`%2e`) and alamat IPv6 transisi yang sangat terkompresi atau terekspansi.
Pelajaran: Normalisasi Unicode dapat memperkenalkan karakter baru yang harus masuk dalam daftar blokir. Analisis alamat IP berbasis blok 16-bit jauh lebih aman daripada pencocokan string untuk menangani variasi representasi IPv6.
Pencegahan: Perluas regex sanitasi untuk mencakup codepoint hasil normalisasi NFKC. Implementasikan ekspansi penuh alamat IPv6 ke blok 16-bit dalam `isPrivateIP` untuk deteksi format transisi (mapped, compatible, NAT64) yang deterministik. Gunakan loop untuk membersihkan trailing dots and encodingnya secara tuntas di `validateUrl`.

## 2026-03-19 - Hardened Hostname Normalization and IPv6 Brackets
Kerentanan: Bypass filter SSRF melalui penggunaan karakter Unicode homoglyph (seperti circled numbers) dalam IP atau hostname yang mungkin tidak ternormalisasi secara konsisten oleh parser URL bawaan, serta bypass melalui manipulasi kurung siku IPv6 (misal: `[::1]extra`).
Pelajaran: Parser URL bawaan runtime (Node.js) memberikan perlindungan dasar, tetapi normalisasi eksplisit (NFKC) pada hostname sebelum pengecekan logika keamanan sangat penting untuk determinisme. Validasi format kurung siku IPv6 harus dilakukan secara manual jika parser URL terlalu permisif atau tidak konsisten.
Pencegahan: Terapkan `normalize('NFKC')` pada hostname di `validateUrl` sebelum melakukan pengecekan `localhost` atau IP. Gunakan validasi kurung siku yang ketat (start/end) and larang karakter tambahan setelah kurung tutup.

## 2026-03-21 - Refined Hostname Normalization and IPv6 Validation
Kerentanan: Potensi bypass SSRF melalui urutan normalisasi yang tidak tepat (trailing dots dihapus sebelum normalisasi NFKC) and validasi kurung siku IPv6 yang kurang ketat terhadap karakter tambahan di tengah hostname.
Pelajaran: Urutan normalisasi sangat krusial; NFKC harus dilakukan pertama kali untuk menetralisir homoglyph sebelum logika pembersihan hostname lainnya diterapkan. Validasi struktur (seperti kurung siku) harus mencakup seluruh string hostname untuk mencegah penyelundupan host.
Pencegahan: Pastikan `normalize('NFKC')` dilakukan di awal `validateUrl`. Perketat deteksi kurung siku untuk memastikan format `[addr]` murni tanpa karakter tambahan di depan, di belakang, atau di dalam.

## 2026-03-23 - Hardened Trailing Dot Stripping and IPv6 Bracket Enforcement
Kerentanan: Bypass SSRF melalui kombinasi trailing dots dan encoding `%2e` yang tidak tuntas dibersihkan, serta bypass melalui format hostname IPv6 yang tidak standar (seperti `[::1].example.com`).
Pelajaran: Pembersihan trailing dots harus dilakukan secara menyeluruh dan mencakup seluruh variasi encoding yang mungkin muncul setelah normalisasi. Validasi kurung siku IPv6 harus eksklusif; jika hostname dimulai dengan `[`, ia tidak boleh memiliki karakter apa pun setelah `]`.
Pencegahan: Gunakan regex `/[.%2e]+$/i` dalam loop pembersihan hostname di `validateUrl`. Terapkan pengecekan ketat `startsWith('[')` and `endsWith(']')` untuk hostname yang mengandung kurung siku untuk memastikan format yang valid dan aman.

## 2026-03-26 - Hardened Circuit Breaker and Streaming Response Size Enforcement
Kerentanan: DoS terhadap circuit breaker melalui client errors (4xx) yang dipicu secara sengaja, serta DoS melalui payload respon yang sangat besar tanpa header `Content-Length`.
Pelajaran: Circuit breaker harus membedakan antara kegagalan host (5xx, network error) dan kegagalan permintaan (4xx) untuk mencegah penyerang "mematikan" akses ke host tertentu. Pembatasan ukuran respon harus ditegakkan di tingkat stream, bukan hanya melalui header metadata yang tidak tepercaya.
Pencegahan: Hanya catat kegagalan circuit breaker untuk error 5xx, 429, atau network/timeout. Gunakan wrapper `ReadableStream` untuk memantau jumlah byte yang dibaca secara real-time dan hentikan stream jika melebihi `env.MAX_RESPONSE_SIZE`.

## 2026-03-28 - Hardened IPv6 Masking and Stream Timeout Protection
Kerentanan: Kebocoran alamat IPv4-mapped IPv6 dalam log akibat overlapping regex, serta DoS melalui "slow streaming" yang melewati batas timeout awal fetch.
Pelajaran: Masking PII harus diprioritaskan dari yang paling spesifik (IPv6) ke yang paling umum (IPv4) untuk mencegah masking parsial. Timeout pada level fetch hanya menjamin pengiriman request; perlindungan terhadap body consumption harus ditegakkan secara manual pada level stream.
Pencegahan: Gunakan urutan masking IPv6 sebelum IPv4 di `sanitizeOutput`. Tambahkan event listener `abort` pada wrapper `ReadableStream` di `safeFetch` untuk memastikan pembatalan stream saat timeout tercapai.
