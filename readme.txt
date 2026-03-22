================================================================================
                        CANTOR8 MULTI-ACCOUNT SWAP BOT
================================================================================

Bot otomatis untuk swap CC <-> USDCX di platform Cantor8.
Support multi-akun dengan dashboard real-time.

================================================================================
                              PERSYARATAN
================================================================================

- Node.js v18 atau lebih baru
- NPM (Node Package Manager)

================================================================================
                               INSTALASI
================================================================================

1. Install dependencies:
   npm install

2. Copy dan rename file template:
   - config_tmp.json  -> config.json
   - accounts_tmp.txt -> accounts.json
   - proxy_tmp.txt    -> proxy.txt (opsional)

3. Edit accounts.json:
   Masukkan mnemonic phrase 24 kata, satu akun per baris.
   
   Contoh isi accounts.json:
   word1 word2 word3 ... word24
   word1 word2 word3 ... word24

4. Edit config.json sesuai kebutuhan (opsional)

================================================================================
                            MENJALANKAN BOT
================================================================================

node index.js

================================================================================
                           KONFIGURASI (config.json)
================================================================================

swap:
  - rounds          : Jumlah round swap per akun (default: 1000)
  - delay_seconds   : Delay antar swap dalam detik (default: 5)
  - min_amount      : Jumlah CC minimum per swap (default: 26)

background_refresh:
  - enabled         : Aktifkan refresh balance otomatis
  - interval_seconds: Interval refresh dalam detik

stagger_delay_seconds: Delay antar start akun (default: 3)

================================================================================
                              DASHBOARD INFO
================================================================================

Contoh tampilan:
  
  Acc 1
    CC: 46.69  USDCx: 0.0000  Up: 23m08s
    Swaps: 4  CC->U:2/1000 U->CC:2/0
    184.02CC $2213 975tx #1718  Dtx:+1 Drew:+0.51CC

Keterangan:
  - CC/USDCx     : Balance saat ini
  - Up           : Uptime akun
  - Swaps        : Total swap yang berhasil
  - CC->U        : Jumlah swap CC ke USDCX / target
  - U->CC        : Jumlah swap USDCX ke CC (bulk-back)
  - 184.02CC     : Reward bulan ini
  - $2213        : Volume bulan ini
  - 975tx        : Total transaksi bulan ini
  - #1718        : Ranking
  - Dtx          : Perubahan transaksi sejak bot start
  - Drew         : Perubahan reward sejak bot start

================================================================================
                                 CATATAN
================================================================================

- Pastikan akun sudah terdaftar dan terverifikasi di Cantor8
- Minimal balance CC untuk swap adalah sesuai min_amount di config
- Bot akan otomatis bulk-back USDCX ke CC jika CC < min_amount
- Gunakan proxy jika menjalankan banyak akun (opsional)

================================================================================
                               TROUBLESHOOTING  
================================================================================

Q: Bot stuck di "waiting balance"?
A: Balance CC terlalu rendah. Tunggu atau top up CC.

Q: Error "rate limit"?
A: Terlalu banyak request. Bot akan otomatis retry.

Q: Error "insufficient balance"?
A: Balance tidak cukup untuk swap. Tunggu bulk-back selesai.

================================================================================
