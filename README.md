# ShardLock

**Open-source parental control and screen-time manager for Windows — by [NullShard](https://github.com/nullsh4ard/shardlock).**

ShardLock keeps the desktop experience clean and focused:
- **Desktop Client (`ShardLock.exe`)**: Shows remaining screen time today, active app limits, and an **Ask for More Time** button. Includes a **Parent** button to access both local Wi-Fi controls and E2EE Remote Access.
- **Local Parent Web Dashboard (`http://127.0.0.1:8443` / LAN IP)**: PIN-protected dashboard accessible on your local network, with automatic multi-device Wi-Fi switching.
- **Remote Control (`v0.2.0` — Zero Accounts, End-to-End Encrypted)**: Pair your phone from anywhere in the world using a **Pairing Code (`SHARD-XXXX-XXXX`) + Parent PIN** via QR code. All messages are encrypted end-to-end with **AES-256-GCM** (PBKDF2-SHA256 key derivation).

---

## Key Features
- **Accurate Screen-Time Tracking:**
  - Viewing the Windows Desktop or ShardLock itself never consumes screen time.
  - Active usage in any other application counts toward the daily limit.
  - Idle time (`>= 60s`) pauses automatically unless active media playback (`WASAPI` audio or fullscreen media) is detected.
  - Monotonic clock tracking prevents resetting limits by changing the Windows clock.
- **Real App & Website Enforcement:**
  - Tracks apps used today automatically and blocks restricted apps by path, filename, SHA-256 hash, and PE metadata.
  - Blocks disallowed websites via hosts filtering and browser title enforcement.
  - Locks the screen when the daily limit or bedtime schedule is reached, with Parent PIN unlock and child time-request support.
- **Zero-Knowledge E2EE Remote Control:**
  - No accounts, no email/password, no database on the relay, and no secret API keys in the repository.
  - The relay only sees `SHA256(PairingCode)` room IDs and forwards opaque AES-256-GCM encrypted envelopes.
  - QR URLs store `#code=...` strictly in the URL hash fragment so the Pairing Code is never sent in HTTP headers.
  - Includes replay protection (`±120s` timestamp window + message ID tracking) and 5-attempt rate-limiting.

---

## Workspace Layout
- `crates/shardlock-core` — Domain models, SQLite (WAL mode), Argon2id PIN hashing & rate limiter, DPAPI config encryption, E2EE PBKDF2 + AES-256-GCM crypto, monotonic clock + SNTP, and Named Pipe IPC.
- `crates/shardlock-service` — Background tracker, app/website enforcement engine, LAN discovery, outbound E2EE WebSocket client (`remote_relay.rs`), and Axum Parent Web Dashboard.
- `crates/shardlock-watchdog` — Companion process monitor crate.
- `crates/shardlock-updater` — Standalone updater and Start Menu installer.
- `apps/desktop` — Tauri v2 + React + TypeScript + Tailwind CSS desktop client with Remote Access QR modal.
- `relay` — Minimal Cloudflare Workers + Durable Objects WebSocket relay (`wrangler.toml`, `src/index.ts`).
- `web-remote` — Mobile-first PWA (`React` + `Tailwind` + `Web Crypto API`) ready for GitHub Pages.

---

## Self-Hosting Remote Control (2-Minute Free Tier Setup)

Anyone can deploy their own private E2EE relay and mobile web interface in minutes on free tiers:

### 1. Deploy the Cloudflare Worker Relay (`relay/`)
1. Install Node.js 20+ and log in to Cloudflare:
   ```powershell
   cd relay
   npm install
   npx wrangler login
   ```
2. Deploy to Cloudflare Workers Free Tier (`new_sqlite_classes` Durable Objects):
   ```powershell
   npm run deploy
   ```
3. Copy your deployed `wss://<your-worker>.workers.dev` URL and paste it in **ShardLock → Parent → Remote Access → Self-Hosting & Relay Settings**.

### 2. Deploy the Mobile PWA (`web-remote/`) to GitHub Pages
- Enable **GitHub Pages → Source: GitHub Actions** in your repository settings.
- `.github/workflows/pages.yml` automatically builds and deploys `web-remote/` on pushes to `main`.
- You can also host `web-remote/dist/` on any static host and set its URL under **Mobile Web URL** in ShardLock.

---

## Development Commands

```powershell
# Generate native app and uninstaller icons
node scripts/generate-icons.mjs

# Run all workspace tests
cargo test --workspace

# Build the desktop UI & web remote PWA
cd apps/desktop; npm.cmd install; npm.cmd run build
cd ..\..\web-remote; npm.cmd install; npm.cmd run build

# Build release binaries and NSIS installer (ShardLock-Setup.exe)
cargo build --release -p shardlock-service -p shardlock-watchdog -p shardlock-updater
cd apps/desktop
npx.cmd tauri build --bundles nsis --config src-tauri/tauri.release.conf.json
```

Default initial Parent PIN: `0000` (stored strictly as an Argon2id hash, rate-limited for 5 minutes after 5 failed attempts, and changeable in Parent Dashboard → Settings).

---

## License

Created by **NullShard** • Open-Source Software ([MIT License](LICENSE)).
