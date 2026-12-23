<div align="center">

# 🛡️ UHQ Security Add-on

**Protect sign-in, sign-up and password reset with device fingerprinting — powered by [BloumeID](https://github.com/BloumeSAS/BloumeID), open source.**

Official free add-on for [UHQ Panel OS](https://github.com/BloumeSAS/UHQ-Panel-OS) — by [Bloume SAS](https://bloume.fr)

[![Release](https://img.shields.io/github/v/release/BloumeSAS/UHQ-Addon-Security?color=f97316)](https://github.com/BloumeSAS/UHQ-Addon-Security/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-online-0ea5e9)](https://uhq-panel-os-docs.bloume.fr/addons/official/security)
[![Video](https://img.shields.io/badge/video-YouTube-red?logo=youtube)](https://youtu.be/kQJuCGh7cV8)

🇬🇧 English · [🇫🇷 Français](README.fr.md)

</div>

---

## Features

- **[BloumeID](https://github.com/BloumeSAS/BloumeID) only** — your own self-hosted instance (MIT). No fingerprinting engine or SDK is bundled, no third party is contacted
- **Server-side verification** of every identification with the site's secret key, single-use results (no replay)
- Detects bots and automation, tampered browsers, VPN / Tor / proxy / datacenter networks, and applies BloumeID block rules
- Limits accounts and sign-ups per device, bans devices
- **Monitor** mode (log only) or **active protection**, administrators never locked out, fail-open policy
- Event log, device list, “Test my browser” page, “Account security” page for every user
- Optional “Protected by BloumeID” badge under the forms

## Setup (required)

1. Deploy BloumeID from **https://github.com/BloumeSAS/BloumeID** (Docker Compose / Coolify).
2. In its console, create a **site** and add your panel's domain to the allowed domains.
3. In the panel: **Settings → Extensions → Security (BloumeID)**: instance URL, public key (`bid_pub_…`), secret key (`bid_sec_…`).
4. In **Security (BloumeID) → Test my browser**, run the test.

Without the URL and both keys **nothing is protected**. With keys that never verified successfully, the add-on only observes, so a wrong key or a missing domain cannot lock everyone out.

## How it works

1. The sign-in / sign-up / password-reset pages load `sdk.js` from the add-on, which loads the script of **your** BloumeID instance.
2. BloumeID identifies the browser; the add-on verifies the result server-side with the secret key, scores the risk and returns a **single-use token** (10 min).
3. The panel sends the token with the request and asks for a decision (`allow`, `flag`, `block`) with the panel API key. Sign-in is checked **after** the password.

## Upgrading from 1.x

ThumbmarkJS, FingerprintJS, Fingerprint.com Pro and the offline mode were removed. **After the upgrade, protection stays off until your BloumeID instance is configured.**

## Requirements

- UHQ Panel OS **2.16** or later (sign-in hooks and Settings → Extensions card)
- No other add-on required

## Installation

### Bundled (recommended)

The add-on is included in the UHQ Panel OS image: **Extensions → Security → Enable**. Configure it in **Settings → Extensions → Security (BloumeID)** — like every official add-on, its settings live in the panel settings, not in the add-on page. Follow events and devices in the **Security (BloumeID)** menu.

### Standalone (Docker)

```bash
docker run -d --name uhq-addon-security -p 3110:3110 \
  -e PANEL_URL=https://panel.example.com \
  -e PANEL_API_KEY=your-panel-api-key \
  -v uhq-addon-security:/app/data \
  ghcr.io/bloumesas/uhq-addon-security:latest
```

## Configuration (environment)

| Variable | Description |
|---|---|
| `PORT` | Listening port (default `3110`) |
| `PANEL_URL` | Panel URL (token verification) |
| `PANEL_API_KEY` | Panel API key: panel ↔ add-on calls, backups |
| `DB_PATH` | Data file (JSON) |
| `NODE_ENV` | `production` or `development` |

## Security

Every user / admin request is verified by the panel (`/api/panel/security/me`). Panel ↔ add-on calls require the panel API key (`X-Panel-Key`, constant-time comparison). Secrets (the BloumeID secret key) are never returned to the browser, and revealed only after the admin's password. Report vulnerabilities privately — see the [UHQ Panel OS security policy](https://github.com/BloumeSAS/UHQ-Panel-OS/blob/main/SECURITY.md).

## Development

```bash
npm run install:all
cd api && npm run start:dev   # API :3110
cd web && npm run dev         # Vite dev server
npm run build                 # web app + sdk.js + api
```

## 💛 Sponsors

UHQ Panel OS, its add-ons and BloumeID are free and open source. Sponsors fund test servers, hosting and development time.

<p align="center">
<a href="https://github.com/sponsors/BloumeSAS"><img src="https://uhq-panel-os-docs.bloume.fr/sponsors.svg" alt="Sponsors" width="800" /></a>
</p>

<p align="center">

[![Sponsor](https://img.shields.io/badge/Sponsor-BloumeSAS-ea4aaa?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/BloumeSAS)

</p>

The list updates automatically from [GitHub Sponsors](https://github.com/sponsors/BloumeSAS) — see [all sponsors and tiers](https://uhq-panel-os-docs.bloume.fr/en/sponsors). Contact: sponsor@bloume.fr

## License

[MIT](LICENSE) © [Bloume SAS](https://bloume.fr) · BloumeID is MIT-licensed.
