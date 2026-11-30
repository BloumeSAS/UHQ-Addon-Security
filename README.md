<div align="center">

# 🛡️ UHQ Security Add-on

**Protect sign-in, sign-up and password reset with device fingerprinting — powered by [BloumeID](https://github.com/BloumeSAS/BloumeID), open source.**

Official free add-on for [UHQ Panel OS](https://github.com/BloumeSAS/UHQ-Panel-OS) — by [Bloume SAS](https://bloume.fr)

[![Release](https://img.shields.io/github/v/release/BloumeSAS/UHQ-Addon-Security?color=f97316)](https://github.com/BloumeSAS/UHQ-Addon-Security/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-online-0ea5e9)](https://uhq-panel-os-docs.bloume.fr/addons/official/security)
[![Video](https://img.shields.io/badge/video-YouTube-red?logo=youtube)](https://youtu.be/kQJuCGh7cV8)
[![BloumeID](https://img.shields.io/npm/v/@bloume/id?label=%40bloume%2Fid&color=635bff)](https://www.npmjs.com/package/@bloume/id)

🇬🇧 English · [🇫🇷 Français](README.fr.md)

</div>

---

## Features

- **BloumeID** ([`@bloume/id`](https://www.npmjs.com/package/@bloume/id)) — 104 browser signals, anti-spoofing and anti-bot probes (the same family of "lie detection" tests as [CreepJS](https://github.com/abrahamjuliot/creepjs)), bundled and open source
- **ThumbmarkJS** and **FingerprintJS** (open source, telemetry off) bundled as extra engines
- Optional **server-side verification**: your self-hosted **BloumeID server** and/or **Fingerprint.com Pro**
- Detects bots and automation (WebDriver, Puppeteer, Playwright…), tampered / anti-detect browsers, virtual machines, Tor
- Limits accounts and sign-ups per device, bans devices
- **Monitor** mode (log only) or **active protection**, administrators never locked out, fail-open policy
- Event log, device list, “Test my browser” page, “Account security” page for every user (their devices)
- Optional “Protected by BloumeID” badge under the forms

## How it works

1. The panel's sign-in / sign-up / password-reset pages load `sdk.js` from the add-on (same origin, no third party by default).
2. The SDK runs the engines and sends the signals to the add-on, which scores the risk (and verifies server-side engines) and returns a **single-use token** (10 min).
3. The panel sends the token with the request and asks the add-on for a decision (`allow`, `flag`, `block`) with the panel API key. Sign-in is checked **after** the password, so a wrong password reveals nothing.

Client-side signals can be forged by a determined attacker: the local engines raise the cost of bots and multi-accounting; for strong guarantees enable a server-side engine.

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

Every user / admin request is verified by the panel (`/api/panel/security/me`). Panel ↔ add-on calls require the panel API key (`X-Panel-Key`, constant-time comparison). Secrets (BloumeID / Fingerprint.com secret keys) are never returned to the browser, and revealed only after the admin's password. Report vulnerabilities privately — see the [UHQ Panel OS security policy](https://github.com/BloumeSAS/UHQ-Panel-OS/blob/main/SECURITY.md).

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

[MIT](LICENSE) © [Bloume SAS](https://bloume.fr) · BloumeID, ThumbmarkJS and FingerprintJS are MIT-licensed.
