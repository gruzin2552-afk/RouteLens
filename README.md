🇬🇧 **English** | [🇷🇺 Русский](README.ru.md)

# RouteLens

![100% Client-Side](https://img.shields.io/badge/privacy-100%25%20client--side-10b981)
![Formats](https://img.shields.io/badge/formats-MikroTik%20%7C%20iptables%20%7C%20nftables%20%7C%20UFW-06b6d4)
![Languages](https://img.shields.io/badge/i18n-EN%20%7C%20RU-6366f1)
![Zero Backend](https://img.shields.io/badge/backend-none-slate)

**Like `regex101` for firewalls** — a fast, private, zero-backend browser sandbox to trace packets, audit security holes, and pre-flight firewall changes before touching production.

> **100% Private:** your configs never leave your browser. No servers, no telemetry, no accounts.

## Features

- **Step-by-step Packet Simulator:** trace any virtual packet through real firewall stages with exact `MATCH` / `PASS` / `SKIP` / `DISABLED` reasons.
- **Auto-detected formats:** paste exports from **MikroTik RouterOS** (`/export`), **Linux `iptables`** (`iptables-save`), **`nftables`** (`nft list ruleset`), or **Ubuntu `UFW`** (`ufw status verbose`).
- **One-click Security Audit:** catches exposed management & DB ports (`WinBox`, `SSH`, `Telnet`, `API`, `DNS`, `MySQL`, `PostgreSQL`, `Redis`, `MongoDB`, `RDP`), dead **Shadow Rules**, disabled rules, and missing catch-all `drop`.
- **Pre-Flight Sandbox ("What Breaks?"):** reorder, toggle, or add rules and immediately see a `BEFORE vs AFTER` diff with regression warnings (e.g., accidentally locking yourself out of WinBox or SSH).
- **IP Anonymizer ("Mask IPs"):** deterministically replaces real public IPs with RFC 5737 test ranges before sharing configs in chats or forums.
- **Safe CLI Patch Generator:** exports ready-to-paste commands from Pre-Flight with `Safe Mode (Ctrl+X)`, `iptables-apply`, and `nft -c` safety reminders.
- **Built-in RU / EN i18n:** auto-detects browser language with a manual `RU | EN` toggle in the header.

## Packet Flow

```text
[Packet] ─► RAW (prerouting) ─► NAT (dstnat) ─► Routing Decision
                                                   ├─ to router ──► FILTER (input)
                                                   └─ transit   ──► FILTER (forward) ─► NAT (srcnat / masquerade)
```

## Quick Start (Local)

```bash
npm install
npm test
npm run build
npm run dev
```

## Deploy to GitHub Pages (Free)

1. Create an empty repository on GitHub (e.g., `routelens`).
2. Push your code:
   ```bash
   git remote add origin https://github.com/<USERNAME>/routelens.git
   git push -u origin main
   ```
3. Go to **Settings → Pages → Source: GitHub Actions**.

The included workflow [.github/workflows/deploy.yml](.github/workflows/deploy.yml) automatically runs tests, builds `./dist`, and deploys it.

## Deploy to Cloudflare Pages (No Git)

Run `npm run build` and drag-and-drop the `dist/` folder into **Cloudflare Dashboard → Workers & Pages → Create → Pages → Upload assets**.
