🇬🇧 **English** | [🇷🇺 Русский](README.ru.md)

# RouteLens

![RouteLens — Firewall Sandbox & Auditor](docs/banner.svg)

[![Latest Release](https://img.shields.io/badge/release-v1.1.0-0969da)](https://github.com/gruzin2552-afk/RouteLens/releases/tag/v1.1.0)
![100% Client-Side](https://img.shields.io/badge/privacy-100%25%20client--side-10b981)
![Formats](https://img.shields.io/badge/formats-MikroTik%20%7C%20iptables%20%7C%20nftables%20%7C%20UFW-06b6d4)
![Languages](https://img.shields.io/badge/i18n-EN%20%7C%20RU-6366f1)
![Zero Backend](https://img.shields.io/badge/backend-none-slate)
![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6)

**Live Demo:** **[https://gruzin2552-afk.github.io/RouteLens/](https://gruzin2552-afk.github.io/RouteLens/)** *(runs right in your browser — nothing to download or install)*

**Like `regex101` for firewalls** — a fast, private, zero-backend browser sandbox to trace packets, audit security holes, and pre-flight firewall changes before touching production.

> **100% Private:** your configs never leave your browser. No servers, no telemetry, no accounts.

## Features

- **Step-by-step Packet Simulator:** trace any virtual packet through real firewall stages with exact `MATCH` / `PASS` / `SKIP` / `DISABLED` / `UNSUPPORTED` reasons (and honest `UNKNOWN` verdicts when an unsupported rule could change the result).
- **Auto-detected formats:** paste exports or upload `.rsc` / `.txt` / `.conf` / `.rules` files from **MikroTik RouterOS** (`/export`), **Linux `iptables`** (`iptables-save`), **`nftables`** (`nft list ruleset`), or **Ubuntu `UFW`** (`ufw status verbose`).
- **One-click Security Audit:** catches exposed management & DB ports (`WinBox`, `SSH`, `Telnet`, `API`, `DNS`, `MySQL`, `PostgreSQL`, `Redis`, `MongoDB`, `RDP`), dead **Shadow Rules**, disabled rules, and missing catch-all `drop`. Respects MikroTik `/ip service` (disabled services, custom ports, and `address=` restrictions).
- **Pre-Flight Sandbox ("What Breaks?"):** reorder, toggle, or add rules and immediately see a `BEFORE vs AFTER` diff with regression warnings (e.g., accidentally locking yourself out of WinBox or SSH).
- **IP Anonymizer ("Mask IPs"):** deterministically replaces real public IPs with RFC 5737 test ranges before sharing configs in chats or forums.
- **Safe CLI Patch Generator:** exports ready-to-paste commands from Pre-Flight with `Safe Mode (Ctrl+X)`, `iptables-apply`, and `nft -c` safety reminders.
- **Built-in RU / EN i18n:** auto-detects browser language with a manual `RU | EN` toggle in the header.

## What's New in v1.1.0

- **Wireshark Daylight UI redesign:** flat, high-contrast light engineering theme by default (no gradients, neon, or glow) with thin borders, clean underlined tabs, and a compact segmented demo bar.
- **Optional Dark Mode (Graphite Console):** one-click light/dark theme toggle in the header, persisted in `localStorage`.
- **Wireshark-style rule trace highlighting:** instant row-level color coding for `MATCH`, `ACCEPT`, `DROP`, `UNKNOWN`, `NAT`, and `UNSUPPORTED` stages.
- **Updated docs & assets:** refreshed flat SVG banners, Simulator & Pre-Flight screenshots, and OpenGraph preview.

Previous `v1.0.5` highlights included MikroTik `/ip service` support, `iptables *mangle` isolation, `nftables` non-terminal statements (`mark`/`notrack`/`queue`), fail-closed CLI patch deletions, and `UFW` `OUT`/`(v6)` notices. Full release history: [GitHub Releases](https://github.com/gruzin2552-afk/RouteLens/releases).

## Screenshots

![Packet Simulator](docs/screenshot-simulator.png)

![Pre-Flight Sandbox](docs/screenshot-preflight.png)

## Why RouteLens? (Comparison)

| Tool | Browser / Local | Formats | Packet Sim + NAT | Security Audit | Pre-Flight Diff + CLI Patch | Mask IPs |
|---|:---:|---|:---:|:---:|:---:|:---:|
| **`routeros-firewall-visualizer`** | Yes | MikroTik only | No (diagram only) | No | No | No |
| **`iptables-sim`** | Yes | `iptables` only | Basic (learning) | No | No | No |
| **`iptables_interactive_scheme`** | Yes | `iptables` only | No (cheat sheet) | No | No | No |
| **`fwscope`** | Offline | `nftables`, OpenWrt, UFW | Partial (`what-if`) | Basic | No patches | No |
| **Tufin / AlgoSec / FireMon** | Enterprise server | Cisco, Fortinet, Palo Alto | Yes | Yes | Yes ($30k+/yr) | — |
| **RouteLens** | **Yes (100% local)** | **MikroTik, `iptables`, `nftables`, `UFW`** | **Yes (with NAT)** | **Yes** | **Yes** | **Yes** |

## How to Load Your Own Config (Step-by-Step)

### Step 1 — Export config from your device

- **MikroTik (RouterOS v7):** open **WinBox → New Terminal** and run:
  ```routeros
  /export show-sensitive=no
  ```
  *(Or save to a file: `/export file=myconfig show-sensitive=no` and download `myconfig.rsc` from the **Files** menu.)*
- **MikroTik (RouterOS v6):**
  ```routeros
  /export hide-sensitive
  ```
  *(Or save to a file: `/export file=myconfig hide-sensitive`.)*
- **Linux / OpenWrt / ASUS Merlin (`iptables`):**
  ```bash
  sudo iptables-save
  # or save to a file:
  sudo iptables-save > rules.txt
  ```
- **Linux / OpenWrt (`nftables`):**
  ```bash
  sudo nft list ruleset
  # or save to a file:
  sudo nft list ruleset > nft.conf
  ```
- **Ubuntu / Debian (`UFW`):**
  ```bash
  sudo ufw status verbose
  ```

### Step 2 — Load it into RouteLens (2 ways)

Open **[https://gruzin2552-afk.github.io/RouteLens/](https://gruzin2552-afk.github.io/RouteLens/)** and pick either option in the **Firewall Config** panel on the left:

1. **Paste text (`Ctrl+V`):** click the trash icon to clear the box and paste your copied export output.
2. **Upload or Drag & Drop a file:** click **Upload file** (or drag a `.rsc`, `.txt`, `.conf`, or `.rules` file directly onto the editor box).

The format (`MikroTik` / `iptables` / `nftables` / `UFW`) is detected automatically — nothing is uploaded to any server.

### Step 3 — Test safely

- Build a test packet (or click a preset) on the **Packet Simulator** tab to inspect every rule.
- Check the **Security Audit** tab for exposed ports, shadow rules, and missing `drop` rules.
- Tweak, reorder, or add rules in **Pre-Flight** to catch regressions and export safe CLI commands.
- Click **Mask IPs** before sharing your config with colleagues or on forums.

## Packet Flow

```text
[Packet] ─► RAW (prerouting) ─► NAT (dstnat) ─► Routing Decision
                                                   ├─ to router ──► FILTER (input)
                                                   └─ transit   ──► FILTER (forward) ─► NAT (srcnat / masquerade)
```

## Local & Self-Hosting

```bash
git clone https://github.com/gruzin2552-afk/RouteLens.git
cd RouteLens
npm install
npm test
npm run build
```

Serve the static `dist/` folder with any web server (e.g., Nginx) for air-gapped or internal networks. For development, run `npm run dev`.

## Contributing / Share Edge Cases

Want support for your firewall scenario faster (e.g., `mangle` + routing tables, `IPv6 firewall`, or any rule returning `UNKNOWN`)? Open an issue with a minimal **sanitized** snippet (1–2 rules per section), a test packet, and the expected verdict:

- [Open a Firewall Config Case issue](https://github.com/gruzin2552-afk/RouteLens/issues/new/choose) *(use the **Mask IPs** button before pasting)*
