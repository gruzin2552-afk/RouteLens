---
name: Firewall Config Case
about: Share a minimal sanitized config snippet for a missing feature or UNKNOWN verdict
title: "[Case] "
labels: enhancement
---

> **Privacy reminder / Напоминание о приватности:** Remove real public IPs, passwords, serial numbers, and usernames — you can use the **Mask IPs** button in RouteLens before pasting.

### 1. Minimal sanitized config snippet (1–2 rules per section)
*Минимальный обезличенный фрагмент конфига (например, `mangle` + routing tables, `IPv6 firewall`, или любой кейс с вердиктом `UNKNOWN`).*

```text
# Paste snippet here
```

### 2. Test packet
*Параметры тестового пакета: `srcIp`, `dstIp`, `protocol`, `dstPort`, `inInterface`, `connectionState`.*

- Source IP:
- Destination IP:
- Protocol / Port:
- In-interface:
- Connection state:

### 3. Expected verdict & why
*Какой вердикт должен быть (`ACCEPT` / `DROP` / `NAT`) и почему.*

- Expected:
- Reason:
