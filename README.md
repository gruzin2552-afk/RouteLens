# RuleTrace

Локальный браузерный симулятор, аудитор безопасности и Pre-Flight песочница для фаерволов **MikroTik RouterOS**, **Linux `iptables`**, **`nftables`** и **Ubuntu `UFW`**.

**100% client-side:** конфиги никуда не отправляются — всё парсится и считается прямо в вашем браузере.

## Возможности
- **Симулятор пути пакета:** `RAW (prerouting) → NAT (dstnat) → Маршрутизация → FILTER (input/forward) → NAT (srcnat)`.
- **Автоопределение формата:** MikroTik `/export`, `iptables-save`, `nft list ruleset`, `ufw status verbose`.
- **Авто-аудит безопасности:** открытые наружу порты управления и БД (WinBox, SSH, Telnet, API, DNS, MySQL, PostgreSQL, Redis, MongoDB, RDP), перекрытые правила (`Shadow Rules`), отключённые правила и отсутствие закрывающего `drop`.
- **Pre-Flight («Что сломается?»):** двигайте, отключайте или добавляйте правила — сразу видно Diff `ДО vs ПОСЛЕ` и регрессии.
- **«Замазать IP»:** детерминированная замена реальных публичных IP на тестовые адреса RFC 5737 перед отправкой конфига в чат или на форум.
- **Безопасный CLI-патч:** генерация готовых команд из Pre-Flight с подсказкой про `Safe Mode`, `iptables-apply` и `nft -c`.

## Локальный запуск

```bash
npm install
npm test
npm run build
npm run dev
```

## Деплой на GitHub Pages (бесплатно)

1. Создай пустой репозиторий на GitHub (например, `ruletrace`).
2. Выполни в папке проекта:
   ```bash
   git remote add origin https://github.com/<USERNAME>/ruletrace.git
   git push -u origin main
   ```
3. В настройках репозитория: **Settings → Pages → Source: GitHub Actions**.

Workflow [.github/workflows/deploy.yml](.github/workflows/deploy.yml) автоматически прогонит тесты, соберёт проект и выложит его в интернет.

## Деплой на Cloudflare Pages (без Git)

Выполни `npm run build` и перетащи папку `dist/` в **Cloudflare Dashboard → Workers & Pages → Create → Upload assets**.
