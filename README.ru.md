[🇬🇧 English](README.md) | 🇷🇺 **Русский**

# RouteLens

![RouteLens — Песочница и аудитор фаерволов](docs/banner-ru.svg)

![100% Локально](https://img.shields.io/badge/приватность-100%25%20в%20браузере-10b981)
![Форматы](https://img.shields.io/badge/форматы-MikroTik%20%7C%20iptables%20%7C%20nftables%20%7C%20UFW-06b6d4)
![Языки](https://img.shields.io/badge/язык-RU%20%7C%20EN-6366f1)
![Без бэкенда](https://img.shields.io/badge/бэкенд-не%20нужен-slate)

**Онлайн-демо:** **[https://gruzin2552-afk.github.io/RouteLens/](https://gruzin2552-afk.github.io/RouteLens/)** *(работает прямо в браузере — ничего скачивать и устанавливать не нужно)*

**Аналог `regex101` для фаерволов** — быстрая, приватная браузерная песочница для симуляции пути пакета, авто-аудита дыр безопасности и проверки изменений (Pre-Flight) до их применения на живом роутере или сервере.

> **100% приватность:** конфиги никуда не отправляются. Всё парсится и считается прямо в вашем браузере.

## Возможности

- **Пошаговый симулятор пакета:** показывает точный путь виртуального пакета с причинами `MATCH` / `PASS` / `SKIP` / `DISABLED` на каждом правиле.
- **Автоопределение формата:** понимает вставку текста и загрузку файлов `.rsc` / `.txt` / `.conf` / `.rules` из **MikroTik RouterOS** (`/export`), **Linux `iptables`** (`iptables-save`), **`nftables`** (`nft list ruleset`) и **Ubuntu `UFW`** (`ufw status verbose`).
- **Авто-аудит безопасности:** находит открытые наружу порты управления и БД (`WinBox`, `SSH`, `Telnet`, `API`, `DNS`, `MySQL`, `PostgreSQL`, `Redis`, `MongoDB`, `RDP`), мёртвые правила (**Shadow Rules**), забытые отключённые правила и отсутствие закрывающего `drop`.
- **Pre-Flight («Что сломается?»):** двигайте, отключайте или добавляйте правила и сразу смотрите Diff `ДО vs ПОСЛЕ` с красным предупреждением о регрессиях (например, если вы случайно отрезали себе WinBox или SSH).
- **«Замазать IP»:** детерминированная замена реальных публичных IP на тестовые адреса RFC 5737 перед отправкой конфига в чат или на форум.
- **Безопасный CLI-патч:** генерирует готовые команды из Pre-Flight с подсказками про `Safe Mode (Ctrl+X)`, `iptables-apply` и `nft -c`.
- **Поддержка RU / EN:** автоматически подхватывает язык браузера, плюс ручной переключатель `RU | EN` в шапке.

## Скриншоты

![Симулятор пакета](docs/screenshot-simulator.png)

![Песочница Pre-Flight](docs/screenshot-preflight.png)

## Чем RouteLens лучше аналогов

| Проект | В браузере / локально | Форматы | Симулятор пакета + NAT | Авто-аудит дыр | Pre-Flight Diff + CLI-патч | «Замазать IP» |
|---|:---:|---|:---:|:---:|:---:|:---:|
| **`routeros-firewall-visualizer`** | Да | Только MikroTik | Нет (только схема) | Нет | Нет | Нет |
| **`iptables-sim`** | Да | Только `iptables` | Базовый (учебный) | Нет | Нет | Нет |
| **`iptables_interactive_scheme`** | Да | Только `iptables` | Нет (шпаргалка) | Нет | Нет | Нет |
| **`fwscope`** | Офлайн | `nftables`, OpenWrt, UFW | Частично (`what-if`) | Базовый | Нет патчей | Нет |
| **Tufin / AlgoSec / FireMon** | Enterprise-сервер | Cisco, Fortinet, Palo Alto | Да | Да | Да (от $30k/год) | — |
| **RouteLens** | **Да (100% локально)** | **MikroTik, `iptables`, `nftables`, `UFW`** | **Да (с NAT)** | **Да** | **Да** | **Да** |

## Как загрузить свой конфиг (пошаговая инструкция)

### Шаг 1 — Выгрузи конфиг со своего устройства

- **MikroTik (RouterOS v7):** открой **WinBox → New Terminal** и выполни:
  ```routeros
  /export show-sensitive=no
  ```
  *(Или сохрани в файл: `/export file=myconfig show-sensitive=no` и скачай `myconfig.rsc` из вкладки **Files**.)*
- **MikroTik (RouterOS v6):**
  ```routeros
  /export hide-sensitive
  ```
  *(Или сохрани в файл: `/export file=myconfig hide-sensitive`.)*
- **Linux / OpenWrt / ASUS Merlin (`iptables`):**
  ```bash
  sudo iptables-save
  # или сразу в файл:
  sudo iptables-save > rules.txt
  ```
- **Linux / OpenWrt (`nftables`):**
  ```bash
  sudo nft list ruleset
  # или сразу в файл:
  sudo nft list ruleset > nft.conf
  ```
- **Ubuntu / Debian (`UFW`):**
  ```bash
  sudo ufw status verbose
  ```

### Шаг 2 — Загрузи конфиг в RouteLens (2 способа)

Открой **[https://gruzin2552-afk.github.io/RouteLens/](https://gruzin2552-afk.github.io/RouteLens/)** и в левой панели **«Конфиг фаервола»** выбери удобный способ:

1. **Вставить текст (`Ctrl+V`):** нажми значок корзины, чтобы очистить поле, и вставь скопированный вывод команды.
2. **Загрузить файл:** нажми кнопку **«Загрузить файл»** или просто перетащи файл `.rsc`, `.txt`, `.conf` или `.rules` мышкой прямо в окно редактора.

Формат (`MikroTik` / `iptables` / `nftables` / `UFW`) определится автоматически — файлы читаются локально и никуда не отправляются.

### Шаг 3 — Проверяй безопасно

- Задай тестовый пакет (или нажми готовый пресет) на вкладке **«Симулятор пакета»**, чтобы увидеть срабатывание каждого правила.
- Открой вкладку **«Аудит безопасности»**, чтобы найти открытые порты, мёртвые правила и отсутствие закрывающего `drop`.
- Двигай или добавляй правила во вкладке **«Pre-Flight»**, чтобы проверить, не сломается ли доступ, и скопировать безопасные CLI-команды.
- Перед отправкой конфига коллегам или на форум нажми **«Замазать IP»**.

## Путь пакета

```text
[Пакет] ─► RAW (prerouting) ─► NAT (dstnat) ─► Маршрутизация
                                                  ├─ к роутеру ──► FILTER (input)
                                                  └─ транзитом ──► FILTER (forward) ─► NAT (srcnat / masquerade)
```

## Локальный запуск

```bash
npm install
npm test
npm run build
npm run dev
```

## Деплой на GitHub Pages (бесплатно)

1. Создай пустой репозиторий на GitHub (например, `routelens`).
2. Отправь код:
   ```bash
   git remote add origin https://github.com/<USERNAME>/routelens.git
   git push -u origin main
   ```
3. В настройках репозитория выбери **Settings → Pages → Source: GitHub Actions**.

Workflow [.github/workflows/deploy.yml](.github/workflows/deploy.yml) автоматически прогонит тесты, соберёт `dist/` и выложит сайт в интернет.

## Деплой на Cloudflare Pages (без Git)

Выполни `npm run build` и перетащи папку `dist/` в **Cloudflare Dashboard → Workers & Pages → Create → Pages → Upload assets**.
