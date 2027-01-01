[🇬🇧 English](README.md) | 🇷🇺 **Русский**

# RouteLens

![RouteLens — Песочница и аудитор фаерволов](docs/banner-ru.svg)

[![Последний релиз](https://img.shields.io/badge/релиз-v1.1.0-0969da)](https://github.com/gruzin2552-afk/RouteLens/releases/tag/v1.1.0)
![100% Локально](https://img.shields.io/badge/приватность-100%25%20в%20браузере-10b981)
![Форматы](https://img.shields.io/badge/форматы-MikroTik%20%7C%20iptables%20%7C%20nftables%20%7C%20UFW-06b6d4)
![Языки](https://img.shields.io/badge/язык-RU%20%7C%20EN-6366f1)
![Без бэкенда](https://img.shields.io/badge/бэкенд-не%20нужен-slate)
![License: MIT](https://img.shields.io/badge/license-MIT-3b82f6)

**Онлайн-демо:** **[https://gruzin2552-afk.github.io/RouteLens/](https://gruzin2552-afk.github.io/RouteLens/)** *(работает прямо в браузере — ничего скачивать и устанавливать не нужно)*

**Аналог `regex101` для фаерволов** — быстрая, приватная браузерная песочница для симуляции пути пакета, авто-аудита дыр безопасности и проверки изменений (Pre-Flight) до их применения на живом роутере или сервере.

> **100% приватность:** конфиги никуда не отправляются. Всё парсится и считается прямо в вашем браузере.

## Возможности

- **Пошаговый симулятор пакета:** показывает точный путь виртуального пакета с причинами `MATCH` / `PASS` / `SKIP` / `DISABLED` / `UNSUPPORTED` на каждом правиле (и честный вердикт `UNKNOWN`, если неподдерживаемое правило может изменить результат).
- **Автоопределение формата:** понимает вставку текста и загрузку файлов `.rsc` / `.txt` / `.conf` / `.rules` из **MikroTik RouterOS** (`/export`), **Linux `iptables`** (`iptables-save`), **`nftables`** (`nft list ruleset`) и **Ubuntu `UFW`** (`ufw status verbose`).
- **Авто-аудит безопасности:** находит открытые наружу порты управления и БД (`WinBox`, `SSH`, `Telnet`, `API`, `DNS`, `MySQL`, `PostgreSQL`, `Redis`, `MongoDB`, `RDP`), мёртвые правила (**Shadow Rules**), забытые отключённые правила и отсутствие закрывающего `drop`. Учитывает MikroTik `/ip service` (отключённые сервисы, нестандартные порты и ограничения `address=`).
- **Pre-Flight («Что сломается?»):** двигайте, отключайте или добавляйте правила и сразу смотрите Diff `ДО vs ПОСЛЕ` с красным предупреждением о регрессиях (например, если вы случайно отрезали себе WinBox или SSH).
- **«Замазать IP»:** детерминированная замена реальных публичных IP на тестовые адреса RFC 5737 перед отправкой конфига в чат или на форум.
- **Безопасный CLI-патч:** генерирует готовые команды из Pre-Flight с подсказками про `Safe Mode (Ctrl+X)`, `iptables-apply` и `nft -c`.
- **Поддержка RU / EN:** автоматически подхватывает язык браузера, плюс ручной переключатель `RU | EN` в шапке.

## Что нового в v1.1.0

- **Редизайн интерфейса Wireshark Daylight:** плоская, контрастная светлая инженерная тема по умолчанию (без градиентов, неона и глянца) с тонкими рамками, плоскими вкладками и компактной панелью демо-конфигов.
- **Опциональная тёмная тема (Graphite Console):** переключатель светлой/тёмной темы в шапке с сохранением выбора в `localStorage`.
- **Wireshark-подсветка трассировки:** мгновенное цветокодирование строк `MATCH`, `ACCEPT`, `DROP`, `UNKNOWN`, `NAT` и `UNSUPPORTED`.
- **Обновлённые материалы репозитория:** новые плоские SVG-баннеры, свежие скриншоты `Packet Simulator` и `Pre-Flight` и обновлённое OpenGraph-превью.

В предыдущем `v1.0.5` добавлены поддержка `/ip service`, изоляция `iptables *mangle`, нетерминальные правила `nftables` (`mark`/`notrack`/`queue`), fail-closed удаления в CLI-патчах и уведомления о `UFW` `OUT`/`(v6)`. Полная история релизов: [GitHub Releases](https://github.com/gruzin2552-afk/RouteLens/releases).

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

## Локальный запуск и Self-Hosting

```bash
git clone https://github.com/gruzin2552-afk/RouteLens.git
cd RouteLens
npm install
npm test
npm run build
```

Готовую статическую папку `dist/` можно положить на любой веб-сервер (например, Nginx) для работы в закрытой корпоративной сети. Для разработки используй `npm run dev`.

## Как помочь проекту

Хочешь, чтобы поддержка твоего сценария появилась быстрее (например, `mangle` + таблицы маршрутизации, `IPv6 firewall` или любой кейс с вердиктом `UNKNOWN`)? Создай Issue с минимальным **обезличенным** фрагментом (1–2 правила на секцию), тестовым пакетом и ожидаемым вердиктом:

- [Предложить кейс на GitHub](https://github.com/gruzin2552-afk/RouteLens/issues/new/choose) *(перед отправкой нажми **«Замазать IP»**)*
