import { useState } from 'react';
import {
  BookOpen,
  Terminal,
  Copy,
  Check,
  ArrowRight,
  Play,
  ShieldAlert,
  GitCompareArrows,
  Lock,
  Lightbulb,
} from 'lucide-react';
import type { Locale } from '../i18n';

export type HelpScenario = 'dstnat' | 'leaky-audit' | 'preflight';

interface HelpGuidePanelProps {
  locale: Locale;
  onRunScenario: (scenario: HelpScenario) => void;
}

const EXPORT_COMMANDS = [
  {
    id: 'v7',
    label: 'RouterOS v7 (рекомендуется)',
    labelEn: 'RouterOS v7 (recommended)',
    command: '/export show-sensitive=no',
    note: 'Выгружает интерфейсы, IP-адреса, списки и весь фаервол без паролей и ключей.',
    noteEn: 'Exports interfaces, IP addresses, lists, and firewall rules without secrets.',
  },
  {
    id: 'v6',
    label: 'RouterOS v6',
    labelEn: 'RouterOS v6',
    command: '/export hide-sensitive',
    note: 'То же самое для более старой 6-й версии RouterOS.',
    noteEn: 'Same export command for RouterOS v6.',
  },
  {
    id: 'fw-only',
    label: 'Только фаервол MikroTik',
    labelEn: 'MikroTik firewall only',
    command: '/ip firewall export',
    note: 'Подходит для быстрой проверки, но лучше добавить /interface list, /ip address и /ip service, чтобы симулятор точнее различал input/forward и учитывал отключённые сервисы и порты.',
    noteEn: 'Quick export, though including /interface list, /ip address, and /ip service improves input/forward accuracy and accounts for disabled services and custom ports.',
  },
  {
    id: 'iptables',
    label: 'Linux iptables',
    labelEn: 'Linux iptables',
    command: 'sudo iptables-save',
    note: 'Выгружает все таблицы, политики (:INPUT DROP) и правила в стандартном формате.',
    noteEn: 'Exports all tables, default policies (:INPUT DROP), and rules.',
  },
  {
    id: 'nftables',
    label: 'Linux nftables',
    labelEn: 'Linux nftables',
    command: 'sudo nft list ruleset',
    note: 'Полный снимок таблиц, цепочек и множеств nftables.',
    noteEn: 'Full snapshot of nftables tables, chains, and sets.',
  },
  {
    id: 'ufw',
    label: 'Ubuntu / Debian UFW',
    labelEn: 'Ubuntu / Debian UFW',
    command: 'sudo ufw status verbose',
    note: 'Показывает политику по умолчанию и список разрешённых/запрещённых портов.',
    noteEn: 'Shows default policy and allowed/denied ports.',
  },
];

const FLOW_STEPS = [
  {
    num: '1',
    title: 'RAW (prerouting)',
    desc: 'Самая ранняя фильтрация ещё до отслеживания соединений. Обычно здесь режут явный мусор и DDoS.',
    descEn: 'Earliest filtering before connection tracking. Usually drops obvious junk and DDoS traffic.',
    color: 'border-[var(--border-default)] bg-[var(--bg-subtle)]',
  },
  {
    num: '2',
    title: 'NAT (dstnat)',
    desc: 'Подмена адреса/порта получателя (проброс портов). Например, внешний 198.51.100.10:443 → внутренний 192.168.88.10:443.',
    descEn: 'Rewrites destination IP/port (port forwarding). Example: 198.51.100.10:443 → 192.168.88.10:443.',
    color: 'border-[var(--accent-border)] bg-[var(--accent-soft)]',
  },
  {
    num: '3',
    title: 'Routing',
    desc: 'Если пакет адресован самому роутеру — он идёт в цепочку input. Если транзитом дальше — в forward.',
    descEn: 'Traffic destined for the router enters input. Transit traffic enters forward.',
    color: 'border-[var(--border-default)] bg-[var(--bg-subtle)]',
  },
  {
    num: '4',
    title: 'FILTER (input / forward)',
    desc: 'Главная проверка правил: принять (accept) или отбросить (drop/reject). Правила читаются строго сверху вниз до первого совпадения.',
    descEn: 'Main allow/drop decision. Rules are evaluated top-down until the first match.',
    color: 'border-[var(--warn-border)] bg-[var(--warn-row)]',
  },
  {
    num: '5',
    title: 'NAT (srcnat / masquerade)',
    desc: 'Для исходящего разрешённого трафика: подмена локального IP (192.168.88.50) на внешний IP роутера.',
    descEn: 'For allowed outbound traffic: rewrites local IP (192.168.88.50) to the router WAN IP.',
    color: 'border-[var(--ok-border)] bg-[var(--ok-row)]',
  },
];

export function HelpGuidePanel({ locale, onRunScenario }: HelpGuidePanelProps) {
  const en = locale === 'en';
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = async (id: string, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="flex flex-col gap-4">
      {/* 1. Быстрый старт за 3 шага */}
      <section className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md p-5 flex flex-col gap-4">
        <div className="flex items-center gap-2 text-base font-bold text-[var(--text-primary)]">
          <BookOpen className="w-5 h-5 text-[var(--accent)]" />
          <h2>{en ? 'Quick Start in 3 Steps' : 'Быстрый старт за 3 шага'}</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded-md p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-[var(--accent-text)] font-bold mb-1">{en ? 'STEP 1' : 'ШАГ 1'}</div>
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {en ? 'Trace a packet path' : 'Проследи путь пакета'}
              </h3>
              <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                {en
                  ? 'See how an external request on port 443 goes through DST-NAT and filter rules to an internal server.'
                  : 'Посмотри на живом примере, как внешний запрос на порт 443 проходит через проброс (DST-NAT) и фильтр до сервера в офисе.'}
              </p>
            </div>
            <button
              onClick={() => onRunScenario('dstnat')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded text-xs font-medium bg-[var(--accent)] hover:opacity-90 text-white transition cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {en ? 'Run DST-NAT example' : 'Запустить пример с DST-NAT'}
            </button>
          </div>

          <div className="bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded-md p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-[var(--err-text)] font-bold mb-1">{en ? 'STEP 2' : 'ШАГ 2'}</div>
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {en ? 'Find security holes' : 'Найди дыры безопасности'}
              </h3>
              <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                {en
                  ? 'Open the Leaky Router audit to spot exposed WinBox, SSH, DNS ports and fix recommendations.'
                  : 'Открой аудит «Дырявого роутера» и увидишь открытые из интернета WinBox, SSH, DNS и подсказки, как это закрыть.'}
              </p>
            </div>
            <button
              onClick={() => onRunScenario('leaky-audit')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded text-xs font-medium bg-[var(--err-solid)] hover:opacity-90 text-white transition cursor-pointer"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              {en ? 'Open Leaky Router audit' : 'Открыть аудит «Дырявого роутера»'}
            </button>
          </div>

          <div className="bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded-md p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-[var(--warn-text)] font-bold mb-1">{en ? 'STEP 3' : 'ШАГ 3'}</div>
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">
                {en ? 'Test changes before applying' : 'Проверь правку до применения'}
              </h3>
              <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                {en
                  ? 'Safely reorder or add rules in the Pre-Flight sandbox and catch regressions before touching production.'
                  : 'В песочнице Pre-Flight можно безопасно подвигать или добавить правило и сразу увидеть, не отрежешь ли ты себе доступ по WinBox.'}
              </p>
            </div>
            <button
              onClick={() => onRunScenario('preflight')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded text-xs font-medium bg-[var(--warn-solid)] hover:opacity-90 text-white transition cursor-pointer"
            >
              <GitCompareArrows className="w-3.5 h-3.5" />
              {en ? 'Open Pre-Flight sandbox' : 'Открыть Pre-Flight песочницу'}
            </button>
          </div>
        </div>
      </section>

      {/* 2. Откуда взять свой конфиг */}
      <section className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md p-5 flex flex-col gap-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2 text-base font-bold text-[var(--text-primary)]">
            <Terminal className="w-5 h-5 text-[var(--accent)]" />
            <h2>{en ? 'How to export your firewall config' : 'Откуда взять свой конфиг'}</h2>
          </div>
          <span className="inline-flex items-center gap-1 text-[11px] font-medium px-2 py-0.5 rounded bg-[var(--ok-bg)] text-[var(--ok-text)] border border-[var(--ok-border)]">
            <Lock className="w-3 h-3" />
            {en ? 'Data never leaves your browser' : 'Данные не покидают твой браузер'}
          </span>
        </div>

        <ol className="list-decimal list-inside text-xs text-[var(--text-secondary)] space-y-1">
          <li>{en ? 'Open WinBox Terminal or SSH on your Linux server.' : 'Открой WinBox → New Terminal или SSH на Linux-сервере.'}</li>
          <li>{en ? 'Run one of the commands below and copy its output.' : 'Выполни одну из команд ниже и скопируй результат.'}</li>
          <li>{en ? 'Paste it into the Firewall Config box (format is auto-detected).' : 'Вставь текст в поле «Конфиг фаервола» (формат определится автоматически).'}</li>
        </ol>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mt-1">
          {EXPORT_COMMANDS.map((item) => {
            const copied = copiedId === item.id;
            return (
              <div
                key={item.id}
                className="bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded-md p-3 flex flex-col gap-2"
              >
                <div className="text-xs font-semibold text-[var(--text-primary)]">{en ? item.labelEn : item.label}</div>
                <div className="flex items-center justify-between gap-2 bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5">
                  <code className="text-[11px] text-[var(--accent-text)] font-mono truncate">{item.command}</code>
                  <button
                    onClick={() => handleCopy(item.id, item.command)}
                    className="shrink-0 inline-flex items-center gap-1 text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-[var(--ok-solid)]" />
                        <span className="text-[var(--ok-text)]">{en ? 'Copied' : 'Готово'}</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>{en ? 'Copy' : 'Копия'}</span>
                      </>
                    )}
                  </button>
                </div>
                <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">{en ? item.noteEn : item.note}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* 3. Как идёт пакет */}
      <section className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md p-5 flex flex-col gap-3">
        <h2 className="text-base font-bold text-[var(--text-primary)]">
          {en ? 'How a packet traverses the firewall' : 'Как пакет идёт через фаервол (простым языком)'}
        </h2>

        <div className="bg-[var(--accent-soft)] border border-[var(--accent-border)] rounded p-3 text-xs text-[var(--accent-text)] flex items-start gap-2">
          <Lightbulb className="w-4 h-4 shrink-0 mt-0.5" />
          <div>
            <strong>{en ? 'Key rule:' : 'Главное правило:'}</strong>{' '}
            {en
              ? 'Rules are read top-down until the first match. If nothing matches, the default chain policy applies (ACCEPT in MikroTik, or DROP/ACCEPT in iptables/nftables/UFW). If a rule contains an unsupported matcher, it is flagged as UNSUPPORTED and may yield an UNKNOWN verdict instead of matching blindly.'
              : 'Правила читаются сверху вниз до первого совпадения. Если ни одно правило не подошло — применяется политика по умолчанию (ACCEPT в MikroTik, либо DROP/ACCEPT в iptables/nftables/UFW). Если в правиле есть неподдерживаемый матчер, оно помечается как UNSUPPORTED и может дать вердикт UNKNOWN вместо слепого совпадения.'}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-5 gap-2 items-stretch">
          {FLOW_STEPS.map((step, idx) => (
            <div key={step.num} className="flex items-stretch gap-2">
              <div className={`flex-1 border rounded p-3 flex flex-col gap-1 ${step.color}`}>
                <div className="text-[11px] font-mono font-bold text-[var(--text-primary)]">
                  {step.num}. {step.title}
                </div>
                <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">{en ? step.descEn : step.desc}</p>
              </div>
              {idx < FLOW_STEPS.length - 1 && (
                <div className="hidden lg:flex items-center text-[var(--text-muted)]">
                  <ArrowRight className="w-4 h-4" />
                </div>
              )}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
