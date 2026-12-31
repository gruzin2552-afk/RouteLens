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
    note: 'Подходит для быстрой проверки, но лучше добавить /interface list и /ip address, чтобы симулятор точно различал input и forward.',
    noteEn: 'Quick export, though including /interface list and /ip address improves input vs forward accuracy.',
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
    color: 'border-slate-700 bg-slate-900',
  },
  {
    num: '2',
    title: 'NAT (dstnat)',
    desc: 'Подмена адреса/порта получателя (проброс портов). Например, внешний 198.51.100.10:443 → внутренний 192.168.88.10:443.',
    descEn: 'Rewrites destination IP/port (port forwarding). Example: 198.51.100.10:443 → 192.168.88.10:443.',
    color: 'border-cyan-500/30 bg-cyan-500/5',
  },
  {
    num: '3',
    title: 'Routing',
    desc: 'Если пакет адресован самому роутеру — он идёт в цепочку input. Если транзитом дальше — в forward.',
    descEn: 'Traffic destined for the router enters input. Transit traffic enters forward.',
    color: 'border-slate-700 bg-slate-900',
  },
  {
    num: '4',
    title: 'FILTER (input / forward)',
    desc: 'Главная проверка правил: принять (accept) или отбросить (drop/reject). Правила читаются строго сверху вниз до первого совпадения.',
    descEn: 'Main allow/drop decision. Rules are evaluated top-down until the first match.',
    color: 'border-amber-500/30 bg-amber-500/5',
  },
  {
    num: '5',
    title: 'NAT (srcnat / masquerade)',
    desc: 'Для исходящего разрешённого трафика: подмена локального IP (192.168.88.50) на внешний IP роутера.',
    descEn: 'For allowed outbound traffic: rewrites local IP (192.168.88.50) to the router WAN IP.',
    color: 'border-emerald-500/30 bg-emerald-500/5',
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
    <div className="flex flex-col gap-5">
      {/* 1. Быстрый старт за 3 шага */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-4">
        <div className="flex items-center gap-2 text-base font-bold text-slate-100">
          <BookOpen className="w-5 h-5 text-cyan-400" />
          <h2>{en ? 'Quick Start in 3 Steps' : 'Быстрый старт за 3 шага'}</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-cyan-400 font-semibold mb-1">{en ? 'STEP 1' : 'ШАГ 1'}</div>
              <h3 className="text-sm font-semibold text-slate-100">
                {en ? 'Trace a packet path' : 'Проследи путь пакета'}
              </h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                {en
                  ? 'See how an external request on port 443 goes through DST-NAT and filter rules to an internal server.'
                  : 'Посмотри на живом примере, как внешний запрос на порт 443 проходит через проброс (DST-NAT) и фильтр до сервера в офисе.'}
              </p>
            </div>
            <button
              onClick={() => onRunScenario('dstnat')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white transition cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {en ? 'Run DST-NAT example' : 'Запустить пример с DST-NAT'}
            </button>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-rose-400 font-semibold mb-1">{en ? 'STEP 2' : 'ШАГ 2'}</div>
              <h3 className="text-sm font-semibold text-slate-100">
                {en ? 'Find security holes' : 'Найди дыры безопасности'}
              </h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                {en
                  ? 'Open the Leaky Router audit to spot exposed WinBox, SSH, DNS ports and fix recommendations.'
                  : 'Открой аудит «Дырявого роутера» и увидишь открытые из интернета WinBox, SSH, DNS и подсказки, как это закрыть.'}
              </p>
            </div>
            <button
              onClick={() => onRunScenario('leaky-audit')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-rose-600/80 hover:bg-rose-500 text-white transition cursor-pointer"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              {en ? 'Open Leaky Router audit' : 'Открыть аудит «Дырявого роутера»'}
            </button>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-amber-400 font-semibold mb-1">{en ? 'STEP 3' : 'ШАГ 3'}</div>
              <h3 className="text-sm font-semibold text-slate-100">
                {en ? 'Test changes before applying' : 'Проверь правку до применения'}
              </h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                {en
                  ? 'Safely reorder or add rules in the Pre-Flight sandbox and catch regressions before touching production.'
                  : 'В песочнице Pre-Flight можно безопасно подвигать или добавить правило и сразу увидеть, не отрежешь ли ты себе доступ по WinBox.'}
              </p>
            </div>
            <button
              onClick={() => onRunScenario('preflight')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-amber-600/80 hover:bg-amber-500 text-white transition cursor-pointer"
            >
              <GitCompareArrows className="w-3.5 h-3.5" />
              {en ? 'Open Pre-Flight sandbox' : 'Открыть Pre-Flight песочницу'}
            </button>
          </div>
        </div>
      </section>

      {/* 2. Откуда взять свой конфиг */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2 text-base font-bold text-slate-100">
            <Terminal className="w-5 h-5 text-cyan-400" />
            <h2>{en ? 'How to export your firewall config' : 'Откуда взять свой конфиг'}</h2>
          </div>
          <span className="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
            <Lock className="w-3 h-3" />
            {en ? 'Data never leaves your browser' : 'Данные не покидают твой браузер'}
          </span>
        </div>

        <ol className="list-decimal list-inside text-xs text-slate-300 space-y-1">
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
                className="bg-slate-950 border border-slate-800 rounded-lg p-3 flex flex-col gap-2"
              >
                <div className="text-xs font-semibold text-slate-200">{en ? item.labelEn : item.label}</div>
                <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-700/80 rounded px-2.5 py-1.5">
                  <code className="text-[11px] text-cyan-300 font-mono truncate">{item.command}</code>
                  <button
                    onClick={() => handleCopy(item.id, item.command)}
                    className="shrink-0 inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-white cursor-pointer"
                  >
                    {copied ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-emerald-400">{en ? 'Copied' : 'Готово'}</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>{en ? 'Copy' : 'Копия'}</span>
                      </>
                    )}
                  </button>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">{en ? item.noteEn : item.note}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* 3. Как идёт пакет */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-3">
        <h2 className="text-base font-bold text-slate-100">
          {en ? 'How a packet traverses the firewall' : 'Как пакет идёт через фаервол (простым языком)'}
        </h2>

        <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-lg p-3 text-xs text-cyan-200 flex items-start gap-2">
          <Lightbulb className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <strong>{en ? 'Key rule:' : 'Главное правило:'}</strong>{' '}
            {en
              ? 'Rules are read top-down until the first match. If nothing matches, the default chain policy applies (ACCEPT in MikroTik, or DROP/ACCEPT in iptables/nftables/UFW).'
              : 'Правила читаются сверху вниз до первого совпадения. Если ни одно правило не подошло — применяется политика по умолчанию (ACCEPT в MikroTik, либо DROP/ACCEPT в iptables/nftables/UFW).'}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-5 gap-2 items-stretch">
          {FLOW_STEPS.map((step, idx) => (
            <div key={step.num} className="flex items-stretch gap-2">
              <div className={`flex-1 border rounded-lg p-3 flex flex-col gap-1 ${step.color}`}>
                <div className="text-[11px] font-mono font-bold text-cyan-400">
                  {step.num}. {step.title}
                </div>
                <p className="text-[11px] text-slate-300 leading-relaxed">{en ? step.descEn : step.desc}</p>
              </div>
              {idx < FLOW_STEPS.length - 1 && (
                <div className="hidden lg:flex items-center text-slate-600">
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
