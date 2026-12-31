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

export type HelpScenario = 'dstnat' | 'leaky-audit' | 'preflight';

interface HelpGuidePanelProps {
  onRunScenario: (scenario: HelpScenario) => void;
}

const EXPORT_COMMANDS = [
  {
    id: 'v7',
    label: 'RouterOS v7 (рекомендуется)',
    command: '/export show-sensitive=no',
    note: 'Выгружает интерфейсы, IP-адреса, списки и весь фаервол без паролей и ключей.',
  },
  {
    id: 'v6',
    label: 'RouterOS v6',
    command: '/export hide-sensitive',
    note: 'То же самое для более старой 6-й версии RouterOS.',
  },
  {
    id: 'fw-only',
    label: 'Только фаервол MikroTik',
    command: '/ip firewall export',
    note: 'Подходит для быстрой проверки, но лучше добавить /interface list и /ip address, чтобы симулятор точно различал input и forward.',
  },
  {
    id: 'iptables',
    label: 'Linux iptables',
    command: 'sudo iptables-save',
    note: 'Выгружает все таблицы, политики (:INPUT DROP) и правила в стандартном формате.',
  },
  {
    id: 'nftables',
    label: 'Linux nftables',
    command: 'sudo nft list ruleset',
    note: 'Полный снимок таблиц, цепочек и множеств nftables.',
  },
  {
    id: 'ufw',
    label: 'Ubuntu / Debian UFW',
    command: 'sudo ufw status verbose',
    note: 'Показывает политику по умолчанию и список разрешённых/запрещённых портов.',
  },
];

const FLOW_STEPS = [
  {
    num: '1',
    title: 'RAW (prerouting)',
    desc: 'Самая ранняя фильтрация ещё до отслеживания соединений. Обычно здесь режут явный мусор и DDoS.',
    color: 'border-slate-700 bg-slate-900',
  },
  {
    num: '2',
    title: 'NAT (dstnat)',
    desc: 'Подмена адреса/порта получателя (проброс портов). Например, внешний 198.51.100.10:443 → внутренний 192.168.88.10:443.',
    color: 'border-cyan-500/30 bg-cyan-500/5',
  },
  {
    num: '3',
    title: 'Маршрутизация',
    desc: 'Если пакет адресован самому роутеру — он идёт в цепочку input. Если транзитом дальше (в интернет или в локалку) — в forward.',
    color: 'border-slate-700 bg-slate-900',
  },
  {
    num: '4',
    title: 'FILTER (input / forward)',
    desc: 'Главная проверка правил: принять (accept) или отбросить (drop/reject). Правила читаются строго сверху вниз до первого совпадения.',
    color: 'border-amber-500/30 bg-amber-500/5',
  },
  {
    num: '5',
    title: 'NAT (srcnat / masquerade)',
    desc: 'Для исходящего разрешённого трафика: подмена локального IP (192.168.88.50) на внешний IP роутера.',
    color: 'border-emerald-500/30 bg-emerald-500/5',
  },
];

export function HelpGuidePanel({ onRunScenario }: HelpGuidePanelProps) {
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopy = async (id: string, cmd: string) => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // Игнорируем ошибку доступа к буферу обмена
    }
  };

  return (
    <div className="flex flex-col gap-5">
      {/* 1. Быстрый старт за 3 шага */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-4">
        <div className="flex items-center gap-2 text-base font-bold text-slate-100">
          <BookOpen className="w-5 h-5 text-cyan-400" />
          <h2>Быстрый старт за 3 шага</h2>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-cyan-400 font-semibold mb-1">ШАГ 1</div>
              <h3 className="text-sm font-semibold text-slate-100">Проследи путь пакета</h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Посмотри на живом примере, как внешний запрос на порт 443 проходит через проброс (DST-NAT) и фильтр до сервера в офисе.
              </p>
            </div>
            <button
              onClick={() => onRunScenario('dstnat')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-cyan-600 hover:bg-cyan-500 text-white transition cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              Запустить пример с DST-NAT
            </button>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-rose-400 font-semibold mb-1">ШАГ 2</div>
              <h3 className="text-sm font-semibold text-slate-100">Найди дыры безопасности</h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Открой аудит «Дырявого роутера» и увидишь открытые из интернета WinBox, SSH, DNS и подсказки, как это закрыть.
              </p>
            </div>
            <button
              onClick={() => onRunScenario('leaky-audit')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-rose-600/80 hover:bg-rose-500 text-white transition cursor-pointer"
            >
              <ShieldAlert className="w-3.5 h-3.5" />
              Открыть аудит «Дырявого роутера»
            </button>
          </div>

          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-amber-400 font-semibold mb-1">ШАГ 3</div>
              <h3 className="text-sm font-semibold text-slate-100">Проверь правку до применения</h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                В песочнице Pre-Flight можно безопасно подвигать или добавить правило и сразу увидеть, не отрежешь ли ты себе доступ по WinBox.
              </p>
            </div>
            <button
              onClick={() => onRunScenario('preflight')}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-amber-600/80 hover:bg-amber-500 text-white transition cursor-pointer"
            >
              <GitCompareArrows className="w-3.5 h-3.5" />
              Открыть Pre-Flight песочницу
            </button>
          </div>
        </div>
      </section>

      {/* 2. Откуда взять свой конфиг MikroTik */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-3">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2 text-base font-bold text-slate-100">
            <Terminal className="w-5 h-5 text-cyan-400" />
            <h2>Откуда взять свой конфиг MikroTik</h2>
          </div>
          <span className="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
            <Lock className="w-3 h-3" />
            Данные не покидают твой браузер
          </span>
        </div>

        <ol className="list-decimal list-inside text-xs text-slate-300 space-y-1">
          <li>Открой <strong>WinBox</strong> и нажми <strong>New Terminal</strong> в меню слева.</li>
          <li>Выполни одну из команд ниже и скопируй результат.</li>
          <li>Вставь текст в поле <strong>«Конфиг MikroTik»</strong> на вкладке «Симулятор пакета».</li>
        </ol>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 mt-1">
          {EXPORT_COMMANDS.map((item) => {
            const copied = copiedId === item.id;
            return (
              <div
                key={item.id}
                className="bg-slate-950 border border-slate-800 rounded-lg p-3 flex flex-col gap-2"
              >
                <div className="text-xs font-semibold text-slate-200">{item.label}</div>
                <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-700/80 rounded px-2.5 py-1.5">
                  <code className="text-[11px] text-cyan-300 font-mono truncate">{item.command}</code>
                  <button
                    onClick={() => handleCopy(item.id, item.command)}
                    className="shrink-0 inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-white cursor-pointer"
                    title="Скопировать команду"
                  >
                    {copied ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-emerald-400">Готово</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Копировать</span>
                      </>
                    )}
                  </button>
                </div>
                <p className="text-[11px] text-slate-400 leading-relaxed">{item.note}</p>
              </div>
            );
          })}
        </div>
      </section>

      {/* 3. Как пакет идёт через MikroTik */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-3">
        <h2 className="text-base font-bold text-slate-100">
          Как пакет идёт через MikroTik (простым языком)
        </h2>

        <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-lg p-3 text-xs text-cyan-200 flex items-start gap-2">
          <Lightbulb className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
          <div>
            <strong>Главное правило MikroTik:</strong> правила читаются сверху вниз до первого совпадения.
            Если ни одно правило не подошло — пакет <strong>ПРОПУСКАЕТСЯ по умолчанию (ACCEPT)</strong>.
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-5 gap-2 items-stretch">
          {FLOW_STEPS.map((step, idx) => (
            <div key={step.num} className="flex items-stretch gap-2">
              <div className={`flex-1 border rounded-lg p-3 flex flex-col gap-1 ${step.color}`}>
                <div className="text-[11px] font-mono font-bold text-cyan-400">
                  {step.num}. {step.title}
                </div>
                <p className="text-[11px] text-slate-300 leading-relaxed">{step.desc}</p>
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

      {/* 4. Словарь полей и терминов */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-2.5">
          <h3 className="text-sm font-bold text-slate-100">Что писать в полях пакета</h3>
          <dl className="text-xs space-y-2 text-slate-300">
            <div>
              <dt className="font-mono text-cyan-300 font-semibold">Src IP</dt>
              <dd className="text-slate-400">Кто отправляет пакет (например, <code className="text-slate-300">192.168.88.50</code> из локалки или <code className="text-slate-300">203.0.113.55</code> из интернета).</dd>
            </div>
            <div>
              <dt className="font-mono text-cyan-300 font-semibold">Dst IP</dt>
              <dd className="text-slate-400">Кому отправляют. IP самого роутера = цепочка <code className="text-slate-300">input</code>; чужой/внутренний адрес = <code className="text-slate-300">forward</code>.</dd>
            </div>
            <div>
              <dt className="font-mono text-cyan-300 font-semibold">Dst Port</dt>
              <dd className="text-slate-400">
                Популярные порты: <code className="text-slate-300">8291</code> WinBox, <code className="text-slate-300">22</code> SSH, <code className="text-slate-300">443</code> HTTPS, <code className="text-slate-300">53</code> DNS, <code className="text-slate-300">3389</code> RDP.
              </dd>
            </div>
            <div>
              <dt className="font-mono text-cyan-300 font-semibold">Входной интерфейс</dt>
              <dd className="text-slate-400"><code className="text-slate-300">ether1</code> обычно WAN (интернет), <code className="text-slate-300">bridge</code> — LAN (локальная сеть).</dd>
            </div>
            <div>
              <dt className="font-mono text-cyan-300 font-semibold">Connection State</dt>
              <dd className="text-slate-400">
                <code className="text-slate-300">new</code> — новое подключение; <code className="text-slate-300">established</code> — уже открытая сессия; <code className="text-slate-300">related</code> — связанный трафик; <code className="text-slate-300">invalid</code> — битый пакет.
              </dd>
            </div>
          </dl>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col gap-2.5">
          <h3 className="text-sm font-bold text-slate-100">Что значат статусы и термины аудита</h3>
          <dl className="text-xs space-y-2 text-slate-300">
            <div>
              <dt className="font-mono text-emerald-400 font-semibold">MATCH</dt>
              <dd className="text-slate-400">Правило полностью совпало с пакетом и применилось (приняло, отбросило или сделало NAT).</dd>
            </div>
            <div>
              <dt className="font-mono text-cyan-400 font-semibold">PASS (pass-through)</dt>
              <dd className="text-slate-400">Правило сработало, но передало пакет следующему правилу (например, <code className="text-slate-300">fasttrack-connection</code>).</dd>
            </div>
            <div>
              <dt className="font-mono text-slate-400 font-semibold">SKIP</dt>
              <dd className="text-slate-400">Пакет не подошёл под условия правила (рядом всегда указано, какое поле не совпало).</dd>
            </div>
            <div>
              <dt className="font-mono text-amber-400 font-semibold">Shadow Rule (мёртвое правило)</dt>
              <dd className="text-slate-400">Правило стоит ниже более широкого <code className="text-slate-300">accept</code>/<code className="text-slate-300">drop</code> и никогда не сработает.</dd>
            </div>
            <div>
              <dt className="font-mono text-rose-400 font-semibold">Pre-Flight регрессия</dt>
              <dd className="text-slate-400">Твоё тестовое изменение сломало нужный доступ (например, WinBox из LAN) или открыло опасный порт наружу.</dd>
            </div>
          </dl>
        </div>
      </section>
    </div>
  );
}
