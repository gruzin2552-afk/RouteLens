import { useState } from 'react';
import {
  ArrowUp,
  ArrowDown,
  Power,
  Plus,
  RotateCcw,
  ShieldAlert,
  CheckCircle2,
  Minus,
  Copy,
  Check,
  Terminal,
} from 'lucide-react';
import { buildRuleFromParams, parseKeyValues } from '../engine/parser';
import { generateSafePatch } from '../engine/patcher';
import { runPreFlight } from '../engine/preflight';
import type { FirewallRule, FirewallTable, ParsedConfig } from '../engine/types';
import { TRANSLATIONS, type Locale } from '../i18n';

interface PreFlightPanelProps {
  locale: Locale;
  baseline: ParsedConfig;
}

function cloneConfig(cfg: ParsedConfig): ParsedConfig {
  return {
    ...cfg,
    rules: {
      raw: cfg.rules.raw.map((r) => ({ ...r })),
      nat: cfg.rules.nat.map((r) => ({ ...r })),
      filter: cfg.rules.filter.map((r) => ({ ...r })),
    },
  };
}

export function PreFlightPanel({ locale, baseline }: PreFlightPanelProps) {
  const t = TRANSLATIONS[locale];
  const [table, setTable] = useState<FirewallTable>('filter');
  const [modified, setModified] = useState<ParsedConfig>(() => cloneConfig(baseline));
  const [rawInput, setRawInput] = useState('');
  const [position, setPosition] = useState<'top' | 'bottom'>('top');
  const [quickChain, setQuickChain] = useState('input');
  const [quickAction, setQuickAction] = useState('drop');
  const [quickPort, setQuickPort] = useState('');
  const [quickInList, setQuickInList] = useState('');
  const [patchCopied, setPatchCopied] = useState(false);

  const results = runPreFlight(baseline, modified, locale);
  const patch = generateSafePatch(baseline, modified, locale);
  const regressions = results.filter((r) => r.status === 'REGRESSION');
  const improvements = results.filter((r) => r.status === 'IMPROVEMENT');

  const handleCopyPatch = async () => {
    try {
      await navigator.clipboard.writeText(patch.commands);
      setPatchCopied(true);
      setTimeout(() => setPatchCopied(false), 1800);
    } catch {
      // ignore
    }
  };

  const moveRule = (index: number, dir: -1 | 1) => {
    setModified((prev) => {
      const next = cloneConfig(prev);
      const list = next.rules[table];
      const target = index + dir;
      if (target < 0 || target >= list.length) return prev;
      [list[index], list[target]] = [list[target], list[index]];
      return next;
    });
  };

  const toggleRule = (index: number) => {
    setModified((prev) => {
      const next = cloneConfig(prev);
      next.rules[table][index].disabled = !next.rules[table][index].disabled;
      return next;
    });
  };

  const addQuickRule = () => {
    let params: Record<string, string>;
    let lineText: string;

    if (rawInput.trim()) {
      const cleaned = rawInput.trim().replace(/^add\s+/i, '');
      params = parseKeyValues(cleaned);
      lineText = `add ${cleaned}`;
    } else {
      params = {
        chain: quickChain,
        action: quickAction,
        comment: 'Pre-Flight тестовое правило',
      };
      if (quickPort.trim()) {
        params['protocol'] = 'tcp';
        params['dst-port'] = quickPort.trim();
      }
      if (quickInList.trim()) {
        params['in-interface-list'] = quickInList.trim();
      }
      lineText = `add chain=${params.chain} action=${params.action}${
        params['dst-port'] ? ` protocol=tcp dst-port=${params['dst-port']}` : ''
      }${params['in-interface-list'] ? ` in-interface-list=${params['in-interface-list']}` : ''}`;
    }

    setModified((prev) => {
      const next = cloneConfig(prev);
      const newRule: FirewallRule = buildRuleFromParams(
        table,
        0,
        params,
        lineText,
        `preflight-${Date.now()}`
      );
      if (position === 'top') {
        next.rules[table].unshift(newRule);
      } else {
        next.rules[table].push(newRule);
      }
      return next;
    });
    setRawInput('');
  };

  const simulateBreakAdmin = () => {
    setTable('filter');
    setModified((prev) => {
      const next = cloneConfig(prev);
      next.rules.filter.unshift(
        buildRuleFromParams(
          'filter',
          0,
          {
            chain: 'input',
            action: 'drop',
            comment: 'Тест: ошибка админа (drop all)',
          },
          'add chain=input action=drop comment="Тест: ошибка админа (drop all)"',
          `preflight-break-${Date.now()}`
        )
      );
      return next;
    });
  };

  const resetChanges = () => setModified(cloneConfig(baseline));

  const currentRules = modified.rules[table];

  return (
    <div className="flex flex-col gap-3">
      <div className="bg-slate-900 border border-slate-800 rounded-xl px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300">
        <div>
          {t.preflightHintPrefix} <strong className="text-slate-100">↑/↓</strong>, {t.preflightHintSuffix}
        </div>
        <button
          type="button"
          onClick={simulateBreakAdmin}
          className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-200 font-medium cursor-pointer"
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          {baseline.format === 'mikrotik' ? t.breakWinbox : t.breakSsh}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
      {/* Левая колонка: редактор правил */}
      <div className="lg:col-span-7 flex flex-col gap-3">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              {(['filter', 'nat', 'raw'] as FirewallTable[]).map((t) => (
                <button
                  key={t}
                  onClick={() => setTable(t)}
                  className={`px-3 py-1 rounded-md text-xs font-mono font-medium border cursor-pointer ${
                    table === t
                      ? 'bg-cyan-500/20 border-cyan-500/50 text-cyan-200'
                      : 'bg-slate-950 border-slate-700 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {t} ({modified.rules[t].length})
                </button>
              ))}
            </div>
            <button
              onClick={resetChanges}
              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 cursor-pointer"
            >
              <RotateCcw className="w-3 h-3" />
              {t.resetChanges}
            </button>
          </div>

          {/* Форма быстрого добавления правила */}
          <div className="bg-slate-950/70 border border-slate-800 rounded-lg p-3 flex flex-col gap-2">
            <div className="text-xs font-semibold text-slate-300">
              {t.addTestRuleTitle}
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
              <select
                value={quickChain}
                onChange={(e) => setQuickChain(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded px-2 py-1 font-mono"
              >
                <option value="input">input</option>
                <option value="forward">forward</option>
                <option value="dstnat">dstnat</option>
                <option value="srcnat">srcnat</option>
              </select>
              <select
                value={quickAction}
                onChange={(e) => setQuickAction(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded px-2 py-1 font-mono"
              >
                <option value="drop">drop</option>
                <option value="accept">accept</option>
                <option value="reject">reject</option>
              </select>
              <input
                type="text"
                placeholder={t.dstPortPlaceholder}
                value={quickPort}
                onChange={(e) => setQuickPort(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded px-2 py-1 font-mono"
              />
              <input
                type="text"
                placeholder="in-list (WAN/LAN)"
                value={quickInList}
                onChange={(e) => setQuickInList(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded px-2 py-1 font-mono"
              />
              <select
                value={position}
                onChange={(e) => setPosition(e.target.value as 'top' | 'bottom')}
                className="bg-slate-900 border border-slate-700 rounded px-2 py-1"
              >
                <option value="top">{t.posTop}</option>
                <option value="bottom">{t.posBottom}</option>
              </select>
            </div>
            <div className="flex gap-2">
              <input
                type="text"
                value={rawInput}
                onChange={(e) => setRawInput(e.target.value)}
                placeholder={t.rawRulePlaceholder}
                className="flex-1 bg-slate-900 border border-slate-700 rounded px-2.5 py-1.5 text-xs font-mono text-slate-200"
              />
              <button
                onClick={addQuickRule}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-medium cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                {t.addButton}
              </button>
            </div>
          </div>

          {/* Список правил */}
          <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg overflow-hidden">
            {currentRules.length === 0 ? (
              <div className="p-4 text-xs text-slate-500 text-center">{t.noRulesTable(table)}</div>
            ) : (
              currentRules.map((rule, idx) => (
                <div
                  key={rule.id}
                  className={`px-3 py-2 flex items-center justify-between gap-2 text-xs ${
                    rule.disabled ? 'opacity-45 bg-slate-950/60' : 'bg-slate-900'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="font-mono text-slate-500">{idx + 1}.</span>
                      <span className="font-mono text-cyan-400">{rule.chain}</span>
                      <span
                        className={`font-mono font-semibold ${
                          rule.action === 'drop' || rule.action === 'reject'
                            ? 'text-rose-400'
                            : 'text-emerald-400'
                        }`}
                      >
                        {rule.action}
                      </span>
                      {rule.comment && (
                        <span className="text-slate-400 truncate italic">"{rule.comment}"</span>
                      )}
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                      {rule.rawLine}
                    </div>
                  </div>
                  <div className="flex items-center gap-1 shrink-0">
                    <button
                      onClick={() => moveRule(idx, -1)}
                      disabled={idx === 0}
                      className="p-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer"
                      title="Поднять выше"
                    >
                      <ArrowUp className="w-3.5 h-3.5" />
                    </button>
                    <button
                      onClick={() => moveRule(idx, 1)}
                      disabled={idx === currentRules.length - 1}
                      className="p-1 rounded bg-slate-800 hover:bg-slate-700 disabled:opacity-30 cursor-pointer"
                      title="Опустить ниже"
                    >
                      <ArrowDown className="w-3.5 h-3.5" />
                    </button>
                    <button
                      onClick={() => toggleRule(idx)}
                      className={`p-1 rounded border cursor-pointer ${
                        rule.disabled
                          ? 'bg-slate-800 border-slate-700 text-slate-500'
                          : 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                      }`}
                      title={rule.disabled ? 'Включить правило' : 'Отключить правило'}
                    >
                      <Power className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Правая колонка: Diff ДО / ПОСЛЕ */}
      <div className="lg:col-span-5 flex flex-col gap-3">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col gap-3">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-100">{t.diffTitle}</h3>
            <div className="flex items-center gap-2 text-xs">
              {regressions.length > 0 && (
                <span className="px-2 py-0.5 rounded bg-rose-500/20 text-rose-300 border border-rose-500/40 font-semibold">
                  {regressions.length} {t.regressShort}
                </span>
              )}
              {improvements.length > 0 && (
                <span className="px-2 py-0.5 rounded bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-semibold">
                  +{improvements.length} {t.improveShort}
                </span>
              )}
            </div>
          </div>

          {regressions.length > 0 && (
            <div className="bg-rose-500/15 border border-rose-500/50 rounded-lg p-3 text-xs text-rose-200 flex items-start gap-2">
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <div>
                <div className="font-bold">{t.regressWarnTitle}</div>
                <div>{t.regressWarnDesc(regressions.length)}</div>
              </div>
            </div>
          )}

          <div className="flex flex-col gap-2">
            {results.map((r) => {
              const cls =
                r.status === 'REGRESSION'
                  ? 'bg-rose-500/10 border-rose-500/40 text-rose-200'
                  : r.status === 'IMPROVEMENT'
                  ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-200'
                  : 'bg-slate-950/70 border-slate-800 text-slate-300';
              return (
                <div key={r.id} className={`border rounded-lg p-3 text-xs ${cls}`}>
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 font-medium">
                      {r.status === 'REGRESSION' ? (
                        <ShieldAlert className="w-4 h-4 text-rose-400" />
                      ) : r.status === 'IMPROVEMENT' ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                      ) : (
                        <Minus className="w-4 h-4 text-slate-500" />
                      )}
                      <span>{r.label}</span>
                    </div>
                    <span className="font-mono text-[11px]">
                      {r.beforeVerdict} → {r.afterVerdict}
                    </span>
                  </div>
                  <div className="text-[11px] opacity-80 mt-1">{r.details}</div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Блок безопасного CLI-патча */}
        {patch.hasChanges && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col gap-2.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <span>{t.patchTitle}</span>
              </div>
              <button
                type="button"
                onClick={handleCopyPatch}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 cursor-pointer"
              >
                {patchCopied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    {t.commandsCopied}
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    {t.copyCommands}
                  </>
                )}
              </button>
            </div>
            {regressions.length > 0 && (
              <div className="text-[11px] bg-rose-500/15 border border-rose-500/40 text-rose-200 rounded-lg px-2.5 py-1.5">
                {t.patchRegressWarn(regressions.length)}
              </div>
            )}
            {patch.warnings.length > 0 && (
              <div className="text-[11px] bg-amber-500/15 border border-amber-500/40 text-amber-200 rounded-lg px-2.5 py-1.5 space-y-1">
                {patch.warnings.map((w, i) => (
                  <div key={i}>{w}</div>
                ))}
              </div>
            )}
            <pre className="bg-slate-950 border border-slate-800 rounded-lg p-3 text-[11px] font-mono text-cyan-200 overflow-x-auto whitespace-pre-wrap">
              {patch.commands}
            </pre>
          </div>
        )}
      </div>
    </div>
    </div>
  );
}
