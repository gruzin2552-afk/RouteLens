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
      <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs text-[var(--text-secondary)]">
        <div>
          {t.preflightHintPrefix} <strong className="text-[var(--text-primary)]">↑/↓</strong>, {t.preflightHintSuffix}
        </div>
        <button
          type="button"
          onClick={simulateBreakAdmin}
          className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[var(--err-bg)] hover:opacity-90 border border-[var(--err-border)] text-[var(--err-text)] font-medium cursor-pointer"
        >
          <ShieldAlert className="w-3.5 h-3.5" />
          {baseline.format === 'mikrotik' ? t.breakWinbox : t.breakSsh}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Левая колонка: редактор правил */}
        <div className="lg:col-span-7 flex flex-col gap-3">
          <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md overflow-hidden flex flex-col">
            <div className="px-3.5 py-2.5 bg-[var(--bg-subtle)] border-b border-[var(--border-default)] flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded border border-[var(--border-default)] overflow-hidden divide-x divide-[var(--border-default)] bg-[var(--bg-surface)]">
                {(['filter', 'nat', 'raw'] as FirewallTable[]).map((tbl) => (
                  <button
                    key={tbl}
                    onClick={() => setTable(tbl)}
                    className={`px-3 py-1 text-xs font-mono font-medium cursor-pointer transition ${
                      table === tbl
                        ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] font-semibold'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {tbl} ({modified.rules[tbl].length})
                  </button>
                ))}
              </div>
              <button
                onClick={resetChanges}
                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border border-[var(--border-default)] text-[var(--text-secondary)] cursor-pointer"
              >
                <RotateCcw className="w-3 h-3" />
                {t.resetChanges}
              </button>
            </div>

            <div className="p-3.5 flex flex-col gap-3">
              {/* Форма быстрого добавления правила */}
              <div className="bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded p-3 flex flex-col gap-2">
                <div className="text-xs font-semibold text-[var(--text-primary)]">
                  {t.addTestRuleTitle}
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-5 gap-2 text-xs">
                  <select
                    value={quickChain}
                    onChange={(e) => setQuickChain(e.target.value)}
                    className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-2 py-1 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                  >
                    <option value="input">input</option>
                    <option value="forward">forward</option>
                    <option value="dstnat">dstnat</option>
                    <option value="srcnat">srcnat</option>
                  </select>
                  <select
                    value={quickAction}
                    onChange={(e) => setQuickAction(e.target.value)}
                    className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-2 py-1 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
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
                    className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-2 py-1 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                  />
                  <input
                    type="text"
                    placeholder="in-list (WAN/LAN)"
                    value={quickInList}
                    onChange={(e) => setQuickInList(e.target.value)}
                    className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-2 py-1 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                  />
                  <select
                    value={position}
                    onChange={(e) => setPosition(e.target.value as 'top' | 'bottom')}
                    className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-2 py-1 text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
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
                    className="flex-1 bg-[var(--bg-surface)] border border-[var(--border-default)] rounded px-2.5 py-1.5 text-xs font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
                  />
                  <button
                    onClick={addQuickRule}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[var(--accent)] hover:opacity-90 text-white text-xs font-medium cursor-pointer"
                  >
                    <Plus className="w-3.5 h-3.5" />
                    {t.addButton}
                  </button>
                </div>
              </div>

              {/* Список правил */}
              <div className="divide-y divide-[var(--border-muted)] border border-[var(--border-default)] rounded overflow-hidden">
                {currentRules.length === 0 ? (
                  <div className="p-4 text-xs text-[var(--text-muted)] text-center">{t.noRulesTable(table)}</div>
                ) : (
                  currentRules.map((rule, idx) => {
                    const isDrop = rule.action === 'drop' || rule.action === 'reject';
                    const isAccept = rule.action === 'accept';
                    const rowCls = rule.disabled
                      ? 'opacity-50 bg-[var(--bg-subtle)]'
                      : isDrop
                      ? 'bg-[var(--err-row)]'
                      : isAccept
                      ? 'bg-[var(--ok-row)]'
                      : 'bg-[var(--bg-surface)]';
                    return (
                      <div
                        key={rule.id}
                        className={`px-3 py-2 flex items-center justify-between gap-2 text-xs ${rowCls}`}
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className="font-mono text-[var(--text-muted)]">{idx + 1}.</span>
                            <span className="font-mono font-medium text-[var(--accent-text)]">{rule.chain}</span>
                            <span
                              className={`font-mono font-bold ${
                                isDrop ? 'text-[var(--err-text)]' : 'text-[var(--ok-text)]'
                              }`}
                            >
                              {rule.action}
                            </span>
                            {rule.comment && (
                              <span className="text-[var(--text-secondary)] truncate italic">"{rule.comment}"</span>
                            )}
                          </div>
                          <div className="text-[11px] font-mono text-[var(--text-muted)] truncate mt-0.5">
                            {rule.rawLine}
                          </div>
                        </div>
                        <div className="flex items-center gap-1 shrink-0">
                          <button
                            onClick={() => moveRule(idx, -1)}
                            disabled={idx === 0}
                            className="p-1 rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border border-[var(--border-default)] text-[var(--text-secondary)] disabled:opacity-30 cursor-pointer"
                            title="Поднять выше"
                          >
                            <ArrowUp className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => moveRule(idx, 1)}
                            disabled={idx === currentRules.length - 1}
                            className="p-1 rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border border-[var(--border-default)] text-[var(--text-secondary)] disabled:opacity-30 cursor-pointer"
                            title="Опустить ниже"
                          >
                            <ArrowDown className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => toggleRule(idx)}
                            className={`p-1 rounded border cursor-pointer ${
                              rule.disabled
                                ? 'bg-[var(--bg-surface)] border-[var(--border-default)] text-[var(--text-muted)]'
                                : 'bg-[var(--ok-bg)] border-[var(--ok-border)] text-[var(--ok-text)]'
                            }`}
                            title={rule.disabled ? 'Включить правило' : 'Отключить правило'}
                          >
                            <Power className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </div>
          </div>
        </div>

        {/* Правая колонка: Diff ДО / ПОСЛЕ */}
        <div className="lg:col-span-5 flex flex-col gap-3">
          <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md overflow-hidden flex flex-col">
            <div className="px-3.5 py-2.5 bg-[var(--bg-subtle)] border-b border-[var(--border-default)] flex items-center justify-between">
              <h3 className="text-sm font-semibold text-[var(--text-primary)]">{t.diffTitle}</h3>
              <div className="flex items-center gap-2 text-xs">
                {regressions.length > 0 && (
                  <span className="px-2 py-0.5 rounded bg-[var(--err-solid)] text-white font-semibold">
                    {regressions.length} {t.regressShort}
                  </span>
                )}
                {improvements.length > 0 && (
                  <span className="px-2 py-0.5 rounded bg-[var(--ok-solid)] text-white font-semibold">
                    +{improvements.length} {t.improveShort}
                  </span>
                )}
              </div>
            </div>

            <div className="p-3.5 flex flex-col gap-2.5">
              {regressions.length > 0 && (
                <div className="bg-[var(--err-bg)] border border-[var(--err-border)] rounded p-2.5 text-xs text-[var(--err-text)] flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5" />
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
                      ? 'bg-[var(--err-bg)] border-[var(--err-border)] text-[var(--err-text)]'
                      : r.status === 'IMPROVEMENT'
                      ? 'bg-[var(--ok-bg)] border-[var(--ok-border)] text-[var(--ok-text)]'
                      : 'bg-[var(--bg-subtle)] border-[var(--border-default)] text-[var(--text-primary)]';
                  return (
                    <div key={r.id} className={`border rounded p-2.5 text-xs ${cls}`}>
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2 font-medium">
                          {r.status === 'REGRESSION' ? (
                            <ShieldAlert className="w-4 h-4 text-[var(--err-solid)] shrink-0" />
                          ) : r.status === 'IMPROVEMENT' ? (
                            <CheckCircle2 className="w-4 h-4 text-[var(--ok-solid)] shrink-0" />
                          ) : (
                            <Minus className="w-4 h-4 text-[var(--text-muted)] shrink-0" />
                          )}
                          <span>{r.label}</span>
                        </div>
                        <span className="font-mono text-[11px] font-semibold">
                          {r.beforeVerdict} → {r.afterVerdict}
                        </span>
                      </div>
                      <div className="text-[11px] opacity-85 mt-1">{r.details}</div>
                    </div>
                  );
                })}
              </div>
            </div>
          </div>

          {/* Блок безопасного CLI-патча */}
          {patch.hasChanges && (
            <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md overflow-hidden flex flex-col">
              <div className="px-3.5 py-2.5 bg-[var(--bg-subtle)] border-b border-[var(--border-default)] flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
                  <Terminal className="w-4 h-4 text-[var(--text-secondary)]" />
                  <span>{t.patchTitle}</span>
                </div>
                <button
                  type="button"
                  onClick={handleCopyPatch}
                  className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border border-[var(--border-default)] text-[var(--text-primary)] cursor-pointer"
                >
                  {patchCopied ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-[var(--ok-solid)]" />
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
              <div className="p-3.5 flex flex-col gap-2">
                {regressions.length > 0 && (
                  <div className="text-[11px] bg-[var(--err-bg)] border border-[var(--err-border)] text-[var(--err-text)] rounded px-2.5 py-1.5">
                    {t.patchRegressWarn(regressions.length)}
                  </div>
                )}
                {patch.warnings.length > 0 && (
                  <div className="text-[11px] bg-[var(--warn-bg)] border border-[var(--warn-border)] text-[var(--warn-text)] rounded px-2.5 py-1.5 space-y-1">
                    {patch.warnings.map((w, i) => (
                      <div key={i}>{w}</div>
                    ))}
                  </div>
                )}
                <pre className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded p-3 text-[11px] font-mono text-[var(--text-primary)] overflow-x-auto whitespace-pre-wrap">
                  {patch.commands}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
