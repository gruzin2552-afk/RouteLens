import { useState } from 'react';
import {
  CheckCircle2,
  XCircle,
  ArrowRight,
  AlertCircle,
  Eye,
  EyeOff,
  Repeat,
} from 'lucide-react';
import type { SimulationResult } from '../engine/types';
import { TRANSLATIONS, type Locale } from '../i18n';

interface PacketFlowViewProps {
  locale: Locale;
  result: SimulationResult;
}

export function PacketFlowView({ locale, result }: PacketFlowViewProps) {
  const t = TRANSLATIONS[locale];
  const [onlyMatched, setOnlyMatched] = useState(false);

  const isAccept = result.verdict === 'ACCEPT';
  const isDrop = result.verdict === 'DROP' || result.verdict === 'REJECT';

  const verdictBorderCls = isAccept
    ? 'border-l-[var(--ok-solid)]'
    : isDrop
    ? 'border-l-[var(--err-solid)]'
    : 'border-l-[var(--warn-solid)]';

  const verdictBadgeCls = isAccept
    ? 'bg-[var(--ok-solid)] text-white'
    : isDrop
    ? 'bg-[var(--err-solid)] text-white'
    : 'bg-[var(--warn-solid)] text-white';

  const verdictShort =
    result.verdict === 'ACCEPT'
      ? 'ACCEPTED'
      : result.verdict === 'DROP'
      ? 'DROP'
      : result.verdict === 'UNKNOWN'
      ? 'UNKNOWN'
      : 'REJECT';

  return (
    <div className="flex flex-col gap-3">
      {/* Итоговый вердикт в стиле Wireshark Daylight */}
      <div
        className={`bg-[var(--bg-surface)] border border-[var(--border-default)] border-l-4 rounded-md px-4 py-3 flex flex-wrap items-center justify-between gap-3 ${verdictBorderCls}`}
      >
        <div className="flex items-center gap-3">
          <span className={`inline-flex items-center gap-1.5 font-mono text-xs font-bold tracking-wide px-2.5 py-1 rounded ${verdictBadgeCls}`}>
            {isAccept ? (
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            ) : isDrop ? (
              <XCircle className="w-3.5 h-3.5 shrink-0" />
            ) : (
              <AlertCircle className="w-3.5 h-3.5 shrink-0" />
            )}
            {verdictShort}
          </span>
          <div>
            <div className="text-xs font-mono font-semibold text-[var(--text-primary)]">
              {result.originalPacket.srcIp} → {result.originalPacket.dstIp}
              {result.originalPacket.protocol !== 'icmp' && `:${result.originalPacket.dstPort}`} (
              {result.originalPacket.protocol}, {result.originalPacket.connectionState}, in:{' '}
              {result.originalPacket.inInterface})
            </div>
            <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
              {result.verdict === 'ACCEPT'
                ? t.verdictAccept
                : result.verdict === 'DROP'
                ? t.verdictDrop
                : result.verdict === 'UNKNOWN'
                ? t.verdictUnknown(result.provisionalVerdict)
                : t.verdictReject}
            </div>
          </div>
        </div>

        <div className="text-right text-xs">
          <div className="text-[var(--text-secondary)]">
            {t.chainLabel}{' '}
            <span className="font-mono font-semibold text-[var(--text-primary)]">{result.routeType}</span>
          </div>
          <div className="font-mono text-[11px] text-[var(--text-muted)] mt-0.5">
            {result.decidingRule === 'IMPLICIT_DEFAULT_ACCEPT'
              ? t.defaultAccept
              : result.decidingRule === 'IMPLICIT_DEFAULT_DROP'
              ? t.defaultDrop
              : result.decidingRule
              ? `${t.decidingRule} ${result.decidingRule.table} #${result.decidingRule.index}`
              : '—'}
          </div>
        </div>
      </div>

      {/* NAT трансформации */}
      {(result.natApplied.dstNat || result.natApplied.srcNat) && (
        <div className="bg-[var(--warn-bg)] border border-[var(--warn-border)] rounded-md px-3.5 py-2 flex flex-wrap items-center gap-4 text-xs text-[var(--warn-text)]">
          <span className="inline-flex items-center gap-1.5 font-semibold">
            <Repeat className="w-3.5 h-3.5" />
            {t.natApplied}
          </span>
          {result.natApplied.dstNat && (
            <span className="font-mono">DST-NAT: {result.natApplied.dstNat}</span>
          )}
          {result.natApplied.srcNat && (
            <span className="font-mono">SRC-NAT: {result.natApplied.srcNat}</span>
          )}
        </div>
      )}

      {/* Предупреждение о неподдерживаемых матчерах */}
      {result.unsupportedRulesEncountered && result.unsupportedRulesEncountered.length > 0 && (
        <div className="bg-[var(--warn-bg)] border border-[var(--warn-border)] rounded-md px-3.5 py-2 flex items-start gap-2.5 text-xs text-[var(--warn-text)]">
          <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{t.unsupportedWarn(result.unsupportedRulesEncountered.length)}</span>
        </div>
      )}

      {/* Горизонтальная схема этапов */}
      <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md px-3.5 py-2.5 flex flex-wrap items-center gap-2">
        {result.stages.map((stage, i) => {
          const hasMatch = stage.steps.some((s) => s.status === 'MATCH');
          const hasDrop = stage.steps.some(
            (s) => s.status === 'MATCH' && (s.rule.action === 'drop' || s.rule.action === 'reject')
          );
          const chipCls = hasDrop
            ? 'bg-[var(--err-bg)] border-[var(--err-border)] text-[var(--err-text)]'
            : hasMatch
            ? 'bg-[var(--match-bg)] border-[var(--match-border)] text-[var(--match-text)]'
            : 'bg-[var(--bg-subtle)] border-[var(--border-default)] text-[var(--text-secondary)]';
          return (
            <div key={stage.id} className="flex items-center gap-2">
              <div className={`px-2.5 py-1 rounded border font-mono text-[11px] font-semibold ${chipCls}`}>
                {stage.title}
              </div>
              {i < result.stages.length - 1 && (
                <ArrowRight className="w-3.5 h-3.5 text-[var(--text-muted)]" />
              )}
            </div>
          );
        })}
      </div>

      {/* Переключатель фильтра шагов */}
      <div className="flex items-center justify-between pt-0.5">
        <h3 className="text-sm font-semibold text-[var(--text-primary)]">{t.traceTitle}</h3>
        <button
          onClick={() => setOnlyMatched((v) => !v)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] border border-[var(--border-default)] text-[var(--text-secondary)] cursor-pointer"
        >
          {onlyMatched ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
          {onlyMatched ? t.showAll : t.onlyMatched}
        </button>
      </div>

      {/* Детализация по этапам в табличном стиле Wireshark */}
      <div className="flex flex-col gap-3">
        {result.stages.map((stage) => {
          const visibleSteps = onlyMatched
            ? stage.steps.filter(
                (s) =>
                  s.status === 'MATCH' ||
                  s.status === 'MATCH_PASSTHROUGH' ||
                  s.status === 'UNSUPPORTED'
              )
            : stage.steps;

          return (
            <div
              key={stage.id}
              className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md overflow-hidden"
            >
              <div className="px-3.5 py-2 bg-[var(--bg-subtle)] border-b border-[var(--border-default)] flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-bold text-[var(--text-primary)]">{stage.title}</span>
                <span className="text-xs text-[var(--text-secondary)]">{stage.summary}</span>
              </div>

              {visibleSteps.length === 0 ? (
                <div className="px-3.5 py-2.5 text-xs text-[var(--text-muted)]">
                  {stage.steps.length === 0 ? t.noRulesStage : t.noMatchedStage}
                </div>
              ) : (
                <div className="divide-y divide-[var(--border-muted)]">
                  {visibleSteps.map((step) => {
                    const isRuleDrop = step.rule.action === 'drop' || step.rule.action === 'reject';
                    const isRuleAccept = step.rule.action === 'accept';
                    const isRuleNat =
                      step.rule.table === 'nat' ||
                      step.rule.action === 'dst-nat' ||
                      step.rule.action === 'src-nat' ||
                      step.rule.action === 'masquerade';

                    const rowCls =
                      step.status === 'MATCH'
                        ? isRuleDrop
                          ? 'bg-[var(--err-bg)] border-l-2 border-l-[var(--err-solid)]'
                          : 'bg-[var(--match-bg)] border-l-2 border-l-[var(--match-solid)]'
                        : step.status === 'UNSUPPORTED'
                        ? 'bg-[var(--warn-bg)] border-l-2 border-l-[var(--warn-solid)]'
                        : step.status === 'MATCH_PASSTHROUGH'
                        ? 'bg-[var(--accent-soft)]'
                        : step.status === 'DISABLED'
                        ? 'bg-[var(--bg-subtle)] opacity-60'
                        : isRuleAccept
                        ? 'bg-[var(--ok-row)]'
                        : isRuleDrop
                        ? 'bg-[var(--err-row)]'
                        : isRuleNat
                        ? 'bg-[var(--warn-row)]'
                        : 'bg-[var(--bg-surface)]';

                    const badgeCls =
                      step.status === 'MATCH'
                        ? isRuleDrop
                          ? 'bg-[var(--err-solid)] text-white border-[var(--err-solid)]'
                          : 'bg-[var(--match-solid)] text-white border-[var(--match-solid)]'
                        : step.status === 'MATCH_PASSTHROUGH'
                        ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] border-[var(--accent-border)]'
                        : step.status === 'UNSUPPORTED'
                        ? 'bg-[var(--warn-solid)] text-white border-[var(--warn-solid)]'
                        : step.status === 'DISABLED'
                        ? 'bg-[var(--bg-subtle)] text-[var(--text-muted)] border-[var(--border-default)]'
                        : 'bg-[var(--bg-surface)] text-[var(--text-secondary)] border-[var(--border-default)]';

                    return (
                      <div
                        key={`${stage.id}-${step.rule.id}`}
                        className={`px-3.5 py-2 text-xs flex flex-col gap-0.5 ${rowCls}`}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2 flex-wrap">
                            <span className={`font-mono text-[10px] font-bold px-1.5 py-0.5 rounded border ${badgeCls}`}>
                              {step.status === 'MATCH_PASSTHROUGH' ? 'PASS' : step.status}
                            </span>
                            <span className="font-mono text-[var(--text-muted)]">#{step.rule.index}</span>
                            <span className="font-mono font-semibold text-[var(--text-primary)]">{step.rule.action}</span>
                            {step.rule.comment && (
                              <span className="text-[var(--text-secondary)] italic">"{step.rule.comment}"</span>
                            )}
                          </div>
                          {step.effect && (
                            <span className="text-[11px] font-semibold text-[var(--accent-text)]">{step.effect}</span>
                          )}
                        </div>
                        <div className="text-[11px] text-[var(--text-muted)] font-mono truncate" title={step.rule.rawLine}>
                          {step.rule.rawLine}
                        </div>
                        <div className="text-[11px] text-[var(--text-secondary)]">
                          {step.status === 'MATCH' || step.status === 'MATCH_PASSTHROUGH'
                            ? '✓ '
                            : '→ '}
                          {step.reasons.join(' · ')}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
