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
  const isDrop = result.verdict === 'DROP';

  const bannerCls = isAccept
    ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
    : isDrop
    ? 'bg-rose-500/10 border-rose-500/40 text-rose-300'
    : 'bg-amber-500/10 border-amber-500/40 text-amber-300';

  return (
    <div className="flex flex-col gap-4">
      {/* Итоговый вердикт */}
      <div className={`border rounded-xl p-4 flex flex-wrap items-center justify-between gap-3 ${bannerCls}`}>
        <div className="flex items-center gap-3">
          {isAccept ? (
            <CheckCircle2 className="w-7 h-7 shrink-0" />
          ) : isDrop ? (
            <XCircle className="w-7 h-7 shrink-0" />
          ) : (
            <AlertCircle className="w-7 h-7 shrink-0" />
          )}
          <div>
            <div className="text-base font-bold tracking-wide">
              {result.verdict === 'ACCEPT'
                ? t.verdictAccept
                : result.verdict === 'DROP'
                ? t.verdictDrop
                : result.verdict === 'UNKNOWN'
                ? t.verdictUnknown(result.provisionalVerdict)
                : t.verdictReject}
            </div>
            <div className="text-xs opacity-90 font-mono mt-0.5">
              {result.originalPacket.srcIp} → {result.originalPacket.dstIp}
              {result.originalPacket.protocol !== 'icmp' && `:${result.originalPacket.dstPort}`} (
              {result.originalPacket.protocol}, {result.originalPacket.connectionState}, in:{' '}
              {result.originalPacket.inInterface})
            </div>
          </div>
        </div>

        <div className="text-right text-xs">
          <div className="opacity-80">{t.chainLabel} <span className="font-mono font-semibold">{result.routeType}</span></div>
          <div className="font-mono mt-0.5">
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
        <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-lg px-3.5 py-2.5 flex flex-wrap items-center gap-4 text-xs text-cyan-200">
          <span className="inline-flex items-center gap-1.5 font-semibold text-cyan-300">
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
        <div className="bg-amber-500/10 border border-amber-500/40 rounded-lg px-3.5 py-2.5 flex items-start gap-2.5 text-xs text-amber-200">
          <AlertCircle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          <span>{t.unsupportedWarn(result.unsupportedRulesEncountered.length)}</span>
        </div>
      )}

      {/* Горизонтальная схема этапов */}
      <div className="flex flex-wrap items-center gap-2">
        {result.stages.map((stage, i) => {
          const hasMatch = stage.steps.some((s) => s.status === 'MATCH');
          const hasDrop = stage.steps.some(
            (s) => s.status === 'MATCH' && (s.rule.action === 'drop' || s.rule.action === 'reject')
          );
          const chipCls = hasDrop
            ? 'bg-rose-500/15 border-rose-500/40 text-rose-300'
            : hasMatch
            ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
            : 'bg-slate-900 border-slate-800 text-slate-300';
          return (
            <div key={stage.id} className="flex items-center gap-2">
              <div className={`px-3 py-1.5 rounded-lg border text-xs font-medium ${chipCls}`}>
                <div className="font-mono text-[11px] font-semibold">{stage.title}</div>
              </div>
              {i < result.stages.length - 1 && (
                <ArrowRight className="w-3.5 h-3.5 text-slate-600" />
              )}
            </div>
          );
        })}
      </div>

      {/* Переключатель фильтра шагов */}
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-200">{t.traceTitle}</h3>
        <button
          onClick={() => setOnlyMatched((v) => !v)}
          className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 cursor-pointer"
        >
          {onlyMatched ? <Eye className="w-3.5 h-3.5" /> : <EyeOff className="w-3.5 h-3.5" />}
          {onlyMatched ? t.showAll : t.onlyMatched}
        </button>
      </div>

      {/* Детализация по этапам */}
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
              className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
            >
              <div className="px-4 py-2.5 bg-slate-800/50 border-b border-slate-800 flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-cyan-300">{stage.title}</span>
                <span className="text-xs text-slate-400">{stage.summary}</span>
              </div>

              {visibleSteps.length === 0 ? (
                <div className="px-4 py-2.5 text-xs text-slate-500">
                  {stage.steps.length === 0 ? t.noRulesStage : t.noMatchedStage}
                </div>
              ) : (
                <div className="divide-y divide-slate-800/70">
                  {visibleSteps.map((step) => {
                    const badgeCls =
                      step.status === 'MATCH'
                        ? step.rule.action === 'drop' || step.rule.action === 'reject'
                          ? 'bg-rose-500/20 text-rose-300 border-rose-500/40'
                          : 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                        : step.status === 'MATCH_PASSTHROUGH'
                        ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                        : step.status === 'UNSUPPORTED'
                        ? 'bg-amber-500/20 text-amber-300 border-amber-500/45'
                        : step.status === 'DISABLED'
                        ? 'bg-slate-700/40 text-slate-500 border-slate-700'
                        : 'bg-slate-800/60 text-slate-400 border-slate-700/60';

                    return (
                      <div key={`${stage.id}-${step.rule.id}`} className="px-4 py-2.5 text-xs flex flex-col gap-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span className={`font-mono text-[10px] font-semibold px-1.5 py-0.5 rounded border ${badgeCls}`}>
                              {step.status === 'MATCH_PASSTHROUGH' ? 'PASS' : step.status}
                            </span>
                            <span className="font-mono text-slate-400">#{step.rule.index}</span>
                            <span className="font-mono font-semibold text-slate-200">{step.rule.action}</span>
                            {step.rule.comment && (
                              <span className="text-slate-400 italic">"{step.rule.comment}"</span>
                            )}
                          </div>
                          {step.effect && (
                            <span className="text-[11px] font-medium text-cyan-300">{step.effect}</span>
                          )}
                        </div>
                        <div className="text-[11px] text-slate-500 font-mono truncate" title={step.rule.rawLine}>
                          {step.rule.rawLine}
                        </div>
                        <div className="text-[11px] text-slate-400">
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
