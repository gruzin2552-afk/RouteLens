import { ShieldAlert, AlertTriangle, Info, CheckCircle2, Play } from 'lucide-react';
import type { AuditFinding, TestPacket } from '../engine/types';
import { TRANSLATIONS, type Locale } from '../i18n';

interface AuditPanelProps {
  locale: Locale;
  findings: AuditFinding[];
  onProbePacket: (packet: TestPacket) => void;
}

export function AuditPanel({ locale, findings, onProbePacket }: AuditPanelProps) {
  const t = TRANSLATIONS[locale];
  if (findings.length === 0) {
    return (
      <div className="bg-emerald-500/10 border border-emerald-500/30 rounded-xl p-6 text-center flex flex-col items-center gap-2">
        <CheckCircle2 className="w-8 h-8 text-emerald-400" />
        <div className="text-sm font-semibold text-emerald-300">
          {t.auditCleanTitle}
        </div>
        <p className="text-xs text-slate-400 max-w-md">
          {t.auditCleanDesc}
        </p>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-3">
      {findings.map((f) => {
        const cls =
          f.severity === 'critical'
            ? 'bg-rose-500/10 border-rose-500/35'
            : f.severity === 'warning'
            ? 'bg-amber-500/10 border-amber-500/35'
            : 'bg-slate-900 border-slate-700/80';
        const icon =
          f.severity === 'critical' ? (
            <ShieldAlert className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          ) : f.severity === 'warning' ? (
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
          ) : (
            <Info className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
          );
        const label =
          f.severity === 'critical'
            ? 'CRITICAL'
            : f.severity === 'warning'
            ? 'WARNING'
            : 'INFO';

        return (
          <div key={f.id} className={`border rounded-xl p-4 flex flex-col gap-2 ${cls}`}>
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                {icon}
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className="text-[10px] font-mono font-bold tracking-wider px-1.5 py-0.5 rounded bg-slate-950/60 border border-slate-700/60 text-slate-300">
                      {label}
                    </span>
                    <h4 className="text-sm font-semibold text-slate-100">{f.title}</h4>
                  </div>
                  <p className="text-xs text-slate-300 mt-1 leading-relaxed">{f.description}</p>
                  <p className="text-xs text-slate-400 mt-1.5">
                    <span className="font-semibold text-slate-300">{t.auditFixLabel}</span>{' '}
                    {f.recommendation}
                  </p>
                </div>
              </div>
              {f.probePacket && (
                <button
                  onClick={() => onProbePacket(f.probePacket!)}
                  className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-slate-800 hover:bg-cyan-900/60 border border-slate-600 hover:border-cyan-500/60 text-slate-100 transition cursor-pointer"
                >
                  <Play className="w-3 h-3" />
                  {t.auditProbeButton}
                </button>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
