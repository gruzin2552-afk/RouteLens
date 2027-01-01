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
      <div className="bg-[var(--ok-bg)] border border-[var(--ok-border)] rounded-md p-6 text-center flex flex-col items-center gap-2">
        <CheckCircle2 className="w-8 h-8 text-[var(--ok-solid)]" />
        <div className="text-sm font-semibold text-[var(--ok-text)]">
          {t.auditCleanTitle}
        </div>
        <p className="text-xs text-[var(--text-secondary)] max-w-md">
          {t.auditCleanDesc}
        </p>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-2.5">
      {findings.map((f) => {
        const cls =
          f.severity === 'critical'
            ? 'bg-[var(--err-row)] border-[var(--border-default)] border-l-4 border-l-[var(--err-solid)]'
            : f.severity === 'warning'
            ? 'bg-[var(--warn-row)] border-[var(--border-default)] border-l-4 border-l-[var(--warn-solid)]'
            : 'bg-[var(--bg-surface)] border-[var(--border-default)] border-l-4 border-l-[var(--accent)]';
        const badgeCls =
          f.severity === 'critical'
            ? 'bg-[var(--err-solid)] text-white'
            : f.severity === 'warning'
            ? 'bg-[var(--warn-solid)] text-white'
            : 'bg-[var(--accent-soft)] text-[var(--accent-text)] border border-[var(--accent-border)]';
        const icon =
          f.severity === 'critical' ? (
            <ShieldAlert className="w-4 h-4 text-[var(--err-solid)] shrink-0 mt-0.5" />
          ) : f.severity === 'warning' ? (
            <AlertTriangle className="w-4 h-4 text-[var(--warn-solid)] shrink-0 mt-0.5" />
          ) : (
            <Info className="w-4 h-4 text-[var(--accent)] shrink-0 mt-0.5" />
          );
        const label =
          f.severity === 'critical'
            ? 'CRITICAL'
            : f.severity === 'warning'
            ? 'WARNING'
            : 'INFO';

        return (
          <div key={f.id} className={`border rounded-md p-3.5 flex flex-col gap-2 ${cls}`}>
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                {icon}
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <span className={`text-[10px] font-mono font-bold tracking-wider px-1.5 py-0.5 rounded ${badgeCls}`}>
                      {label}
                    </span>
                    <h4 className="text-sm font-semibold text-[var(--text-primary)]">{f.title}</h4>
                  </div>
                  <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">{f.description}</p>
                  <p className="text-xs text-[var(--text-secondary)] mt-1.5">
                    <span className="font-semibold text-[var(--text-primary)]">{t.auditFixLabel}</span>{' '}
                    {f.recommendation}
                  </p>
                </div>
              </div>
              {f.probePacket && (
                <button
                  onClick={() => onProbePacket(f.probePacket!)}
                  className="shrink-0 inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium bg-[var(--bg-surface)] hover:bg-[var(--accent-soft)] border border-[var(--border-default)] hover:border-[var(--accent-border)] text-[var(--text-primary)] hover:text-[var(--accent-text)] transition cursor-pointer"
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
