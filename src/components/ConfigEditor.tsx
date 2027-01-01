import { useRef, useState, type ChangeEvent, type DragEvent } from 'react';
import { RotateCcw, Trash2, FileCode2, AlertTriangle, EyeOff, Copy, Check, Upload } from 'lucide-react';
import { anonymizeConfig } from '../engine/anonymizer';
import { FORMAT_LABELS } from '../engine/parseAny';
import type { ParsedConfig } from '../engine/types';
import { TRANSLATIONS, type Locale } from '../i18n';

interface ConfigEditorProps {
  locale: Locale;
  value: string;
  onChange: (val: string) => void;
  parsed: ParsedConfig;
  onReset: () => void;
  onClear: () => void;
  onOpenHelp: () => void;
}

export function ConfigEditor({ locale, value, onChange, parsed, onReset, onClear, onOpenHelp }: ConfigEditorProps) {
  const t = TRANSLATIONS[locale];
  const [maskMessage, setMaskMessage] = useState<string | null>(null);
  const [prevBeforeMask, setPrevBeforeMask] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [fileMessage, setFileMessage] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const loadConfigFile = async (file: File) => {
    const content = await file.text();
    onChange(content);
    setPrevBeforeMask(null);
    setMaskMessage(null);
    setFileMessage(t.fileLoaded(file.name));
  };

  const handleFileChange = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      void loadConfigFile(file);
    }
    e.target.value = '';
  };

  const handleDragOver = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(true);
  };

  const handleDragLeave = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
  };

  const handleDrop = (e: DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      void loadConfigFile(file);
    }
  };

  const handleAnonymize = () => {
    const res = anonymizeConfig(value, { maskPrivate: false });
    if (res.mappings.length === 0) {
      setMaskMessage(t.maskNotFound);
      return;
    }
    setPrevBeforeMask(value);
    onChange(res.text);
    setMaskMessage(t.maskDone(res.mappings.length));
  };

  const handleUndoMask = () => {
    if (prevBeforeMask !== null) {
      onChange(prevBeforeMask);
      setPrevBeforeMask(null);
      setMaskMessage(null);
    }
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md overflow-hidden flex flex-col">
      <div className="px-3.5 py-2.5 bg-[var(--bg-subtle)] border-b border-[var(--border-default)] flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
          <FileCode2 className="w-4 h-4 text-[var(--text-secondary)]" />
          <span>{t.configTitle}</span>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-[var(--accent-soft)] text-[var(--accent-text)] border border-[var(--accent-border)]">
            {t.autoPrefix} {FORMAT_LABELS[parsed.format]}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <input
            ref={fileInputRef}
            type="file"
            accept=".rsc,.txt,.conf,.rules,.cfg,.nft,.log"
            onChange={handleFileChange}
            className="hidden"
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] text-[var(--text-primary)] border border-[var(--border-default)] cursor-pointer"
            title={t.uploadFileTitle}
          >
            <Upload className="w-3 h-3 text-[var(--text-secondary)]" />
            {t.uploadFile}
          </button>
          <button
            onClick={handleAnonymize}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium rounded bg-[var(--warn-bg)] hover:opacity-90 text-[var(--warn-text)] border border-[var(--warn-border)] cursor-pointer"
            title={t.maskIpTitle}
          >
            <EyeOff className="w-3 h-3" />
            {t.maskIp}
          </button>
          <button
            onClick={handleCopy}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] border border-[var(--border-default)] cursor-pointer"
            title={t.copyConfigTitle}
          >
            {copied ? <Check className="w-3 h-3 text-[var(--ok-solid)]" /> : <Copy className="w-3 h-3" />}
            {copied ? t.copied : t.copy}
          </button>
          <button
            onClick={onReset}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium rounded bg-[var(--bg-surface)] hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] border border-[var(--border-default)] cursor-pointer"
            title={t.resetTitle}
          >
            <RotateCcw className="w-3 h-3" />
            {t.reset}
          </button>
          <button
            onClick={onClear}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded bg-[var(--bg-surface)] hover:bg-[var(--err-bg)] text-[var(--text-secondary)] hover:text-[var(--err-text)] border border-[var(--border-default)] hover:border-[var(--err-border)] cursor-pointer"
            title={t.clearTitle}
          >
            <Trash2 className="w-3 h-3" />
          </button>
        </div>
      </div>

      <div className="p-3.5 flex flex-col gap-3">
        <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">
          {t.configHintStart}{' '}
          <code className="text-[var(--text-primary)] bg-[var(--bg-subtle)] px-1 py-0.5 rounded font-mono">MikroTik /export</code>,{' '}
          <code className="text-[var(--text-primary)] bg-[var(--bg-subtle)] px-1 py-0.5 rounded font-mono">iptables-save</code>,{' '}
          <code className="text-[var(--text-primary)] bg-[var(--bg-subtle)] px-1 py-0.5 rounded font-mono">nft list ruleset</code>,{' '}
          <code className="text-[var(--text-primary)] bg-[var(--bg-subtle)] px-1 py-0.5 rounded font-mono">ufw status verbose</code>.{' '}
          <button
            type="button"
            onClick={onOpenHelp}
            className="text-[var(--accent)] hover:underline cursor-pointer"
          >
            {t.configHintLink}
          </button>
        </p>

        {maskMessage && (
          <div className="text-xs bg-[var(--ok-bg)] border border-[var(--ok-border)] text-[var(--ok-text)] rounded px-2.5 py-2 flex items-center justify-between gap-2">
            <span>{maskMessage}</span>
            {prevBeforeMask !== null && (
              <button
                type="button"
                onClick={handleUndoMask}
                className="shrink-0 underline font-semibold cursor-pointer"
              >
                {t.undo}
              </button>
            )}
          </div>
        )}

        {fileMessage && (
          <div className="text-xs bg-[var(--ok-bg)] border border-[var(--ok-border)] text-[var(--ok-text)] rounded px-2.5 py-2 flex items-center justify-between gap-2">
            <span>{fileMessage}</span>
            <button
              type="button"
              onClick={() => setFileMessage(null)}
              className="shrink-0 font-bold cursor-pointer"
              title="×"
            >
              ×
            </button>
          </div>
        )}

        <div
          onDragOver={handleDragOver}
          onDragLeave={handleDragLeave}
          onDrop={handleDrop}
          className="relative"
        >
          <textarea
            value={value}
            onChange={(e) => onChange(e.target.value)}
            spellCheck={false}
            placeholder={t.configPlaceholder}
            className={`w-full h-56 bg-[var(--bg-code)] border rounded p-3 font-mono text-xs text-[var(--text-primary)] leading-relaxed focus:outline-none focus:border-[var(--accent)] resize-y transition ${
              isDragging ? 'border-[var(--accent)] bg-[var(--accent-soft)]' : 'border-[var(--border-default)]'
            }`}
          />
          {isDragging && (
            <div className="pointer-events-none absolute inset-0 rounded bg-[var(--accent-soft)] border-2 border-dashed border-[var(--accent)] flex items-center justify-center text-xs font-semibold text-[var(--accent-text)]">
              {t.dropFileHint}
            </div>
          )}
        </div>

        {parsed.parseWarnings.length > 0 && (
          <div className="text-xs bg-[var(--warn-bg)] border border-[var(--warn-border)] text-[var(--warn-text)] rounded p-2 flex items-start gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <div>{parsed.parseWarnings.join('; ')}</div>
          </div>
        )}

        <div className="grid grid-cols-2 gap-2 text-xs">
          <div className="bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded p-2.5">
            <div className="text-[var(--text-muted)] text-[11px] font-semibold mb-1">{t.ifacesBoxTitle}</div>
            <div className="font-mono text-[var(--text-primary)] space-y-0.5 text-[11px]">
              {Object.entries(parsed.interfaceLists).length > 0 ? (
                Object.entries(parsed.interfaceLists).map(([list, members]) => (
                  <div key={list}>
                    <span className="text-[var(--accent-text)] font-semibold">{list}</span>: {members.join(', ') || '—'}
                  </div>
                ))
              ) : (
                <div>{parsed.interfaces.join(', ') || t.notFound}</div>
              )}
            </div>
          </div>
          <div className="bg-[var(--bg-subtle)] border border-[var(--border-default)] rounded p-2.5">
            <div className="text-[var(--text-muted)] text-[11px] font-semibold mb-1">{t.routerIpBoxTitle}</div>
            <div className="font-mono text-[var(--text-primary)] space-y-0.5 text-[11px]">
              {parsed.routerAddresses.length > 0 ? (
                parsed.routerAddresses.map((addr) => (
                  <div key={`${addr.interface}-${addr.address}`}>
                    <span className="text-[var(--ok-text)] font-semibold">{addr.ip}</span>{' '}
                    <span className="text-[var(--text-muted)]">({addr.interface})</span>
                  </div>
                ))
              ) : (
                <div className="text-[var(--text-muted)]">{t.notSet}</div>
              )}
              <div className="text-[10px] text-[var(--text-secondary)] pt-1">
                Default: INPUT={parsed.defaultPolicies.input}, FWD={parsed.defaultPolicies.forward}
              </div>
              {parsed.macWinboxAllowedList && (
                <div className="text-[10px] text-[var(--accent-text)] pt-0.5">
                  MAC-WinBox: {parsed.macWinboxAllowedList}
                </div>
              )}
              {parsed.ipServices && Object.keys(parsed.ipServices).length > 0 && (
                <div className="text-[10px] text-[var(--text-secondary)] pt-0.5 break-words">
                  /ip service:{' '}
                  {Object.values(parsed.ipServices)
                    .map((s) => (s.disabled ? `${s.name}:off` : `${s.name}:${s.port}${s.address ? ` (${s.address})` : ''}`))
                    .join(', ')}
                </div>
              )}
              {parsed.format === 'mikrotik' && parsed.routerAddresses.length === 0 && (
                <div className="text-[10px] text-[var(--warn-text)] pt-0.5">{t.noRouterIpsHint}</div>
              )}
            </div>
          </div>
        </div>

        {parsed.ignoredSections && parsed.ignoredSections.length > 0 && (
          <div className="text-[11px] bg-[var(--warn-bg)] border border-[var(--warn-border)] rounded px-2.5 py-1.5 text-[var(--warn-text)]">
            <span className="font-semibold">{t.ignoredSectionsLabel}</span>{' '}
            <span className="font-mono">{parsed.ignoredSections.join(', ')}</span>
          </div>
        )}
      </div>
    </div>
  );
}
