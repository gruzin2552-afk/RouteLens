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
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-slate-200">
          <FileCode2 className="w-4 h-4 text-cyan-400" />
          <span>{t.configTitle}</span>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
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
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-500/35 cursor-pointer"
            title={t.uploadFileTitle}
          >
            <Upload className="w-3 h-3" />
            {t.uploadFile}
          </button>
          <button
            onClick={handleAnonymize}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-amber-500/15 hover:bg-amber-500/25 text-amber-200 border border-amber-500/35 cursor-pointer"
            title={t.maskIpTitle}
          >
            <EyeOff className="w-3 h-3" />
            {t.maskIp}
          </button>
          <button
            onClick={handleCopy}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
            title={t.copyConfigTitle}
          >
            {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
            {copied ? t.copied : t.copy}
          </button>
          <button
            onClick={onReset}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
            title={t.resetTitle}
          >
            <RotateCcw className="w-3 h-3" />
            {t.reset}
          </button>
          <button
            onClick={onClear}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-slate-800 hover:bg-rose-950/60 text-slate-400 hover:text-rose-300 border border-slate-700 cursor-pointer"
            title={t.clearTitle}
          >
            <Trash2 className="w-3 h-3" />
          </button>
        </div>
      </div>

      <p className="text-[11px] text-slate-400 leading-relaxed">
        {t.configHintStart}{' '}
        <code className="text-cyan-300 font-mono">MikroTik /export</code>,{' '}
        <code className="text-cyan-300 font-mono">iptables-save</code>,{' '}
        <code className="text-cyan-300 font-mono">nft list ruleset</code>,{' '}
        <code className="text-cyan-300 font-mono">ufw status verbose</code>.{' '}
        <button
          type="button"
          onClick={onOpenHelp}
          className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
        >
          {t.configHintLink}
        </button>
      </p>

      {maskMessage && (
        <div className="text-xs bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 rounded-lg px-2.5 py-2 flex items-center justify-between gap-2">
          <span>{maskMessage}</span>
          {prevBeforeMask !== null && (
            <button
              type="button"
              onClick={handleUndoMask}
              className="shrink-0 underline text-emerald-300 hover:text-white cursor-pointer"
            >
              {t.undo}
            </button>
          )}
        </div>
      )}

      {fileMessage && (
        <div className="text-xs bg-emerald-500/10 border border-emerald-500/30 text-emerald-200 rounded-lg px-2.5 py-2 flex items-center justify-between gap-2">
          <span>{fileMessage}</span>
          <button
            type="button"
            onClick={() => setFileMessage(null)}
            className="shrink-0 text-emerald-300 hover:text-white cursor-pointer"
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
          className={`w-full h-56 bg-slate-950 border rounded-lg p-3 font-mono text-xs text-slate-200 leading-relaxed focus:outline-none focus:border-cyan-500/60 resize-y transition ${
            isDragging ? 'border-cyan-400 ring-2 ring-cyan-500/30' : 'border-slate-800'
          }`}
        />
        {isDragging && (
          <div className="pointer-events-none absolute inset-0 rounded-lg bg-slate-950/85 border-2 border-dashed border-cyan-400 flex items-center justify-center text-xs font-semibold text-cyan-300">
            {t.dropFileHint}
          </div>
        )}
      </div>

      {parsed.parseWarnings.length > 0 && (
        <div className="text-xs bg-amber-500/10 border border-amber-500/30 text-amber-300 rounded-lg p-2 flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <div>{parsed.parseWarnings.join('; ')}</div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-2 text-xs">
        <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5">
          <div className="text-slate-500 mb-1">{t.ifacesBoxTitle}</div>
          <div className="font-mono text-slate-300 space-y-0.5">
            {Object.entries(parsed.interfaceLists).length > 0 ? (
              Object.entries(parsed.interfaceLists).map(([list, members]) => (
                <div key={list}>
                  <span className="text-cyan-400">{list}</span>: {members.join(', ') || '—'}
                </div>
              ))
            ) : (
              <div>{parsed.interfaces.join(', ') || t.notFound}</div>
            )}
          </div>
        </div>
        <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5">
          <div className="text-slate-500 mb-1">{t.routerIpBoxTitle}</div>
          <div className="font-mono text-slate-300 space-y-0.5">
            {parsed.routerAddresses.length > 0 ? (
              parsed.routerAddresses.map((addr) => (
                <div key={`${addr.interface}-${addr.address}`}>
                  <span className="text-emerald-400">{addr.ip}</span>{' '}
                  <span className="text-slate-500">({addr.interface})</span>
                </div>
              ))
            ) : (
              <div className="text-slate-500">{t.notSet}</div>
            )}
            <div className="text-[10px] text-slate-400 pt-1">
              Default: INPUT={parsed.defaultPolicies.input}, FWD={parsed.defaultPolicies.forward}
            </div>
            {parsed.macWinboxAllowedList && (
              <div className="text-[10px] text-cyan-400 pt-0.5">
                MAC-WinBox: {parsed.macWinboxAllowedList}
              </div>
            )}
            {parsed.ipServices && Object.keys(parsed.ipServices).length > 0 && (
              <div className="text-[10px] text-slate-400 pt-0.5 break-words">
                /ip service:{' '}
                {Object.values(parsed.ipServices)
                  .map((s) => (s.disabled ? `${s.name}:off` : `${s.name}:${s.port}${s.address ? ` (${s.address})` : ''}`))
                  .join(', ')}
              </div>
            )}
            {parsed.format === 'mikrotik' && parsed.routerAddresses.length === 0 && (
              <div className="text-[10px] text-amber-400 pt-0.5">{t.noRouterIpsHint}</div>
            )}
          </div>
        </div>
      </div>

      {parsed.ignoredSections && parsed.ignoredSections.length > 0 && (
        <div className="text-[11px] bg-slate-950/70 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-400">
          <span className="font-semibold text-amber-400">{t.ignoredSectionsLabel}</span>{' '}
          <span className="font-mono">{parsed.ignoredSections.join(', ')}</span>
        </div>
      )}
    </div>
  );
}
