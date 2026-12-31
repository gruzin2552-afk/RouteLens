import { useState } from 'react';
import { RotateCcw, Trash2, FileCode2, AlertTriangle, EyeOff, Copy, Check } from 'lucide-react';
import { anonymizeConfig } from '../engine/anonymizer';
import { FORMAT_LABELS } from '../engine/parseAny';
import type { ParsedConfig } from '../engine/types';

interface ConfigEditorProps {
  value: string;
  onChange: (val: string) => void;
  parsed: ParsedConfig;
  onReset: () => void;
  onClear: () => void;
  onOpenHelp: () => void;
}

export function ConfigEditor({ value, onChange, parsed, onReset, onClear, onOpenHelp }: ConfigEditorProps) {
  const [maskMessage, setMaskMessage] = useState<string | null>(null);
  const [prevBeforeMask, setPrevBeforeMask] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const handleAnonymize = () => {
    const res = anonymizeConfig(value, { maskPrivate: false });
    if (res.mappings.length === 0) {
      setMaskMessage('Публичных IP для замены не найдено (RFC 5737 и локальные адреса сохранены).');
      return;
    }
    setPrevBeforeMask(value);
    onChange(res.text);
    setMaskMessage(`Замаскировано публичных IP: ${res.mappings.length}. Теперь конфиг безопасен для отправки в чат или на форум.`);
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
          <span>Конфиг фаервола</span>
          <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
            Авто: {FORMAT_LABELS[parsed.format]}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <button
            onClick={handleAnonymize}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-amber-500/15 hover:bg-amber-500/25 text-amber-200 border border-amber-500/35 cursor-pointer"
            title="Заменить реальные публичные IP на тестовые RFC 5737"
          >
            <EyeOff className="w-3 h-3" />
            Замазать IP
          </button>
          <button
            onClick={handleCopy}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
            title="Скопировать конфиг"
          >
            {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
            {copied ? 'Готово' : 'Копия'}
          </button>
          <button
            onClick={onReset}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer"
            title="Сбросить к текущему демо"
          >
            <RotateCcw className="w-3 h-3" />
            Сброс
          </button>
          <button
            onClick={onClear}
            className="inline-flex items-center gap-1 px-2 py-1 text-xs rounded-md bg-slate-800 hover:bg-rose-950/60 text-slate-400 hover:text-rose-300 border border-slate-700 cursor-pointer"
            title="Очистить"
          >
            <Trash2 className="w-3 h-3" />
          </button>
        </div>
      </div>

      <p className="text-[11px] text-slate-400 leading-relaxed">
        Поддерживаются <code className="text-cyan-300 font-mono">MikroTik /export</code>,{' '}
        <code className="text-cyan-300 font-mono">iptables-save</code>,{' '}
        <code className="text-cyan-300 font-mono">nft list ruleset</code> и{' '}
        <code className="text-cyan-300 font-mono">ufw status verbose</code>.{' '}
        <button
          type="button"
          onClick={onOpenHelp}
          className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
        >
          Как выгрузить?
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
              Отменить
            </button>
          )}
        </div>
      )}

      <textarea
        value={value}
        onChange={(e) => onChange(e.target.value)}
        spellCheck={false}
        placeholder="Вставь сюда вывод /export или /ip firewall export с твоего MikroTik..."
        className="w-full h-56 bg-slate-950 border border-slate-800 rounded-lg p-3 font-mono text-xs text-slate-200 leading-relaxed focus:outline-none focus:border-cyan-500/60 resize-y"
      />

      {parsed.parseWarnings.length > 0 && (
        <div className="text-xs bg-amber-500/10 border border-amber-500/30 text-amber-300 rounded-lg p-2 flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
          <div>{parsed.parseWarnings.join('; ')}</div>
        </div>
      )}

      <div className="grid grid-cols-2 gap-2 text-xs">
        <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5">
          <div className="text-slate-500 mb-1">Интерфейсы и списки</div>
          <div className="font-mono text-slate-300 space-y-0.5">
            {Object.entries(parsed.interfaceLists).length > 0 ? (
              Object.entries(parsed.interfaceLists).map(([list, members]) => (
                <div key={list}>
                  <span className="text-cyan-400">{list}</span>: {members.join(', ') || '—'}
                </div>
              ))
            ) : (
              <div>{parsed.interfaces.join(', ') || 'не найдено'}</div>
            )}
          </div>
        </div>
        <div className="bg-slate-950/70 border border-slate-800/80 rounded-lg p-2.5">
          <div className="text-slate-500 mb-1">IP роутера и политики</div>
          <div className="font-mono text-slate-300 space-y-0.5">
            {parsed.routerAddresses.length > 0 ? (
              parsed.routerAddresses.map((addr) => (
                <div key={`${addr.interface}-${addr.address}`}>
                  <span className="text-emerald-400">{addr.ip}</span>{' '}
                  <span className="text-slate-500">({addr.interface})</span>
                </div>
              ))
            ) : (
              <div className="text-slate-500">не заданы</div>
            )}
            <div className="text-[10px] text-slate-400 pt-1">
              Default: INPUT={parsed.defaultPolicies.input}, FWD={parsed.defaultPolicies.forward}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
