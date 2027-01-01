import { Send, Sparkles } from 'lucide-react';
import type { DemoPreset } from '../engine/demos';
import type { TestPacket } from '../engine/types';
import { TRANSLATIONS, type Locale } from '../i18n';

interface PacketBuilderProps {
  locale: Locale;
  packet: TestPacket;
  onChange: (pkt: TestPacket) => void;
  interfaces: string[];
  presets: DemoPreset[];
}

const QUICK_PORTS: Array<{ port: number; label: string; protocol: 'tcp' | 'udp' }> = [
  { port: 8291, label: '8291 WinBox', protocol: 'tcp' },
  { port: 22, label: '22 SSH', protocol: 'tcp' },
  { port: 443, label: '443 HTTPS', protocol: 'tcp' },
  { port: 53, label: '53 DNS', protocol: 'udp' },
  { port: 3389, label: '3389 RDP', protocol: 'tcp' },
];

export function PacketBuilder({ locale, packet, onChange, interfaces, presets }: PacketBuilderProps) {
  const t = TRANSLATIONS[locale];
  const ifaceOptions = interfaces.length > 0 ? interfaces : ['ether1', 'bridge'];

  return (
    <div className="bg-[var(--bg-surface)] border border-[var(--border-default)] rounded-md overflow-hidden flex flex-col">
      <div className="px-3.5 py-2.5 bg-[var(--bg-subtle)] border-b border-[var(--border-default)] flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
        <Send className="w-4 h-4 text-[var(--text-secondary)]" />
        <span>{t.packetTitle}</span>
      </div>

      <div className="p-3.5 flex flex-col gap-3">
        {presets.length > 0 && (
          <div className="flex flex-wrap gap-1.5 items-center">
            <span className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] mr-1">
              <Sparkles className="w-3 h-3" />
              {t.presetsLabel}
            </span>
            {presets.map((p) => (
              <button
                key={p.id}
                onClick={() => onChange({ ...p.packet })}
                className="px-2 py-1 text-[11px] font-medium rounded bg-[var(--bg-subtle)] hover:bg-[var(--accent-soft)] hover:border-[var(--accent-border)] hover:text-[var(--accent-text)] text-[var(--text-primary)] border border-[var(--border-default)] transition cursor-pointer"
              >
                {locale === 'en' ? p.labelEn : p.label}
              </button>
            ))}
          </div>
        )}

        <div className="grid grid-cols-2 gap-2.5 text-xs">
          <label className="flex flex-col gap-1">
            <span className="text-[var(--text-secondary)] font-medium">
              {t.srcIpLabel} <span className="text-[var(--text-muted)] font-normal">{t.srcIpHint}</span>
            </span>
            <input
              type="text"
              value={packet.srcIp}
              onChange={(e) => onChange({ ...packet, srcIp: e.target.value })}
              className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            />
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[var(--text-secondary)] font-medium">
              {t.dstIpLabel} <span className="text-[var(--text-muted)] font-normal">{t.dstIpHint}</span>
            </span>
            <input
              type="text"
              value={packet.dstIp}
              onChange={(e) => onChange({ ...packet, dstIp: e.target.value })}
              className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            />
          </label>

          <label className="flex flex-col gap-1">
            <span className="text-[var(--text-secondary)] font-medium">{t.protocolLabel}</span>
            <select
              value={packet.protocol}
              onChange={(e) =>
                onChange({ ...packet, protocol: e.target.value as TestPacket['protocol'] })
              }
              className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            >
              <option value="tcp">tcp</option>
              <option value="udp">udp</option>
              <option value="icmp">icmp</option>
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[var(--text-secondary)] font-medium">{t.dstPortLabel}</span>
            <input
              type="number"
              min={0}
              max={65535}
              disabled={packet.protocol === 'icmp'}
              value={packet.dstPort}
              onChange={(e) => onChange({ ...packet, dstPort: Number(e.target.value) || 0 })}
              className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)] disabled:opacity-40"
            />
          </label>

          {packet.protocol !== 'icmp' && (
            <div className="col-span-2 flex flex-wrap gap-1">
              {QUICK_PORTS.map((qp) => {
                const active = packet.dstPort === qp.port && packet.protocol === qp.protocol;
                return (
                  <button
                    key={qp.label}
                    type="button"
                    onClick={() => onChange({ ...packet, protocol: qp.protocol, dstPort: qp.port })}
                    className={`px-2 py-0.5 text-[10px] font-mono rounded border transition cursor-pointer ${
                      active
                        ? 'bg-[var(--accent-soft)] border-[var(--accent-border)] text-[var(--accent-text)] font-semibold'
                        : 'bg-[var(--bg-subtle)] border-[var(--border-default)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {qp.label}
                  </button>
                );
              })}
            </div>
          )}

          <label className="flex flex-col gap-1">
            <span className="text-[var(--text-secondary)] font-medium">{t.inIfaceLabel}</span>
            <select
              value={packet.inInterface}
              onChange={(e) => onChange({ ...packet, inInterface: e.target.value })}
              className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            >
              {ifaceOptions.map((iface) => (
                <option key={iface} value={iface}>
                  {iface}
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1">
            <span className="text-[var(--text-secondary)] font-medium">{t.connStateLabel}</span>
            <select
              value={packet.connectionState}
              onChange={(e) =>
                onChange({
                  ...packet,
                  connectionState: e.target.value as TestPacket['connectionState'],
                })
              }
              className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            >
              <option value="new">{t.connNew}</option>
              <option value="established">{t.connEstablished}</option>
              <option value="related">{t.connRelated}</option>
              <option value="invalid">{t.connInvalid}</option>
            </select>
          </label>

          <label className="col-span-2 flex flex-col gap-1">
            <span className="text-[var(--text-secondary)] font-medium">{t.ipsecLabel}</span>
            <select
              value={packet.ipsec ?? 'none'}
              onChange={(e) =>
                onChange({
                  ...packet,
                  ipsec: e.target.value as 'none' | 'in' | 'out',
                })
              }
              className="bg-[var(--bg-code)] border border-[var(--border-default)] rounded px-2.5 py-1.5 font-mono text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
            >
              <option value="none">{t.ipsecNone}</option>
              <option value="in">{t.ipsecIn}</option>
              <option value="out">{t.ipsecOut}</option>
            </select>
          </label>
        </div>
      </div>
    </div>
  );
}
