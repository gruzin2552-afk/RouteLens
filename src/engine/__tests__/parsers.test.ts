import { describe, expect, it } from 'vitest';
import { auditConfig } from '../auditor';
import { DEMO_CONFIGS } from '../demos';
import { detectFirewallFormat, parseFirewallConfig } from '../parseAny';
import { simulatePacket } from '../simulator';

describe('multi-format parsers', () => {
  it('автоматически определяет формат всех 6 демо-конфигов', () => {
    for (const demo of DEMO_CONFIGS) {
      expect(detectFirewallFormat(demo.configText)).toBe(demo.format);
    }
  });

  it('парсит и аудирует iptables VPS (ловит открытый Redis и не ругается на отсутствие drop)', () => {
    const demo = DEMO_CONFIGS.find((d) => d.id === 'iptables-vps')!;
    const parsed = parseFirewallConfig(demo.configText);
    expect(parsed.format).toBe('iptables');
    expect(parsed.defaultPolicies.input).toBe('DROP');

    const redis = simulatePacket(parsed, demo.presets[0].packet);
    expect(redis.verdict).toBe('ACCEPT');

    const mysql = simulatePacket(parsed, demo.presets[2].packet);
    expect(mysql.verdict).toBe('DROP');
    expect(mysql.decidingRule).toBe('IMPLICIT_DEFAULT_DROP');

    const findings = auditConfig(parsed);
    expect(findings.some((f) => f.id === 'wan-open-tcp-6379')).toBe(true);
    expect(findings.some((f) => f.id === 'no-drop-input')).toBe(false);
  });

  it('парсит и аудирует nftables (ловит открытый PostgreSQL)', () => {
    const demo = DEMO_CONFIGS.find((d) => d.id === 'nftables-srv')!;
    const parsed = parseFirewallConfig(demo.configText);
    expect(parsed.format).toBe('nftables');
    expect(parsed.defaultPolicies.input).toBe('DROP');

    const pg = simulatePacket(parsed, demo.presets[0].packet);
    expect(pg.verdict).toBe('ACCEPT');

    const findings = auditConfig(parsed);
    expect(findings.some((f) => f.id === 'wan-open-tcp-5432')).toBe(true);
  });

  it('парсит и аудирует UFW (ловит открытый MySQL)', () => {
    const demo = DEMO_CONFIGS.find((d) => d.id === 'ufw-web')!;
    const parsed = parseFirewallConfig(demo.configText);
    expect(parsed.format).toBe('ufw');
    expect(parsed.defaultPolicies.input).toBe('DROP');

    const mysql = simulatePacket(parsed, demo.presets[0].packet);
    expect(mysql.verdict).toBe('ACCEPT');

    const findings = auditConfig(parsed);
    expect(findings.some((f) => f.id === 'wan-open-tcp-3306')).toBe(true);
  });
});
