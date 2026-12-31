import { describe, expect, it } from 'vitest';
import { anonymizeConfig } from '../anonymizer';
import { auditConfig } from '../auditor';
import { DEMO_CONFIGS } from '../demos';
import { parseFirewallConfig } from '../parseAny';
import { generateSafePatch } from '../patcher';
import { runPreFlight } from '../preflight';
import { simulatePacket } from '../simulator';

describe('anonymizer & patcher', () => {
  it('консистентно маскирует публичные IP и не трогает служебные', () => {
    const input = 'src=89.108.115.20 dst=198.51.100.10 local=127.0.0.1 lan=192.168.88.10 again=89.108.115.20';
    const res = anonymizeConfig(input, { maskPrivate: false });
    expect(res.text).not.toContain('89.108.115.20');
    expect(res.text).toContain('198.51.100.10');
    expect(res.text).toContain('127.0.0.1');
    expect(res.text).toContain('192.168.88.10');
    expect(res.mappings).toHaveLength(1);

    const resPriv = anonymizeConfig(input, { maskPrivate: true });
    expect(resPriv.text).not.toContain('192.168.88.10');
    expect(resPriv.text).toContain('10.250.');
  });

  it('генерирует безопасный CLI-патч для MikroTik и iptables', () => {
    const baseMt = parseFirewallConfig(DEMO_CONFIGS[0].configText);
    const modMt = parseFirewallConfig(DEMO_CONFIGS[0].configText);
    modMt.rules.filter.unshift({
      id: 'new-1',
      table: 'filter',
      index: 0,
      chain: 'input',
      action: 'drop',
      disabled: false,
      comment: 'test drop',
      rawLine: 'add chain=input action=drop',
    });
    const patchMt = generateSafePatch(baseMt, modMt);
    expect(patchMt.hasChanges).toBe(true);
    expect(patchMt.commands).toContain('Safe Mode');
    expect(patchMt.commands).toContain('/ip firewall filter add');

    const baseIpt = parseFirewallConfig(DEMO_CONFIGS[3].configText);
    const modIpt = parseFirewallConfig(DEMO_CONFIGS[3].configText);
    modIpt.rules.filter.unshift({
      id: 'new-ipt-1',
      table: 'filter',
      index: 0,
      chain: 'input',
      action: 'drop',
      protocol: 'tcp',
      dstPort: '6379',
      disabled: false,
      rawLine: '-A INPUT -p tcp --dport 6379 -j DROP',
    });
    const patchIpt = generateSafePatch(baseIpt, modIpt);
    expect(patchIpt.hasChanges).toBe(true);
    expect(patchIpt.commands).toContain('iptables -I');
  });

  it('корректно возвращает тексты на английской локали (en)', () => {
    const leaky = parseFirewallConfig(DEMO_CONFIGS[2].configText);
    const sim = simulatePacket(leaky, DEMO_CONFIGS[2].presets[0].packet, 'en');
    expect(sim.stages.find((s) => s.id === 'routing')?.title).toBe('Routing Decision');

    const findings = auditConfig(leaky, 'en');
    expect(findings.some((f) => f.title.startsWith('Open port WinBox'))).toBe(true);

    const mod = parseFirewallConfig(DEMO_CONFIGS[0].configText);
    const base = parseFirewallConfig(DEMO_CONFIGS[0].configText);
    mod.rules.filter.unshift({
      id: 'en-drop-1',
      table: 'filter',
      index: 0,
      chain: 'input',
      action: 'drop',
      disabled: false,
      rawLine: 'add chain=input action=drop',
    });
    const pf = runPreFlight(base, mod, 'en');
    expect(pf.find((r) => r.id === 'lan-winbox')?.details).toContain('REGRESSION:');
    const patch = generateSafePatch(base, mod, 'en');
    expect(patch.safetyTip).toContain('Safe Mode');
  });
});
