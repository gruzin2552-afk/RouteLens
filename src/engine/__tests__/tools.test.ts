import { describe, expect, it } from 'vitest';
import { anonymizeConfig } from '../anonymizer';
import { DEMO_CONFIGS } from '../demos';
import { parseFirewallConfig } from '../parseAny';
import { generateSafePatch } from '../patcher';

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
});
