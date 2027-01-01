import { describe, expect, it } from 'vitest';
import { auditConfig } from '../auditor';
import { DEMO_CONFIGS } from '../demos';
import { parseFirewallConfig } from '../parseAny';
import { parseRouterOsConfig } from '../parser';
import { generateSafePatch } from '../patcher';
import { simulatePacket } from '../simulator';

describe('v1.0.5 audit fixes', () => {
  it('1. iptables: изолирует *mangle, *security и -t mangle, не перетирая политики *filter', () => {
    const cfg = parseFirewallConfig(`*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -p tcp --dport 22 -j ACCEPT
COMMIT
*mangle
:INPUT ACCEPT [0:0]
-A PREROUTING -p tcp --dport 80 -j MARK --set-mark 1
COMMIT
*security
-A OUTPUT -j ACCEPT
COMMIT
iptables -t mangle -A FORWARD -p tcp --dport 443 -j ACCEPT`);

    expect(cfg.defaultPolicies.input).toBe('DROP');
    expect(cfg.rules.filter).toHaveLength(1);
    expect(cfg.rules.nat).toHaveLength(0);
    expect(cfg.rules.raw).toHaveLength(0);
    expect(cfg.ignoredSections).toContain('*mangle');
    expect(cfg.ignoredSections).toContain('*security');

    const findings = auditConfig(cfg, 'en');
    expect(findings.some((f) => f.id === 'ignored-sections')).toBe(true);
  });

  it('2. nftables: сохраняет mark, notrack и queue как UNSUPPORTED -> UNKNOWN вместо тихого пропуска', () => {
    const cfg = parseFirewallConfig(`table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    meta mark set 0x1
    ct mark set 0x2
    notrack
    queue num 0
    tcp dport 22 accept
  }
}`);

    expect(cfg.rules.filter.length).toBeGreaterThanOrEqual(5);
    expect(cfg.rules.filter.some((r) => r.action === 'mark' && r.unsupportedMatchers)).toBe(true);
    expect(cfg.rules.filter.some((r) => r.action === 'notrack' && r.unsupportedMatchers)).toBe(true);
    expect(cfg.rules.filter.some((r) => r.action === 'queue' && r.unsupportedMatchers)).toBe(true);

    const res = simulatePacket(cfg, {
      srcIp: '203.0.113.55',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 50000,
      dstPort: 22,
      inInterface: 'eth0',
      connectionState: 'new',
      forceRouteType: 'input',
    });
    expect(res.verdict).toBe('UNKNOWN');
  });

  it('3. patcher (nftables): вставка в середину цепочки НЕ выдаёт исполняемый add rule', () => {
    const cfgText = `table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    tcp dport 22 accept
  }
}`;
    const base = parseFirewallConfig(cfgText);
    const mod = parseFirewallConfig(cfgText);
    mod.rules.filter.splice(1, 0, {
      id: 'nft-mid',
      table: 'filter',
      index: 0,
      chain: 'input',
      action: 'accept',
      disabled: false,
      protocol: 'tcp',
      dstPort: '443',
      nftFamily: 'inet',
      nftTableName: 'filter',
      nftChainName: 'input',
      rawLine: '',
    });

    const patch = generateSafePatch(base, mod, 'en');
    const executableLines = patch.commands
      .split('\n')
      .filter((l) => l.trim() && !l.trim().startsWith('#'));
    expect(executableLines.some((l) => l.startsWith('sudo nft add rule'))).toBe(false);
    expect(patch.commands).toContain('# MANUAL');
    expect(patch.commands).toContain('position <handle>');
    expect(patch.warnings.some((w) => w.includes('position 2'))).toBe(true);
  });

  it('4. patcher: удаление правил, защита от ambiguous в MikroTik и отсутствие ложного Reorder', () => {
    // MikroTik: удаление правила с уникальным комментарием
    const mtBase = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const mtMod = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    mtMod.rules.filter = mtMod.rules.filter.filter((r) => r.comment !== 'defconf: accept ICMP');
    const mtPatch = generateSafePatch(mtBase, mtMod, 'en');
    expect(mtPatch.commands).toContain('/ip firewall filter remove [find chain=input comment="defconf: accept ICMP"]');
    expect(mtPatch.commands).not.toContain('Reorder rules');

    // MikroTik: неоднозначный селектор при одинаковых правилах с одним comment блокируется
    const ambText = `/ip firewall filter
add action=drop chain=input comment="dup"
add action=drop chain=input comment="dup"`;
    const ambBase = parseRouterOsConfig(ambText);
    const ambModRemove = parseRouterOsConfig(ambText);
    ambModRemove.rules.filter.pop();
    const ambPatchRemove = generateSafePatch(ambBase, ambModRemove, 'en');
    expect(ambPatchRemove.commands).toContain('# BLOCKED (mikrotik): ambiguous selector for remove');
    expect(ambPatchRemove.commands).not.toContain('/ip firewall filter remove ');

    const ambModToggle = parseRouterOsConfig(ambText);
    ambModToggle.rules.filter[0].disabled = true;
    const ambPatchToggle = generateSafePatch(ambBase, ambModToggle, 'en');
    expect(ambPatchToggle.commands).toContain('# BLOCKED (mikrotik): ambiguous selector for set');
    expect(ambPatchToggle.commands).not.toContain('/ip firewall filter set ');

    // iptables: удаление уникального -A правила даёт -D
    const iptText = `*filter
:INPUT DROP [0:0]
-A INPUT -p tcp --dport 22 -j ACCEPT
-A INPUT -p tcp --dport 80 -j ACCEPT
COMMIT`;
    const iptBase = parseFirewallConfig(iptText);
    const iptMod = parseFirewallConfig(iptText);
    iptMod.rules.filter.pop();
    const iptPatch = generateSafePatch(iptBase, iptMod, 'en');
    expect(iptPatch.commands).toContain('sudo iptables -D INPUT -p tcp --dport 80 -j ACCEPT');

    // Linux toggle предупреждает через warnings
    const iptToggle = parseFirewallConfig(iptText);
    iptToggle.rules.filter[0].disabled = true;
    const iptTogglePatch = generateSafePatch(iptBase, iptToggle, 'en');
    expect(iptTogglePatch.warnings.some((w) => w.includes('MANUAL (iptables)'))).toBe(true);
  });

  it('5. ufw: OUT и (v6) правила попадают в ignoredSections и показываются в аудите', () => {
    const cfg = parseFirewallConfig(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
22/tcp ALLOW IN Anywhere
22/tcp (v6) ALLOW IN Anywhere (v6)
53/udp ALLOW OUT Anywhere`);

    expect(cfg.ignoredSections).toContain('UFW OUT rules');
    expect(cfg.ignoredSections).toContain('UFW IPv6 (v6) rules');

    const findings = auditConfig(cfg, 'en');
    expect(findings.some((f) => f.id === 'ignored-sections')).toBe(true);
  });
});
