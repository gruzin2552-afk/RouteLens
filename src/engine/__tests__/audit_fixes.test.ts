import { describe, expect, it } from 'vitest';
import { anonymizeConfig } from '../anonymizer';
import { auditConfig } from '../auditor';
import { DEMO_CONFIGS } from '../demos';
import { detectFirewallFormat, parseFirewallConfig } from '../parseAny';
import { buildRuleFromParams, parseRouterOsConfig } from '../parser';
import { generateSafePatch } from '../patcher';
import { runPreFlight } from '../preflight';
import { simulatePacket } from '../simulator';

describe('v1.0.2 audit fixes from r/mikrotik review', () => {
  it('1. CLI-патч сохраняет src-address-list и все остальные матчеры из rawParams', () => {
    const base = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const mod = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const newRule = buildRuleFromParams(
      'filter',
      0,
      {
        chain: 'input',
        action: 'accept',
        protocol: 'tcp',
        'dst-port': '8291',
        'src-address-list': 'admins',
        'ipsec-policy': 'in,ipsec',
      },
      'add chain=input action=accept protocol=tcp dst-port=8291 src-address-list=admins ipsec-policy=in,ipsec',
      'custom-admins'
    );
    mod.rules.filter.unshift(newRule);

    const patch = generateSafePatch(base, mod, 'en');
    expect(patch.commands).toContain('src-address-list=admins');
    expect(patch.commands).toContain('ipsec-policy=in,ipsec');
    expect(patch.commands).toContain('place-before=0');
  });

  it('2. Перенос строки RouterOS 7 сразу после "=" и экранирование "\\_" парсятся корректно', () => {
    const cfgText = `/interface list
add name=LAN
/ip firewall filter
add action=accept chain=input comment="Allow\\_VPN\\_mgmt" in-interface=\\
    vpn-mgmt
add action=drop chain=input in-interface-list=\\
    !LAN`;
    const cfg = parseRouterOsConfig(cfgText);
    expect(cfg.rules.filter).toHaveLength(2);
    expect(cfg.rules.filter[0].inInterface).toBe('vpn-mgmt');
    expect(cfg.rules.filter[0].comment).toBe('Allow VPN mgmt');
    expect(cfg.rules.filter[0].unsupportedMatchers).toBeUndefined();
    expect(cfg.rules.filter[1].inInterfaceList).toBe('!LAN');
    expect(cfg.rules.filter[1].unsupportedMatchers).toBeUndefined();
  });

  it('3. Slash-пути /ip/firewall/filter и проигнорированные секции определяются', () => {
    const cfgText = `/ip/firewall/filter
add action=drop chain=input
/ipv6/firewall/filter
add action=drop chain=input
/ip/service
set www disabled=yes`;
    expect(detectFirewallFormat(cfgText)).toBe('mikrotik');
    const cfg = parseFirewallConfig(cfgText);
    expect(cfg.rules.filter).toHaveLength(1);
    expect(cfg.ignoredSections).toContain('/ipv6 firewall filter');
    expect(cfg.ignoredSections).not.toContain('/ip service');
    expect(cfg.ipServices?.www?.disabled).toBe(true);
  });

  it('4. DHCP-роутер без /ip address: Pre-Flight ловит lockout на input, а аудит предупреждает', () => {
    const dhcpText = `/interface list
add name=LAN
/interface list member
add interface=bridge list=LAN
/ip firewall filter
add action=drop chain=input in-interface-list=!LAN`;
    const base = parseRouterOsConfig(dhcpText);
    const mod = parseRouterOsConfig(dhcpText);
    mod.rules.filter.unshift(
      buildRuleFromParams('filter', 0, { chain: 'input', action: 'drop' }, 'add chain=input action=drop', 'drop-all')
    );

    const pf = runPreFlight(base, mod, 'en');
    const winbox = pf.find((r) => r.id === 'lan-winbox')!;
    expect(winbox.status).toBe('REGRESSION');
    expect(winbox.afterVerdict).toBe('DROP');

    const findings = auditConfig(base, 'en');
    expect(findings.some((f) => f.id === 'no-router-addresses')).toBe(true);
  });

  it('5. Удаление последнего forward drop из Defconf ловится аудитором (drop invalid не catch-all)', () => {
    const withoutLastForwardDrop = DEMO_CONFIGS[0].configText.replace(
      /add action=drop chain=forward comment="defconf: drop all from WAN not DSTNATed"[\s\S]*?in-interface-list=WAN/,
      ''
    );
    const cfg = parseRouterOsConfig(withoutLastForwardDrop);
    const findings = auditConfig(cfg, 'en');
    expect(findings.some((f) => f.id === 'no-drop-forward')).toBe(true);
  });

  it('6. srcnat accept останавливает цепочку (NAT bypass для IPsec)', () => {
    const cfg = parseRouterOsConfig(`/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=198.51.100.10/24 interface=ether1
add address=192.168.88.1/24 interface=bridge
/ip firewall nat
add action=accept chain=srcnat dst-address=10.20.0.0/16 comment="IPsec bypass"
add action=masquerade chain=srcnat out-interface-list=WAN`);
    const res = simulatePacket(cfg, {
      srcIp: '192.168.88.50',
      dstIp: '10.20.0.5',
      protocol: 'tcp',
      srcPort: 50000,
      dstPort: 443,
      inInterface: 'bridge',
      connectionState: 'new',
    });
    expect(res.verdict).toBe('ACCEPT');
    expect(res.natApplied.srcNat).toBeUndefined();
  });

  it('7. Инверсии protocol=!tcp и connection-state=!established,related работают корректно', () => {
    const cfg = parseRouterOsConfig(`/ip firewall filter
add action=drop chain=input protocol=!tcp
add action=drop chain=input connection-state=!established,related`);
    const udpRes = simulatePacket(cfg, {
      srcIp: '203.0.113.5',
      dstIp: '198.51.100.10',
      protocol: 'udp',
      srcPort: 50000,
      dstPort: 53,
      inInterface: 'ether1',
      connectionState: 'new',
      forceRouteType: 'input',
    });
    expect(udpRes.verdict).toBe('DROP');

    const newTcp = simulatePacket(cfg, {
      srcIp: '203.0.113.5',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 50000,
      dstPort: 443,
      inInterface: 'ether1',
      connectionState: 'new',
      forceRouteType: 'input',
    });
    expect(newTcp.verdict).toBe('DROP');

    const estTcp = simulatePacket(cfg, {
      srcIp: '203.0.113.5',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 50000,
      dstPort: 443,
      inInterface: 'ether1',
      connectionState: 'established',
      forceRouteType: 'input',
    });
    expect(estTcp.verdict).toBe('ACCEPT');
  });

  it('8. dst-address-type=broadcast помечается UNSUPPORTED вместо совпадения со всем', () => {
    const cfg = parseRouterOsConfig(`/ip firewall filter
add action=accept chain=input dst-address-type=broadcast
add action=drop chain=input`);
    expect(cfg.rules.filter[0].unsupportedMatchers?.['dst-address-type']).toBe('broadcast');
    const res = simulatePacket(cfg, {
      srcIp: '203.0.113.5',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 50000,
      dstPort: 8291,
      inInterface: 'ether1',
      connectionState: 'new',
      forceRouteType: 'input',
    });
    expect(res.verdict).toBe('UNKNOWN');
    expect(res.provisionalVerdict).toBe('DROP');
  });

  it('9. jump выполняется в nat (dstnat) и raw (prerouting)', () => {
    const cfg = parseRouterOsConfig(`/interface list
add name=WAN
/interface list member
add interface=ether1 list=WAN
/ip address
add address=198.51.100.10/24 interface=ether1
/ip firewall raw
add action=jump chain=prerouting jump-target=bad-raw
add action=drop chain=bad-raw src-address=203.0.113.99
/ip firewall nat
add action=jump chain=dstnat jump-target=web-nat
add action=dst-nat chain=web-nat protocol=tcp dst-port=443 to-addresses=192.168.88.10 to-ports=443`);
    const blocked = simulatePacket(cfg, {
      srcIp: '203.0.113.99',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 50000,
      dstPort: 443,
      inInterface: 'ether1',
      connectionState: 'new',
    });
    expect(blocked.verdict).toBe('DROP');

    const natted = simulatePacket(cfg, {
      srcIp: '203.0.113.5',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 50000,
      dstPort: 443,
      inInterface: 'ether1',
      connectionState: 'new',
    });
    expect(natted.natApplied.dstNat).toBe('198.51.100.10:443 → 192.168.88.10:443');
  });

  it('10. Селектор toggle включает chain (не путает input/forward с одинаковым comment) и move генерируется', () => {
    const base = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const mod = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const dropInvalidInput = mod.rules.filter.find(
      (r) => r.chain === 'input' && r.comment === 'defconf: drop invalid'
    )!;
    dropInvalidInput.disabled = true;
    // Переставляем первое и второе правила
    [mod.rules.filter[0], mod.rules.filter[1]] = [mod.rules.filter[1], mod.rules.filter[0]];

    const patch = generateSafePatch(base, mod, 'en');
    expect(patch.commands).toContain('chain=input comment="defconf: drop invalid"');
    expect(patch.commands).toContain('/ip firewall filter move ');
  });

  it('11. anonymizer не маскирует сетевые маски вроде 255.255.255.0', () => {
    const out = anonymizeConfig('netmask=255.255.255.0 ip=89.108.115.20 mask2=255.255.0.0');
    expect(out.text).toContain('255.255.255.0');
    expect(out.text).toContain('255.255.0.0');
    expect(out.text).not.toContain('89.108.115.20');
    expect(out.mappings).toHaveLength(1);
  });
});
