import { describe, expect, it } from 'vitest';
import { DEMO_CONFIGS } from '../demos';
import { parseRouterOsConfig } from '../parser';
import { simulatePacket } from '../simulator';

describe('simulator', () => {
  it('Defconf: LAN → WinBox ACCEPT, WAN → WinBox DROP, LAN → 1.1.1.1:443 ACCEPT + masquerade', () => {
    const defconf = parseRouterOsConfig(DEMO_CONFIGS[0].configText);

    const lanWinbox = simulatePacket(defconf, {
      srcIp: '192.168.88.50',
      dstIp: '192.168.88.1',
      protocol: 'tcp',
      srcPort: 51000,
      dstPort: 8291,
      inInterface: 'bridge',
      connectionState: 'new',
    });
    expect(lanWinbox.routeType).toBe('input');
    expect(lanWinbox.verdict).toBe('ACCEPT');

    const wanWinbox = simulatePacket(defconf, {
      srcIp: '203.0.113.55',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 51001,
      dstPort: 8291,
      inInterface: 'ether1',
      connectionState: 'new',
    });
    expect(wanWinbox.routeType).toBe('input');
    expect(wanWinbox.verdict).toBe('DROP');

    const lanInet = simulatePacket(defconf, {
      srcIp: '192.168.88.50',
      dstIp: '1.1.1.1',
      protocol: 'tcp',
      srcPort: 51002,
      dstPort: 443,
      inInterface: 'bridge',
      connectionState: 'new',
    });
    expect(lanInet.routeType).toBe('forward');
    expect(lanInet.verdict).toBe('ACCEPT');
    expect(lanInet.natApplied.srcNat).toBe('192.168.88.50 → 198.51.100.10');
  });

  it('Defconf: fasttrack-connection работает как pass-through', () => {
    const defconf = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const res = simulatePacket(defconf, {
      srcIp: '192.168.88.50',
      dstIp: '1.1.1.1',
      protocol: 'tcp',
      srcPort: 51003,
      dstPort: 443,
      inInterface: 'bridge',
      connectionState: 'established',
    });
    expect(res.verdict).toBe('ACCEPT');
    const filterStage = res.stages.find((s) => s.id === 'filter')!;
    expect(filterStage.steps.some((st) => st.status === 'MATCH_PASSTHROUGH')).toBe(true);
  });

  it('Офис: DST-NAT на 443/tcp пробрасывается в 192.168.88.10:443 и принимается', () => {
    const office = parseRouterOsConfig(DEMO_CONFIGS[1].configText);
    const res = simulatePacket(office, {
      srcIp: '203.0.113.80',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 56000,
      dstPort: 443,
      inInterface: 'ether1',
      connectionState: 'new',
    });
    expect(res.verdict).toBe('ACCEPT');
    expect(res.routeType).toBe('forward');
    expect(res.natApplied.dstNat).toBe('198.51.100.10:443 → 192.168.88.10:443');
  });

  it('Дырявый роутер: WAN → WinBox 8291 проходит по IMPLICIT_DEFAULT_ACCEPT', () => {
    const leaky = parseRouterOsConfig(DEMO_CONFIGS[2].configText);
    const res = simulatePacket(leaky, {
      srcIp: '203.0.113.55',
      dstIp: '198.51.100.10',
      protocol: 'tcp',
      srcPort: 55000,
      dstPort: 8291,
      inInterface: 'ether1',
      connectionState: 'new',
    });
    expect(res.verdict).toBe('ACCEPT');
    expect(res.decidingRule).toBe('IMPLICIT_DEFAULT_ACCEPT');
  });

  it('Defconf с ipsec-policy: новый WAN→LAN:3389 (RDP) НЕ даёт ложный ACCEPT', () => {
    const defconf = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const rdp = simulatePacket(defconf, {
      srcIp: '203.0.113.55',
      dstIp: '192.168.88.10',
      protocol: 'tcp',
      srcPort: 55000,
      dstPort: 3389,
      inInterface: 'ether1',
      connectionState: 'new',
    });
    expect(rdp.routeType).toBe('forward');
    expect(rdp.verdict).toBe('DROP');

    const ipsecIn = simulatePacket(defconf, {
      srcIp: '203.0.113.55',
      dstIp: '192.168.88.10',
      protocol: 'tcp',
      srcPort: 55000,
      dstPort: 3389,
      inInterface: 'ether1',
      connectionState: 'new',
      ipsec: 'in',
    });
    expect(ipsecIn.verdict).toBe('ACCEPT');
  });

  it('Правило с неподдерживаемым матчером (tcp-flags) помечается UNSUPPORTED и не срабатывает вслепую', () => {
    const cfg = parseRouterOsConfig(`/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=198.51.100.10/24 interface=ether1
add address=192.168.88.1/24 interface=bridge
/ip firewall filter
add action=accept chain=forward tcp-flags=syn protocol=tcp
add action=drop chain=forward in-interface-list=WAN`);
    const res = simulatePacket(cfg, {
      srcIp: '203.0.113.55',
      dstIp: '192.168.88.10',
      protocol: 'tcp',
      srcPort: 55000,
      dstPort: 3389,
      inInterface: 'ether1',
      connectionState: 'new',
    });
    expect(res.verdict).toBe('UNKNOWN');
    expect(res.provisionalVerdict).toBe('DROP');
    expect(res.unsupportedRulesEncountered).toHaveLength(1);
    const filterStage = res.stages.find((s) => s.id === 'filter')!;
    expect(filterStage.steps[0].status).toBe('UNSUPPORTED');
  });
});
