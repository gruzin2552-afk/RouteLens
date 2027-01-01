import { describe, expect, it } from 'vitest';
import { anonymizeConfig } from '../anonymizer';
import { auditConfig } from '../auditor';
import { DEMO_CONFIGS } from '../demos';
import { parseFirewallConfig } from '../parseAny';
import { parseRouterOsConfig } from '../parser';
import { generateSafePatch } from '../patcher';
import { simulatePacket } from '../simulator';

describe('v1.0.3 security audit fixes', () => {
  describe('patcher (Linux CLI fail-closed)', () => {
    it('iptables: сохраняет dstAddress, srcPort, outInterface, connectionState, comment, NAT-цепочки, ! и multiport', () => {
      const base = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'iptables-vps')!.configText);
      const mod = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'iptables-vps')!.configText);

      mod.rules.filter.unshift({
        id: 'ipt-new-filter',
        table: 'filter',
        index: 0,
        chain: 'forward',
        action: 'accept',
        disabled: false,
        inInterface: 'eth0',
        outInterface: 'eth1',
        protocol: 'tcp',
        srcAddress: '!10.0.0.0/8',
        dstAddress: '192.168.1.10',
        srcPort: '1024-65535',
        dstPort: '80,443',
        connectionState: 'new,established',
        comment: 'Allow web',
        rawLine: '',
      });
      mod.rules.nat.push({
        id: 'ipt-new-dnat',
        table: 'nat',
        index: 0,
        chain: 'dstnat',
        action: 'dst-nat',
        disabled: false,
        protocol: 'tcp',
        dstPort: '8443',
        toAddresses: '10.0.0.5',
        toPorts: '443',
        rawLine: '',
      });
      mod.rules.nat.push({
        id: 'ipt-new-snat',
        table: 'nat',
        index: 0,
        chain: 'srcnat',
        action: 'src-nat',
        disabled: false,
        outInterface: 'eth0',
        toAddresses: '198.51.100.10',
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.warnings).toHaveLength(0);
      expect(patch.commands).toContain('! -s 10.0.0.0/8');
      expect(patch.commands).toContain('-d 192.168.1.10');
      expect(patch.commands).toContain('-o eth1');
      expect(patch.commands).toContain('--sport 1024:65535');
      expect(patch.commands).toContain('-m multiport --dports 80,443');
      expect(patch.commands).toContain('-m conntrack --ctstate NEW,ESTABLISHED');
      expect(patch.commands).toContain('-m comment --comment "Allow web"');
      expect(patch.commands).toContain('-t nat -I PREROUTING 1');
      expect(patch.commands).toContain('-j DNAT --to-destination 10.0.0.5:443');
      expect(patch.commands).toContain('-t nat -A POSTROUTING');
      expect(patch.commands).toContain('-j SNAT --to-source 198.51.100.10');
    });

    it('iptables: блокирует генерацию при неподдерживаемых полях', () => {
      const base = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'iptables-vps')!.configText);
      const mod = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'iptables-vps')!.configText);
      mod.rules.filter.unshift({
        id: 'ipt-blocked',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'accept',
        disabled: false,
        srcAddressList: 'admins',
        dstPort: '22',
        protocol: 'tcp',
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.warnings.length).toBeGreaterThan(0);
      expect(patch.commands).toContain('# BLOCKED (iptables)');
      expect(patch.commands).not.toContain('sudo iptables -I INPUT 1 -p tcp --dport 22 -j ACCEPT');
    });

    it('nftables: использует правильную таблицу/цепочку для NAT и блокирует при unsupportedMatchers', () => {
      const base = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'nftables-srv')!.configText);
      const mod = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'nftables-srv')!.configText);
      mod.rules.nat.push({
        id: 'nft-dnat',
        table: 'nat',
        index: 0,
        chain: 'dstnat',
        action: 'dst-nat',
        disabled: false,
        inInterface: 'eth0',
        protocol: 'tcp',
        dstPort: '443',
        dstAddress: '198.51.100.10',
        toAddresses: '10.0.0.5',
        toPorts: '8443',
        nftFamily: 'ip',
        nftTableName: 'nat',
        nftChainName: 'prerouting',
        rawLine: '',
      });
      mod.rules.filter.unshift({
        id: 'nft-blocked',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'accept',
        disabled: false,
        protocol: 'tcp',
        dstPort: '22',
        unsupportedMatchers: { 'nft-set': '@admins' },
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.commands).toContain('sudo nft insert rule ip nat prerouting');
      expect(patch.commands).toContain('iifname "eth0"');
      expect(patch.commands).toContain('ip daddr 198.51.100.10');
      expect(patch.commands).toContain('dnat to 10.0.0.5:8443');
      expect(patch.commands).toContain('# BLOCKED (nftables)');
      expect(patch.warnings.length).toBe(1);
    });

    it('UFW: сохраняет srcAddress и route, блокирует nat/отрицания/addressList', () => {
      const base = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'ufw-web')!.configText);
      const mod = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'ufw-web')!.configText);
      mod.rules.filter.unshift({
        id: 'ufw-ssh-src',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'accept',
        disabled: false,
        srcAddress: '10.0.0.5',
        protocol: 'tcp',
        dstPort: '22',
        rawLine: '',
      });
      mod.rules.filter.push({
        id: 'ufw-fwd',
        table: 'filter',
        index: 0,
        chain: 'forward',
        action: 'accept',
        disabled: false,
        inInterface: 'eth0',
        srcAddress: '10.0.0.0/24',
        dstAddress: '192.168.1.5',
        protocol: 'tcp',
        dstPort: '443',
        rawLine: '',
      });
      mod.rules.nat.push({
        id: 'ufw-nat-blocked',
        table: 'nat',
        index: 0,
        chain: 'dstnat',
        action: 'dst-nat',
        disabled: false,
        toAddresses: '10.0.0.5',
        rawLine: '',
      });
      mod.rules.filter.push({
        id: 'ufw-neg-blocked',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'accept',
        disabled: false,
        srcAddress: '!10.0.0.5',
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.commands).toContain('sudo ufw insert 1 allow in from 10.0.0.5 to any port 22 proto tcp');
      expect(patch.commands).toContain('sudo ufw route allow in on eth0 from 10.0.0.0/24 to 192.168.1.5 port 443 proto tcp');
      expect(patch.commands).toContain('# BLOCKED (ufw)');
      expect(patch.warnings.length).toBe(2);
    });
  });

  describe('Linux parsers residual check -> UNKNOWN', () => {
    it('nftables: помечает @set, неизвестные выражения и изолирует table ip6', () => {
      const cfg = parseFirewallConfig(`table inet filter {
  set admins {
    type ipv4_addr
    elements = { 10.0.0.5, 10.0.0.6 }
  }
  chain input {
    type filter hook input priority 0; policy drop;
    ip saddr @admins tcp dport 22 accept
    tcp flags syn drop
    limit rate 5/second accept
  }
}
table ip6 filter6 {
  chain input {
    type filter hook input priority 0; policy drop;
    ip6 saddr ::1 accept
  }
}`);
      expect(cfg.ignoredSections).toContain('table ip6 filter6');
      expect(cfg.rules.filter).toHaveLength(3);
      expect(cfg.rules.filter[0].unsupportedMatchers?.['nft-set']).toBe('@admins');
      expect(cfg.rules.filter[1].unsupportedMatchers).toBeDefined();
      expect(cfg.rules.filter[2].unsupportedMatchers).toBeDefined();

      const res = simulatePacket(cfg, {
        srcIp: '203.0.113.5',
        dstIp: '198.51.100.10',
        protocol: 'tcp',
        srcPort: 50000,
        dstPort: 22,
        inInterface: 'eth0',
        connectionState: 'new',
      });
      expect(res.verdict).toBe('UNKNOWN');
    });

    it('iptables: помечает -m set, -m limit, --tcp-flags и сохраняет отрицание ! -p tcp', () => {
      const cfg = parseFirewallConfig(`*filter
:INPUT DROP [0:0]
-A INPUT -m set --match-set admins src -p tcp --dport 22 -j ACCEPT
-A INPUT -m limit --limit 5/sec -j ACCEPT
-A INPUT -p tcp --tcp-flags SYN,ACK SYN -j DROP
-A INPUT ! -p tcp -j DROP
COMMIT`);
      expect(cfg.rules.filter[0].unsupportedMatchers?.['-m:set']).toBe('yes');
      expect(cfg.rules.filter[1].unsupportedMatchers?.['-m:limit']).toBe('yes');
      expect(cfg.rules.filter[2].unsupportedMatchers?.['--tcp-flags']).toBe('SYN,ACK');
      expect(cfg.rules.filter[3].protocol).toBe('!tcp');
    });

    it('ufw: помечает OpenSSH, LIMIT и парсит on <iface>', () => {
      const cfg = parseFirewallConfig(`Status: active
Default: deny (incoming), allow (outgoing), disabled (routed)
To                         Action      From
--                         ------      ----
OpenSSH                    ALLOW IN    Anywhere
22/tcp                     LIMIT IN    Anywhere
22/tcp on eth0             ALLOW IN    10.0.0.5`);
      const openSsh = cfg.rules.filter.find((r) => r.rawLine.startsWith('OpenSSH'))!;
      const limitRule = cfg.rules.filter.find((r) => r.rawLine.includes('LIMIT'))!;
      const onIface = cfg.rules.filter.find((r) => r.rawLine.includes('on eth0'))!;
      expect(openSsh.unsupportedMatchers?.['ufw-app']).toBe('OpenSSH');
      expect(limitRule.unsupportedMatchers?.['ufw-limit']).toBe('LIMIT');
      expect(onIface.inInterface).toBe('eth0');
      expect(onIface.srcAddress).toBe('10.0.0.5');
      expect(onIface.unsupportedMatchers).toBeUndefined();
    });

    it('демо-конфиги Linux не получают ложных unsupportedMatchers', () => {
      for (const id of ['iptables-vps', 'nftables-srv', 'ufw-web']) {
        const cfg = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === id)!.configText);
        const withUnsupported = cfg.rules.filter.filter((r) => r.unsupportedMatchers);
        expect(withUnsupported, `demo ${id}`).toHaveLength(0);
      }
    });
  });

  describe('auditor catch-all DROP with interface constraints', () => {
    it('ловит drop in-interface-list=WAN как неполный catch-all', () => {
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
add action=drop chain=input in-interface-list=WAN`);
      const findings = auditConfig(cfg, 'en');
      expect(findings.some((f) => f.id === 'no-drop-input')).toBe(true);
    });

    it('ловит drop in-interface=ether1 как неполный catch-all', () => {
      const cfg = parseRouterOsConfig(`/ip address
add address=198.51.100.10/24 interface=ether1
/ip firewall filter
add action=drop chain=input in-interface=ether1`);
      const findings = auditConfig(cfg, 'en');
      expect(findings.some((f) => f.id === 'no-drop-input')).toBe(true);
    });

    it('не выдаёт ложный no-drop-input на MikroTik Defconf (in-interface-list=!LAN)', () => {
      const cfg = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
      const findings = auditConfig(cfg, 'en');
      expect(findings.some((f) => f.id === 'no-drop-input')).toBe(false);
    });
  });

  describe('anonymizer IPv6', () => {
    it('консистентно маскирует публичные IPv6, уважает ULA и не трогает служебные/MAC/время', () => {
      const input = [
        'pub=2a00:1450:4001:828::200e',
        'again=2a00:1450:4001:828::200e',
        'loop=::1',
        'll=fe80::1',
        'doc=2001:db8::10',
        'ula=fd12:3456:789a::1',
        'mac=aa:bb:cc:dd:ee:ff',
        'time=12:34:56',
      ].join(' ');

      const resPublicOnly = anonymizeConfig(input, { maskPrivate: false });
      expect(resPublicOnly.text).not.toContain('2a00:1450:4001:828::200e');
      expect(resPublicOnly.text).toContain('2001:db8:1::1');
      expect(resPublicOnly.text).toContain('::1');
      expect(resPublicOnly.text).toContain('fe80::1');
      expect(resPublicOnly.text).toContain('2001:db8::10');
      expect(resPublicOnly.text).toContain('fd12:3456:789a::1');
      expect(resPublicOnly.text).toContain('aa:bb:cc:dd:ee:ff');
      expect(resPublicOnly.text).toContain('12:34:56');
      expect(resPublicOnly.mappings).toHaveLength(1);

      const resWithPrivate = anonymizeConfig(input, { maskPrivate: true });
      expect(resWithPrivate.text).not.toContain('fd12:3456:789a::1');
      expect(resWithPrivate.text).toContain('fd00:db8:1::1');
      expect(resWithPrivate.mappings).toHaveLength(2);
    });
  });
});
