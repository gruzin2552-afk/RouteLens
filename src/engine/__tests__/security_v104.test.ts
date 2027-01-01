import { describe, expect, it } from 'vitest';
import { anonymizeConfig } from '../anonymizer';
import { DEMO_CONFIGS } from '../demos';
import { parseFirewallConfig } from '../parseAny';
import { parseRouterOsConfig } from '../parser';
import { generateSafePatch } from '../patcher';
import { simulatePacket } from '../simulator';

describe('v1.0.4 security fixes', () => {
  describe('per-chain insert positions (patcher.ts)', () => {
    it('iptables: вставка в начало forward после input даёт -I FORWARD 1, на 2-е место — -I INPUT 2, в конец — -A INPUT', () => {
      const base = parseFirewallConfig(`*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
COMMIT`);
      const mod = parseFirewallConfig(`*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT
-A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
COMMIT`);

      // 1) вставка на 2-е место в input
      mod.rules.filter.splice(1, 0, {
        id: 'new-in-2',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'accept',
        disabled: false,
        protocol: 'tcp',
        dstPort: '443',
        rawLine: '',
      });
      // 2) вставка в начало forward (в таблице перед ним уже 3 правила input!)
      const firstFwdIdx = mod.rules.filter.findIndex((r) => r.chain === 'forward');
      mod.rules.filter.splice(firstFwdIdx, 0, {
        id: 'new-fwd-1',
        table: 'filter',
        index: 0,
        chain: 'forward',
        action: 'drop',
        disabled: false,
        protocol: 'tcp',
        dstPort: '445',
        rawLine: '',
      });
      // 3) вставка в конец input
      mod.rules.filter.push({
        id: 'new-in-end',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'drop',
        disabled: false,
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.commands).toContain('sudo iptables -I INPUT 2 -p tcp --dport 443 -j ACCEPT');
      expect(patch.commands).toContain('sudo iptables -I FORWARD 1 -p tcp --dport 445 -j DROP');
      expect(patch.commands).toContain('sudo iptables -A INPUT -j DROP');
    });

    it('nftables: вставка в начало forward даёт insert rule, в середину — warning с position <handle>', () => {
      const cfgText = `table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    tcp dport 22 accept
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ct state established,related accept
  }
}`;
      const base = parseFirewallConfig(cfgText);
      const mod = parseFirewallConfig(cfgText);

      // В середину input (позиция 2)
      mod.rules.filter.splice(1, 0, {
        id: 'nft-in-mid',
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
      // В начало forward (несмотря на правила input выше)
      const fwdIdx = mod.rules.filter.findIndex((r) => r.chain === 'forward');
      mod.rules.filter.splice(fwdIdx, 0, {
        id: 'nft-fwd-top',
        table: 'filter',
        index: 0,
        chain: 'forward',
        action: 'drop',
        disabled: false,
        protocol: 'tcp',
        dstPort: '445',
        nftFamily: 'inet',
        nftTableName: 'filter',
        nftChainName: 'forward',
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.commands).toContain('sudo nft insert rule inet filter forward tcp dport 445 drop');
      expect(patch.warnings.some((w) => w.includes('position 2') && w.includes('position <handle>'))).toBe(true);
    });

    it('ufw: пропускает синтетическое правило conntrack при расчёте insert N', () => {
      const demo = DEMO_CONFIGS.find((d) => d.id === 'ufw-web')!.configText;
      const base = parseFirewallConfig(demo);
      const mod = parseFirewallConfig(demo);

      // Сразу после синтетического filter-1 (conntrack) — это реальная позиция 1 в UFW!
      mod.rules.filter.splice(1, 0, {
        id: 'ufw-top',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'drop',
        disabled: false,
        protocol: 'tcp',
        dstPort: '23',
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.commands).toContain('sudo ufw insert 1 deny in 23/tcp');
    });

    it('mikrotik: вставка в середину таблицы генерирует place-before=2', () => {
      const base = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
      const mod = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
      mod.rules.filter.splice(2, 0, {
        id: 'mt-mid',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'drop',
        disabled: false,
        protocol: 'tcp',
        dstPort: '23',
        rawLine: '',
      });

      const patch = generateSafePatch(base, mod, 'en');
      expect(patch.commands).toContain('place-before=2');
    });
  });

  describe('shell injection guard (patcher.ts)', () => {
    it('блокирует опасные символы в iptables, nftables, ufw и mikrotik', () => {
      const baseIpt = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'iptables-vps')!.configText);
      const modIpt = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'iptables-vps')!.configText);
      modIpt.rules.filter.unshift({
        id: 'ipt-inj',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'drop',
        disabled: false,
        inInterface: 'eth0; rm -rf /',
        comment: '$(whoami)',
        rawLine: '',
      });
      const patchIpt = generateSafePatch(baseIpt, modIpt, 'en');
      expect(patchIpt.commands).toContain('# BLOCKED (iptables)');
      expect(patchIpt.commands).not.toContain('rm -rf');
      expect(patchIpt.warnings.length).toBeGreaterThan(0);

      const baseNft = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'nftables-srv')!.configText);
      const modNft = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'nftables-srv')!.configText);
      modNft.rules.filter.unshift({
        id: 'nft-inj',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'jump',
        jumpTarget: 'foo; id',
        disabled: false,
        comment: '`id`',
        rawLine: '',
      });
      const patchNft = generateSafePatch(baseNft, modNft, 'en');
      expect(patchNft.commands).toContain('# BLOCKED (nftables)');
      expect(patchNft.commands).not.toContain('foo; id');

      const baseUfw = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'ufw-web')!.configText);
      const modUfw = parseFirewallConfig(DEMO_CONFIGS.find((d) => d.id === 'ufw-web')!.configText);
      modUfw.rules.filter.unshift({
        id: 'ufw-inj',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'deny',
        inInterface: 'eth0 && reboot',
        disabled: false,
        rawLine: '',
      });
      const patchUfw = generateSafePatch(baseUfw, modUfw, 'en');
      expect(patchUfw.commands).toContain('# BLOCKED (ufw)');
      expect(patchUfw.commands).not.toContain('reboot');

      const baseMt = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
      const modMt = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
      modMt.rules.filter.unshift({
        id: 'mt-inj',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'drop',
        disabled: false,
        comment: 'ok\n/system reboot',
        rawLine: '',
      });
      modMt.rules.filter.push({
        id: 'mt-dollar',
        table: 'filter',
        index: 0,
        chain: 'input',
        action: 'drop',
        disabled: false,
        comment: 'cost $100',
        rawLine: '',
      });
      const patchMt = generateSafePatch(baseMt, modMt, 'en');
      expect(patchMt.commands).toContain('# BLOCKED (mikrotik)');
      expect(patchMt.commands).not.toContain('/system reboot');
      expect(patchMt.commands).toContain('comment="cost \\$100"');
    });
  });

  describe('nftables families, goto and vmap', () => {
    it('изолирует table bridge/arp/netdev и помечает goto/vmap как unsupportedMatchers -> UNKNOWN', () => {
      const cfg = parseFirewallConfig(`table bridge br0 {
  chain forward {
    type filter hook forward priority 0; policy accept;
    drop
  }
}
table arp a0 {
  chain input {
    type filter hook input priority 0; policy accept;
    drop
  }
}
table netdev nd0 {
  chain ingress {
    type filter hook ingress priority 0; policy accept;
    drop
  }
}
table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    tcp dport 22 goto custom_ssh
    ip daddr vmap { 10.0.0.1 : accept, 10.0.0.2 : drop }
  }
}`);
      expect(cfg.ignoredSections).toContain('table bridge br0');
      expect(cfg.ignoredSections).toContain('table arp a0');
      expect(cfg.ignoredSections).toContain('table netdev nd0');
      expect(cfg.rules.filter).toHaveLength(2);
      expect(cfg.rules.filter[0].unsupportedMatchers?.['nft-goto']).toBe('custom_ssh');
      expect(cfg.rules.filter[1].unsupportedMatchers?.['nft-vmap']).toBeDefined();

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
  });

  describe('anonymizer IPv4-mapped IPv6, zone id, and secrets', () => {
    it('маскирует ::ffff:a.b.c.d, сохраняет %zone и затирает секреты без утечки в mappings', () => {
      const input = [
        'mapped_pub=::ffff:89.108.115.20',
        'mapped_doc=::ffff:192.0.2.10',
        'mapped_priv=::ffff:10.0.0.5',
        'll_zone=fe80::1%eth0',
        'pub_zone=2a00:1450:4001:828::200e%eth0',
        'password=SuperSecret123',
        'preshared-key="my-psk"',
        'private-key="my-priv-key"',
        'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyData1234567890',
      ].join(' ');

      const resPub = anonymizeConfig(input, { maskPrivate: false });
      expect(resPub.text).toContain('::ffff:198.51.100.11');
      expect(resPub.text).toContain('::ffff:192.0.2.10');
      expect(resPub.text).toContain('::ffff:10.0.0.5');
      expect(resPub.text).toContain('fe80::1%eth0');
      expect(resPub.text).toContain('2001:db8:1::1%eth0');
      expect(resPub.text).not.toContain('SuperSecret123');
      expect(resPub.text).not.toContain('my-psk');
      expect(resPub.text).not.toContain('my-priv-key');
      expect(resPub.text).not.toContain('AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyData1234567890');
      expect(resPub.text).toContain('password=***REDACTED***');
      expect(resPub.text).toContain('preshared-key="***REDACTED***"');
      expect(resPub.text).toContain('ssh-ed25519 ***REDACTED***');
      expect(JSON.stringify(resPub.mappings)).not.toContain('SuperSecret123');
      expect(JSON.stringify(resPub.mappings)).not.toContain('my-psk');

      // При maskPrivate: true ::ffff:10.0.0.5 не должен перемаскироваться дважды!
      const resPriv = anonymizeConfig(input, { maskPrivate: true });
      expect(resPriv.text).toContain('::ffff:10.250.0.11');
      expect(resPriv.mappings.filter((m) => m.original === '10.250.0.11')).toHaveLength(0);
    });
  });
});
