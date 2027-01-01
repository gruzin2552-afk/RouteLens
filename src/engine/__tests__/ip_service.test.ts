import { describe, expect, it } from 'vitest';
import { auditConfig } from '../auditor';
import { parseRouterOsConfig } from '../parser';
import { buildDefaultProbes } from '../preflight';

describe('/ip service support', () => {
  it('парсит многострочный /ip service, однострочный /ip/service, списки, [find], disable/enable', () => {
    const cfg = parseRouterOsConfig(`/ip service
set telnet,ftp,www disabled=yes
set [ find default-name=winbox ] port=8292 address=192.168.88.0/24
disable api
enable ssh
set ssh port=2222
/ip/service set www-ssl disabled=yes`);

    expect(cfg.ignoredSections).toBeUndefined();
    expect(cfg.ipServices?.telnet).toEqual({ name: 'telnet', port: 23, disabled: true });
    expect(cfg.ipServices?.ftp).toEqual({ name: 'ftp', port: 21, disabled: true });
    expect(cfg.ipServices?.www).toEqual({ name: 'www', port: 80, disabled: true });
    expect(cfg.ipServices?.['www-ssl']).toEqual({ name: 'www-ssl', port: 443, disabled: true });
    expect(cfg.ipServices?.winbox).toEqual({
      name: 'winbox',
      port: 8292,
      disabled: false,
      address: '192.168.88.0/24',
    });
    expect(cfg.ipServices?.api).toEqual({ name: 'api', port: 8728, disabled: true });
    expect(cfg.ipServices?.ssh).toEqual({ name: 'ssh', port: 2222, disabled: false });
  });

  it('аудитор пропускает отключённые сервисы, проверяет кастомный порт и понижает restricted до info', () => {
    const cfg = parseRouterOsConfig(`/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=198.51.100.10/24 interface=ether1
add address=192.168.88.1/24 interface=bridge
/ip service
set telnet disabled=yes
set api disabled=yes
set www disabled=yes
set winbox port=8292 address=0.0.0.0/0
set ssh port=2222 address=192.168.88.0/24`);

    const findings = auditConfig(cfg, 'en');

    // Отключённые сервисы не дают ложных находок
    expect(findings.some((f) => f.id === 'wan-open-tcp-23')).toBe(false);
    expect(findings.some((f) => f.id === 'wan-open-tcp-8728')).toBe(false);
    expect(findings.some((f) => f.id === 'wan-open-tcp-80')).toBe(false);

    // WinBox на кастомном порту 8292 и address=0.0.0.0/0 — critical
    expect(findings.some((f) => f.id === 'wan-open-tcp-8291')).toBe(false);
    const winboxFinding = findings.find((f) => f.id === 'wan-open-tcp-8292');
    expect(winboxFinding?.severity).toBe('critical');

    // SSH на кастомном порту 2222 ограничен LAN-подсетью в /ip service — info
    const sshFinding = findings.find((f) => f.id === 'wan-service-restricted-tcp-2222');
    expect(sshFinding?.severity).toBe('info');
    expect(findings.some((f) => f.id === 'wan-open-tcp-2222')).toBe(false);
  });

  it('Pre-Flight использует кастомные порты winbox/ssh и исключает отключённые сервисы', () => {
    const customPorts = parseRouterOsConfig(`/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip service
set winbox port=8292
set ssh port=2222`);

    const probesCustom = buildDefaultProbes(customPorts, 'en');
    expect(probesCustom.find((p) => p.id === 'lan-winbox')?.probePacket.dstPort).toBe(8292);
    expect(probesCustom.find((p) => p.id === 'wan-winbox-attack')?.probePacket.dstPort).toBe(8292);
    expect(probesCustom.find((p) => p.id === 'lan-ssh')?.probePacket.dstPort).toBe(2222);

    const disabledServices = parseRouterOsConfig(`/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip service
set winbox disabled=yes
set ssh disabled=yes`);

    const probesDisabled = buildDefaultProbes(disabledServices, 'en');
    expect(probesDisabled.some((p) => p.id === 'lan-winbox')).toBe(false);
    expect(probesDisabled.some((p) => p.id === 'wan-winbox-attack')).toBe(false);
    expect(probesDisabled.some((p) => p.id === 'lan-ssh')).toBe(false);
    expect(probesDisabled.some((p) => p.id === 'lan-https-inet')).toBe(true);
    expect(probesDisabled.some((p) => p.id === 'wan-dns-attack')).toBe(true);
  });
});
