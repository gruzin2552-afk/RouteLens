import type { Locale } from '../i18n';
import { getPrimaryWan } from './auditor';
import { getSampleHostInCidr } from './ip';
import { simulatePacket } from './simulator';
import type { ParsedConfig, PreFlightProbe, PreFlightProbeResult } from './types';

function getPrimaryLan(config: ParsedConfig): { iface: string; routerIp: string; clientIp: string } {
  const lanList = config.interfaceLists['LAN'] ?? [];
  const wan = getPrimaryWan(config);
  const lanIface =
    lanList[0] ??
    config.interfaces.find((i) => i !== wan.iface) ??
    'bridge';
  const addr = config.routerAddresses.find((a) => a.interface === lanIface);
  const routerIp = addr?.ip ?? '192.168.88.1';
  const clientIp = addr ? getSampleHostInCidr(addr.cidr, routerIp) : '192.168.88.50';
  return { iface: lanIface, routerIp, clientIp };
}

export function buildDefaultProbes(config: ParsedConfig, locale: Locale = 'ru'): PreFlightProbe[] {
  const en = locale === 'en';
  const wan = getPrimaryWan(config);
  const lan = getPrimaryLan(config);

  const winboxSvc = config.ipServices?.['winbox'];
  const sshSvc = config.ipServices?.['ssh'];
  const winboxPort = winboxSvc && winboxSvc.port > 0 ? winboxSvc.port : 8291;
  const sshPort = sshSvc && sshSvc.port > 0 ? sshSvc.port : 22;

  const mikrotikProbes: PreFlightProbe[] = [];
  if (!winboxSvc?.disabled) {
    mikrotikProbes.push({
      id: 'lan-winbox',
      label:
        winboxPort !== 8291
          ? en ? `WinBox (${winboxPort}) from LAN (${lan.iface})` : `WinBox (${winboxPort}) из LAN (${lan.iface})`
          : en ? `WinBox from LAN (${lan.iface})` : `WinBox из LAN (${lan.iface})`,
      expectedVerdict: 'ACCEPT',
      probePacket: {
        srcIp: lan.clientIp,
        dstIp: lan.routerIp,
        protocol: 'tcp',
        srcPort: 51200,
        dstPort: winboxPort,
        inInterface: lan.iface,
        connectionState: 'new',
        forceRouteType: 'input',
      },
    });
  }
  if (!sshSvc?.disabled) {
    mikrotikProbes.push({
      id: 'lan-ssh',
      label:
        sshPort !== 22
          ? en ? `SSH (${sshPort}) from LAN (${lan.iface})` : `SSH (${sshPort}) из LAN (${lan.iface})`
          : en ? `SSH from LAN (${lan.iface})` : `SSH из LAN (${lan.iface})`,
      expectedVerdict: 'ACCEPT',
      probePacket: {
        srcIp: lan.clientIp,
        dstIp: lan.routerIp,
        protocol: 'tcp',
        srcPort: 51201,
        dstPort: sshPort,
        inInterface: lan.iface,
        connectionState: 'new',
        forceRouteType: 'input',
      },
    });
  }
  mikrotikProbes.push({
    id: 'lan-https-inet',
    label: en ? 'Internet HTTPS (443) from LAN' : 'Интернет HTTPS (443) из LAN',
    expectedVerdict: 'ACCEPT',
    probePacket: {
      srcIp: lan.clientIp,
      dstIp: '1.1.1.1',
      protocol: 'tcp',
      srcPort: 51202,
      dstPort: 443,
      inInterface: lan.iface,
      connectionState: 'new',
      forceRouteType: 'forward',
    },
  });
  if (!winboxSvc?.disabled) {
    mikrotikProbes.push({
      id: 'wan-winbox-attack',
      label:
        winboxPort !== 8291
          ? en ? `WinBox (${winboxPort}) from WAN (${wan.iface})` : `Вход WinBox (${winboxPort}) из WAN (${wan.iface})`
          : en ? `WinBox from WAN (${wan.iface})` : `Вход WinBox из WAN (${wan.iface})`,
      expectedVerdict: 'DROP',
      probePacket: {
        srcIp: '203.0.113.55',
        dstIp: wan.ip,
        protocol: 'tcp',
        srcPort: 55100,
        dstPort: winboxPort,
        inInterface: wan.iface,
        connectionState: 'new',
        forceRouteType: 'input',
      },
    });
  }
  mikrotikProbes.push({
    id: 'wan-dns-attack',
    label: en ? `DNS 53/udp from WAN (${wan.iface})` : `Вход DNS 53/udp из WAN (${wan.iface})`,
    expectedVerdict: 'DROP',
    probePacket: {
      srcIp: '203.0.113.55',
      dstIp: wan.ip,
      protocol: 'udp',
      srcPort: 55101,
      dstPort: 53,
      inInterface: wan.iface,
      connectionState: 'new',
      forceRouteType: 'input',
    },
  });

  const probes: PreFlightProbe[] =
    config.format === 'mikrotik'
      ? mikrotikProbes
      : [
          {
            id: 'linux-ssh',
            label: en ? 'SSH (22/tcp) to server' : 'SSH (22/tcp) к серверу',
            expectedVerdict: 'ACCEPT',
            probePacket: {
              srcIp: '203.0.113.10',
              dstIp: wan.ip,
              protocol: 'tcp',
              srcPort: 51300,
              dstPort: 22,
              inInterface: wan.iface,
              connectionState: 'new',
            },
          },
          {
            id: 'linux-https',
            label: en ? 'HTTPS (443/tcp) to server' : 'HTTPS (443/tcp) к серверу',
            expectedVerdict: 'ACCEPT',
            probePacket: {
              srcIp: '203.0.113.10',
              dstIp: wan.ip,
              protocol: 'tcp',
              srcPort: 51301,
              dstPort: 443,
              inInterface: wan.iface,
              connectionState: 'new',
            },
          },
          {
            id: 'linux-mysql-attack',
            label: en ? 'MySQL (3306/tcp) from WAN' : 'MySQL (3306/tcp) извне',
            expectedVerdict: 'DROP',
            probePacket: {
              srcIp: '203.0.113.55',
              dstIp: wan.ip,
              protocol: 'tcp',
              srcPort: 55110,
              dstPort: 3306,
              inInterface: wan.iface,
              connectionState: 'new',
            },
          },
          {
            id: 'linux-postgres-attack',
            label: en ? 'PostgreSQL (5432/tcp) from WAN' : 'PostgreSQL (5432/tcp) извне',
            expectedVerdict: 'DROP',
            probePacket: {
              srcIp: '203.0.113.55',
              dstIp: wan.ip,
              protocol: 'tcp',
              srcPort: 55111,
              dstPort: 5432,
              inInterface: wan.iface,
              connectionState: 'new',
            },
          },
          {
            id: 'linux-redis-attack',
            label: en ? 'Redis (6379/tcp) from WAN' : 'Redis (6379/tcp) извне',
            expectedVerdict: 'DROP',
            probePacket: {
              srcIp: '203.0.113.55',
              dstIp: wan.ip,
              protocol: 'tcp',
              srcPort: 55112,
              dstPort: 6379,
              inInterface: wan.iface,
              connectionState: 'new',
            },
          },
          {
            id: 'linux-telnet-attack',
            label: en ? 'Telnet (23/tcp) from WAN' : 'Telnet (23/tcp) извне',
            expectedVerdict: 'DROP',
            probePacket: {
              srcIp: '203.0.113.55',
              dstIp: wan.ip,
              protocol: 'tcp',
              srcPort: 55113,
              dstPort: 23,
              inInterface: wan.iface,
              connectionState: 'new',
            },
          },
        ];

  // Динамические пробы для каждого включённого dst-nat правила
  const dstNatRules = config.rules.nat.filter(
    (r) => !r.disabled && r.chain === 'dstnat' && (r.action === 'dst-nat' || r.action === 'netmap') && r.dstPort
  );
  for (const r of dstNatRules) {
    const port = Number(r.dstPort!.split(',')[0].split('-')[0].trim());
    if (Number.isNaN(port)) continue;
    const protocol = r.protocol === 'udp' ? 'udp' : 'tcp';
    probes.push({
      id: `dstnat-${r.id}`,
      label: en
        ? `Forward ${port}/${protocol} → ${r.toAddresses ?? '?'}:${r.toPorts ?? port}`
        : `Проброс ${port}/${protocol} → ${r.toAddresses ?? '?'}:${r.toPorts ?? port}`,
      expectedVerdict: 'ACCEPT',
      probePacket: {
        srcIp: '203.0.113.80',
        dstIp: wan.ip,
        protocol,
        srcPort: 55200,
        dstPort: port,
        inInterface: wan.iface,
        connectionState: 'new',
      },
    });
  }

  return probes;
}

function checkMacWinboxFallback(config: ParsedConfig, lanIface: string): 'allowed' | 'none' | 'unknown' {
  const allowed = config.macWinboxAllowedList?.trim();
  if (!allowed) return 'unknown';
  const norm = allowed.toLowerCase();
  if (norm === 'none') return 'none';
  if (norm === 'all') return 'allowed';
  const members = config.interfaceLists[allowed] ?? [];
  if (members.includes(lanIface)) return 'allowed';
  return 'none';
}

export function runPreFlight(
  baseline: ParsedConfig,
  modified: ParsedConfig,
  locale: Locale = 'ru'
): PreFlightProbeResult[] {
  const en = locale === 'en';
  const probes = buildDefaultProbes(baseline, locale);
  const lan = getPrimaryLan(baseline);

  return probes.map((probe) => {
    const before = simulatePacket(baseline, probe.probePacket, locale);
    const after = simulatePacket(modified, probe.probePacket, locale);

    const beforeOk =
      probe.expectedVerdict === 'ACCEPT'
        ? before.verdict === 'ACCEPT'
        : before.verdict !== 'ACCEPT' && before.verdict !== 'UNKNOWN';
    const afterOk =
      probe.expectedVerdict === 'ACCEPT'
        ? after.verdict === 'ACCEPT'
        : after.verdict !== 'ACCEPT' && after.verdict !== 'UNKNOWN';

    let status: 'REGRESSION' | 'IMPROVEMENT' | 'UNCHANGED' = 'UNCHANGED';
    let details =
      after.verdict === 'UNKNOWN'
        ? en
          ? `UNKNOWN (provisional: ${after.provisionalVerdict ?? '?'}) — an UNSUPPORTED rule could change the result.`
          : `UNKNOWN (предварительно: ${after.provisionalVerdict ?? '?'}) — правило UNSUPPORTED может изменить результат.`
        : en
        ? `Unchanged (${after.verdict})`
        : `Без изменений (${after.verdict})`;

    if (beforeOk && !afterOk) {
      status = 'REGRESSION';
      details =
        probe.expectedVerdict === 'ACCEPT'
          ? en
            ? `REGRESSION: access was ${before.verdict}, now ${after.verdict}!`
            : `РЕГРЕССИЯ: доступ был ${before.verdict}, стал ${after.verdict}!`
          : en
          ? `REGRESSION: port was closed (${before.verdict}), now ${after.verdict}!`
          : `РЕГРЕССИЯ: порт был закрыт (${before.verdict}), а стал ${after.verdict}!`;

      if (probe.id === 'lan-winbox' && baseline.format === 'mikrotik') {
        const macStatus = checkMacWinboxFallback(modified, lan.iface);
        if (macStatus === 'none') {
          details += en
            ? ' FULL LOCKOUT: /tool mac-server mac-winbox is disabled (none) — neither IP nor L2 MAC-WinBox will work.'
            : ' ПОЛНЫЙ LOCKOUT: /tool mac-server mac-winbox отключён (none) — ни IP, ни L2 MAC-WinBox не пустят внутрь.';
        } else if (macStatus === 'allowed') {
          details += en
            ? ` L2 fallback: /tool mac-server mac-winbox allows "${modified.macWinboxAllowedList}" — MAC-WinBox bypasses the IP firewall on LAN, though remote IP access is lost.`
            : ` L2-обход: /tool mac-server mac-winbox разрешает "${modified.macWinboxAllowedList}" — локальный MAC-WinBox идёт в обход IP-фаервола, но удалённый IP-доступ потерян.`;
        } else {
          details += en
            ? ' Tip: check /tool mac-server mac-winbox — L2 MAC-WinBox bypasses the IP firewall on LAN.'
            : ' Совет: проверь /tool mac-server mac-winbox — L2 MAC-WinBox работает в обход IP-фаервола по LAN.';
        }
      }
    } else if (!beforeOk && afterOk) {
      status = 'IMPROVEMENT';
      details =
        probe.expectedVerdict === 'ACCEPT'
          ? en
            ? `Improvement: access restored (${before.verdict} → ${after.verdict})`
            : `Улучшение: доступ восстановлен (${before.verdict} → ${after.verdict})`
          : en
          ? `Improvement: exposure closed (${before.verdict} → ${after.verdict})`
          : `Улучшение: дыра закрыта (${before.verdict} → ${after.verdict})`;
    }

    return {
      id: probe.id,
      label: probe.label,
      expectedVerdict: probe.expectedVerdict,
      beforeVerdict: before.verdict,
      afterVerdict: after.verdict,
      status,
      details,
      probePacket: probe.probePacket,
    };
  });
}
