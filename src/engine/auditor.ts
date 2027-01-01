import type { Locale } from '../i18n';
import { isIpSpecBroaderOrEqual, matchIpSpec } from './ip';
import { simulatePacket } from './simulator';
import type { AuditFinding, FirewallRule, FirewallTable, ParsedConfig, TestPacket } from './types';

export function getPrimaryWan(config: ParsedConfig): { iface: string; ip: string } {
  const wanList = config.interfaceLists['WAN'] ?? [];
  const wanIface =
    wanList[0] ??
    config.interfaces.find((i) => /ether1|wan|pppoe/i.test(i)) ??
    config.interfaces[0] ??
    'ether1';
  const addr = config.routerAddresses.find((a) => a.interface === wanIface) ?? config.routerAddresses[0];
  return {
    iface: wanIface,
    ip: addr?.ip ?? '198.51.100.10',
  };
}

function isRuleBroader(earlier: FirewallRule, later: FirewallRule): boolean {
  if (earlier.unsupportedMatchers) return false;
  if (earlier.chain !== later.chain) return false;
  if (earlier.protocol && earlier.protocol !== later.protocol) return false;
  if (earlier.inInterface && earlier.inInterface !== later.inInterface) return false;
  if (earlier.inInterfaceList && earlier.inInterfaceList !== later.inInterfaceList) return false;
  if (earlier.outInterface && earlier.outInterface !== later.outInterface) return false;
  if (earlier.outInterfaceList && earlier.outInterfaceList !== later.outInterfaceList) return false;
  if (earlier.dstPort && earlier.dstPort !== later.dstPort) return false;
  if (earlier.srcPort && earlier.srcPort !== later.srcPort) return false;
  if (earlier.srcAddressList && earlier.srcAddressList !== later.srcAddressList) return false;
  if (earlier.dstAddressList && earlier.dstAddressList !== later.dstAddressList) return false;
  if (earlier.connectionState && earlier.connectionState !== later.connectionState) return false;
  if (earlier.connectionNatState && earlier.connectionNatState !== later.connectionNatState) return false;
  if (earlier.ipsecPolicy && earlier.ipsecPolicy !== later.ipsecPolicy) return false;
  if (earlier.dstAddressType && earlier.dstAddressType !== later.dstAddressType) return false;
  if (!isIpSpecBroaderOrEqual(earlier.srcAddress, later.srcAddress)) return false;
  if (!isIpSpecBroaderOrEqual(earlier.dstAddress, later.dstAddress)) return false;
  return true;
}

const TERMINATING_ACTIONS: Record<FirewallTable, string[]> = {
  raw: ['drop', 'accept'],
  nat: ['dst-nat', 'src-nat', 'masquerade', 'redirect', 'accept'],
  filter: ['accept', 'drop', 'reject', 'tarpit'],
};

interface WanProbeDef {
  protocol: 'tcp' | 'udp';
  dstPort: number;
  name: string;
  severity: 'critical' | 'warning';
  risk: string;
  riskEn: string;
  serviceName?: 'winbox' | 'ssh' | 'telnet' | 'api' | 'www';
}

const WAN_PROBES: WanProbeDef[] = [
  { protocol: 'tcp', dstPort: 8291, name: 'WinBox (8291/tcp)', severity: 'critical', risk: 'Открытый доступ к управлению роутером из интернета (перебор паролей и эксплойты).', riskEn: 'Router management is exposed to the internet (brute-force and exploit risk).', serviceName: 'winbox' },
  { protocol: 'tcp', dstPort: 22, name: 'SSH (22/tcp)', severity: 'critical', risk: 'Открытый SSH наружу постоянно сканируется и атакуется ботнетами.', riskEn: 'Exposed SSH is constantly scanned and brute-forced by botnets.', serviceName: 'ssh' },
  { protocol: 'tcp', dstPort: 23, name: 'Telnet (23/tcp)', severity: 'critical', risk: 'Незашифрованный протокол управления открыт всему интернету.', riskEn: 'Unencrypted management protocol is exposed to the entire internet.', serviceName: 'telnet' },
  { protocol: 'tcp', dstPort: 8728, name: 'RouterOS API (8728/tcp)', severity: 'critical', risk: 'Незашифрованный API управления доступен извне.', riskEn: 'Unencrypted RouterOS management API is reachable from WAN.', serviceName: 'api' },
  { protocol: 'udp', dstPort: 53, name: 'DNS (53/udp)', severity: 'critical', risk: 'Открытый DNS-резолвер позволяет использовать роутер для DDoS-атак (amplification).', riskEn: 'Open DNS resolver allows your router to be abused for DDoS amplification attacks.' },
  { protocol: 'tcp', dstPort: 80, name: 'WebFig HTTP (80/tcp)', severity: 'warning', risk: 'Веб-интерфейс роутера доступен из WAN без шифрования.', riskEn: 'Router web interface is accessible from WAN over unencrypted HTTP.', serviceName: 'www' },
];

const LINUX_WAN_PROBES: WanProbeDef[] = [
  { protocol: 'tcp', dstPort: 23, name: 'Telnet (23/tcp)', severity: 'critical', risk: 'Незашифрованный протокол управления открыт всему интернету.', riskEn: 'Unencrypted management protocol is exposed to the entire internet.' },
  { protocol: 'tcp', dstPort: 3306, name: 'MySQL (3306/tcp)', severity: 'critical', risk: 'Порт базы данных MySQL/MariaDB доступен напрямую из интернета — риск взлома и утечки БД.', riskEn: 'MySQL/MariaDB database port is exposed directly to the internet.' },
  { protocol: 'tcp', dstPort: 5432, name: 'PostgreSQL (5432/tcp)', severity: 'critical', risk: 'Порт PostgreSQL открыт наружу — риск брутфорса и кражи данных.', riskEn: 'PostgreSQL port is exposed to the internet — brute-force and data leak risk.' },
  { protocol: 'tcp', dstPort: 6379, name: 'Redis (6379/tcp)', severity: 'critical', risk: 'Redis часто работает без пароля и мгновенно взламывается сканерами в интернете.', riskEn: 'Redis often runs without authentication and is quickly compromised by scanners.' },
  { protocol: 'tcp', dstPort: 27017, name: 'MongoDB (27017/tcp)', severity: 'critical', risk: 'MongoDB открыта всему интернету — частая мишень программ-вымогателей.', riskEn: 'MongoDB is exposed to the internet — a frequent target for ransomware.' },
  { protocol: 'tcp', dstPort: 3389, name: 'RDP (3389/tcp)', severity: 'critical', risk: 'Открытый RDP наружу — главная точка входа для шифровальщиков.', riskEn: 'Exposed RDP is a primary entry vector for ransomware.' },
  { protocol: 'udp', dstPort: 53, name: 'DNS (53/udp)', severity: 'critical', risk: 'Открытый DNS-резолвер позволяет использовать сервер для DDoS-атак.', riskEn: 'Open DNS resolver allows DDoS amplification abuse.' },
  { protocol: 'tcp', dstPort: 22, name: 'SSH (22/tcp)', severity: 'warning', risk: 'SSH открыт для всего интернета (рекомендуется ограничить по IP или VPN).', riskEn: 'SSH is open to the entire internet (consider restricting by IP or VPN).' },
];

export function auditConfig(config: ParsedConfig, locale: Locale = 'ru'): AuditFinding[] {
  const en = locale === 'en';
  const findings: AuditFinding[] = [];
  const wan = getPrimaryWan(config);
  const probes = config.format === 'mikrotik' ? WAN_PROBES : LINUX_WAN_PROBES;

  // 1. Проверка открытых портов управления / БД / DNS из WAN
  for (const probe of probes) {
    const svc =
      config.format === 'mikrotik' && probe.serviceName
        ? config.ipServices?.[probe.serviceName]
        : undefined;
    if (svc?.disabled === true) {
      continue;
    }
    const effectivePort = svc && svc.port > 0 ? svc.port : probe.dstPort;
    const effectiveName =
      effectivePort !== probe.dstPort
        ? probe.name.replace(String(probe.dstPort), String(effectivePort))
        : probe.name;

    const packet: TestPacket = {
      srcIp: '203.0.113.55',
      dstIp: wan.ip,
      protocol: probe.protocol,
      srcPort: 54321,
      dstPort: effectivePort,
      inInterface: wan.iface,
      connectionState: 'new',
      forceRouteType: 'input',
    };
    const res = simulatePacket(config, packet, locale);
    if (res.verdict === 'ACCEPT') {
      const reasonText =
        res.decidingRule === 'IMPLICIT_DEFAULT_ACCEPT'
          ? en ? 'default policy ACCEPT' : 'политика по умолчанию ACCEPT'
          : res.decidingRule === 'IMPLICIT_DEFAULT_DROP'
          ? en ? 'default policy DROP' : 'политика по умолчанию DROP'
          : en ? `rule #${res.decidingRule?.index}` : `правило #${res.decidingRule?.index}`;

      const restrictedByService = Boolean(svc?.address && !matchIpSpec(packet.srcIp, svc.address));

      if (restrictedByService) {
        findings.push({
          id: `wan-service-restricted-${probe.protocol}-${effectivePort}`,
          severity: 'info',
          title: en
            ? `Port ${effectiveName} allowed by firewall, restricted by /ip service (${svc!.address})`
            : `Порт ${effectiveName} разрешён фаерволом, но ограничен в /ip service (${svc!.address})`,
          description: en
            ? `Test packet 203.0.113.55 → ${wan.ip}:${effectivePort} was allowed by firewall (${reasonText}), but /ip service restricts ${probe.serviceName} to ${svc!.address}.`
            : `Тестовый пакет 203.0.113.55 → ${wan.ip}:${effectivePort} пропущен фаерволом (${reasonText}), но в /ip service доступ к ${probe.serviceName} ограничен списком ${svc!.address}.`,
          recommendation: en
            ? 'Consider blocking WAN access at the firewall input chain as well for defense-in-depth.'
            : 'Рекомендуется закрыть доступ из WAN и на уровне цепочки input фаервола (глубокая эшелонированная защита).',
          ruleIds:
            res.decidingRule &&
            res.decidingRule !== 'IMPLICIT_DEFAULT_ACCEPT' &&
            res.decidingRule !== 'IMPLICIT_DEFAULT_DROP'
              ? [res.decidingRule.id]
              : undefined,
          probePacket: packet,
        });
      } else {
        findings.push({
          id: `wan-open-${probe.protocol}-${effectivePort}`,
          severity: probe.severity,
          title: en
            ? `Open port ${effectiveName} from WAN (${wan.iface})`
            : `Открыт порт ${effectiveName} со стороны WAN (${wan.iface})`,
          description: en
            ? `${probe.riskEn} Test packet 203.0.113.55 → ${wan.ip}:${effectivePort} was allowed (${reasonText}).`
            : `${probe.risk} Тестовый пакет 203.0.113.55 → ${wan.ip}:${effectivePort} был разрешён (${reasonText}).`,
          recommendation:
            config.format === 'mikrotik'
              ? en
                ? 'Add a drop rule for incoming WAN traffic in the input chain or restrict access using a trusted_admins address list.'
                : 'Добавь закрывающее правило drop для входящих подключений из WAN в цепочке input или ограничь доступ списком trusted_admins.'
              : en
              ? `Block port ${effectivePort}/${probe.protocol} from the public internet or restrict it to a specific IP/VPN subnet.`
              : `Закрой порт ${effectivePort}/${probe.protocol} от всех или ограничь доступ конкретным IP/VPN-подсетью.`,
          ruleIds:
            res.decidingRule &&
            res.decidingRule !== 'IMPLICIT_DEFAULT_ACCEPT' &&
            res.decidingRule !== 'IMPLICIT_DEFAULT_DROP'
              ? [res.decidingRule.id]
              : undefined,
          probePacket: packet,
        });
      }
    }
  }

  // 2. Shadow Rules (перекрытые правила)
  for (const table of ['raw', 'nat', 'filter'] as FirewallTable[]) {
    const termActions = TERMINATING_ACTIONS[table];
    const rules = config.rules[table].filter((r) => !r.disabled);
    const byChain: Record<string, FirewallRule[]> = {};
    for (const r of rules) {
      if (!byChain[r.chain]) byChain[r.chain] = [];
      byChain[r.chain].push(r);
    }
    for (const [chain, chainRules] of Object.entries(byChain)) {
      for (let i = 0; i < chainRules.length; i++) {
        const later = chainRules[i];
        for (let j = 0; j < i; j++) {
          const earlier = chainRules[j];
          if (!termActions.includes(earlier.action)) continue;
          if (isRuleBroader(earlier, later)) {
            findings.push({
              id: `shadow-${later.id}`,
              severity: 'warning',
              title: en
                ? `Dead rule (Shadow Rule): ${table}/${chain} #${later.index}`
                : `Мёртвое правило (Shadow Rule): ${table}/${chain} #${later.index}`,
              description: en
                ? `Rule #${later.index} (${later.action}${later.comment ? ` — "${later.comment}"` : ''}) is shadowed by broader rule #${earlier.index} (${earlier.action}${earlier.comment ? ` — "${earlier.comment}"` : ''}) and will never match.`
                : `Правило #${later.index} (${later.action}${later.comment ? ` — "${later.comment}"` : ''}) перекрыто более широким правилом #${earlier.index} (${earlier.action}${earlier.comment ? ` — "${earlier.comment}"` : ''}) и никогда не сработает.`,
              recommendation: en
                ? `Move rule #${later.index} above #${earlier.index} or remove it if obsolete.`
                : `Подними правило #${later.index} выше #${earlier.index} или удали его, если оно устарело.`,
              ruleIds: [earlier.id, later.id],
            });
            break;
          }
        }
      }
    }
  }

  // 3. Проверка закрывающего drop в filter/input и filter/forward (только если политика по умолчанию ACCEPT)
  for (const chain of ['input', 'forward'] as const) {
    if (config.defaultPolicies?.[chain] === 'DROP') continue;
    const chainRules = config.rules.filter.filter((r) => r.chain === chain && !r.disabled);
    const hasCatchAllDrop = chainRules.some(
      (r) =>
        (r.action === 'drop' || r.action === 'reject') &&
        !r.protocol &&
        !r.dstPort &&
        !r.srcPort &&
        !r.srcAddress &&
        !r.dstAddress &&
        !r.srcAddressList &&
        !r.dstAddressList &&
        !r.inInterface &&
        !r.outInterface &&
        !r.inInterfaceList &&
        !r.outInterfaceList &&
        !r.connectionState &&
        !r.connectionNatState &&
        !r.ipsecPolicy &&
        !r.dstAddressType &&
        !r.unsupportedMatchers
    );
    if (!hasCatchAllDrop) {
      if (chain === 'forward') {
        const forwardProbe: TestPacket = {
          srcIp: '203.0.113.55',
          dstIp: '192.168.88.10',
          protocol: 'tcp',
          srcPort: 54322,
          dstPort: 3389,
          inInterface: wan.iface,
          connectionState: 'new',
          forceRouteType: 'forward',
        };
        const fwdRes = simulatePacket(config, forwardProbe, locale);
        if (fwdRes.verdict !== 'ACCEPT') {
          continue;
        }
        findings.push({
          id: `no-drop-${chain}`,
          severity: 'warning',
          title: en
            ? `Missing catch-all drop in filter/${chain}`
            : `Нет закрывающего drop в filter/${chain}`,
          description: en
            ? `Default policy is ACCEPT. Anything not explicitly blocked in ${chain} will be allowed.`
            : `В RouterOS политика по умолчанию — ACCEPT. Всё, что явно не запрещено в цепочке ${chain}, будет пропущено.`,
          recommendation: en
            ? `Add a drop rule at the end of ${chain} (e.g. drop !LAN in input, or non-DSTNAT new traffic from WAN in forward).`
            : `Добавь в конец цепочки ${chain} правило drop (например, для !LAN в input или invalid/не-dstnat из WAN в forward).`,
          probePacket: forwardProbe,
        });
      } else {
        const wanProbe: TestPacket = {
          srcIp: '203.0.113.55',
          dstIp: wan.ip,
          protocol: 'tcp',
          srcPort: 54322,
          dstPort: 65000,
          inInterface: wan.iface,
          connectionState: 'new',
          forceRouteType: 'input',
        };
        const otherIfaceProbe: TestPacket = {
          srcIp: '198.51.100.77',
          dstIp: wan.ip,
          protocol: 'tcp',
          srcPort: 54323,
          dstPort: 65000,
          inInterface: 'other-untrusted-iface',
          connectionState: 'new',
          forceRouteType: 'input',
        };
        const wanRes = simulatePacket(config, wanProbe, locale);
        const otherRes = simulatePacket(config, otherIfaceProbe, locale);
        if (wanRes.verdict !== 'ACCEPT' && otherRes.verdict !== 'ACCEPT') {
          continue;
        }
        const onlyWanBlocked = wanRes.verdict !== 'ACCEPT' && otherRes.verdict === 'ACCEPT';
        findings.push({
          id: `no-drop-${chain}`,
          severity: 'warning',
          title: en
            ? `Missing catch-all drop in filter/${chain}`
            : `Нет закрывающего drop в filter/${chain}`,
          description: onlyWanBlocked
            ? en
              ? `Default policy is ACCEPT. Only WAN (${wan.iface}) is blocked in ${chain}; traffic from other interfaces (VPN, VLAN, guest networks) is allowed.`
              : `Политика по умолчанию — ACCEPT. В ${chain} заблокирован только WAN (${wan.iface}); трафик с остальных интерфейсов (VPN, VLAN, гостевые сети) остаётся открытым.`
            : en
            ? `Default policy is ACCEPT. Anything not explicitly blocked in ${chain} will be allowed.`
            : `В RouterOS политика по умолчанию — ACCEPT. Всё, что явно не запрещено в цепочке ${chain}, будет пропущено.`,
          recommendation: en
            ? `Add a drop rule at the end of ${chain} (e.g. drop !LAN in input, or non-DSTNAT new traffic from WAN in forward).`
            : `Добавь в конец цепочки ${chain} правило drop (например, для !LAN в input или invalid/не-dstnat из WAN в forward).`,
          probePacket: onlyWanBlocked ? otherIfaceProbe : wanProbe,
        });
      }
    }
  }

  // 4. Отключённые правила
  const disabledRules = [
    ...config.rules.raw,
    ...config.rules.nat,
    ...config.rules.filter,
  ].filter((r) => r.disabled);
  if (disabledRules.length > 0) {
    findings.push({
      id: 'disabled-rules',
      severity: 'info',
      title: en
        ? `Disabled rules found: ${disabledRules.length}`
        : `Обнаружено отключённых правил: ${disabledRules.length}`,
      description: disabledRules
        .map((r) => `${r.table}/${r.chain} #${r.index} (${r.action}${r.comment ? ` — "${r.comment}"` : ''})`)
        .join('; '),
      recommendation: en
        ? 'Check whether you forgot to re-enable these rules after debugging or remove them.'
        : 'Проверь, не забыл ли ты их включить после отладки или удалить.',
      ruleIds: disabledRules.map((r) => r.id),
    });
  }

  // 5. Неподдерживаемые матчеры в активных правилах
  const unsupportedRules = [
    ...config.rules.raw,
    ...config.rules.nat,
    ...config.rules.filter,
  ].filter((r) => !r.disabled && r.unsupportedMatchers);
  if (unsupportedRules.length > 0) {
    findings.push({
      id: 'unsupported-matchers',
      severity: 'info',
      title: en
        ? `Rules with unsupported matchers: ${unsupportedRules.length}`
        : `Правила с неподдерживаемыми матчерами: ${unsupportedRules.length}`,
      description: unsupportedRules
        .map((r) => {
          const keys = Object.keys(r.unsupportedMatchers ?? {}).join(', ');
          return `${r.table}/${r.chain} #${r.index} (${keys})`;
        })
        .join('; '),
      recommendation: en
        ? 'These rules are flagged as UNSUPPORTED and skipped in simulation instead of matching blindly. Verify them manually.'
        : 'Эти правила помечаются как UNSUPPORTED и пропускаются при симуляции вместо слепого совпадения. Проверь их вручную.',
      ruleIds: unsupportedRules.map((r) => r.id),
    });
  }

  // 6. Нет /ip address в конфиге MikroTik (например, DHCP-клиент)
  if (config.format === 'mikrotik' && config.routerAddresses.length === 0) {
    findings.push({
      id: 'no-router-addresses',
      severity: 'info',
      title: en
        ? 'No /ip address entries found (DHCP router?)'
        : 'В конфиге нет /ip address (роутер по DHCP?)',
      description: en
        ? 'Without router IP addresses, manual packet tests cannot automatically tell input vs forward. Built-in management probes force input.'
        : 'Без IP-адресов роутера ручные тесты пакетов не отличают input от forward автоматически. Встроенные пробы управления принудительно идут в input.',
      recommendation: en
        ? 'Include /ip address or add placeholder addresses for accurate manual routing decisions.'
        : 'Добавь секцию /ip address или тестовые IP для точной ручной трассировки.',
    });
  }

  // 7. Проигнорированные секции конфига
  if (config.ignoredSections && config.ignoredSections.length > 0) {
    findings.push({
      id: 'ignored-sections',
      severity: 'info',
      title: en
        ? `Ignored config sections: ${config.ignoredSections.length}`
        : `Проигнорированные секции конфига: ${config.ignoredSections.length}`,
      description: en
        ? `Not analyzed yet: ${config.ignoredSections.join(', ')}.`
        : `Пока не анализируются: ${config.ignoredSections.join(', ')}.`,
      recommendation: en
        ? 'Review ignored sections manually (especially /ipv6 firewall, /ip firewall mangle, and /ip route).'
        : 'Проверь проигнорированные секции вручную (особенно /ipv6 firewall, /ip firewall mangle и /ip route).',
    });
  }

  return findings;
}
