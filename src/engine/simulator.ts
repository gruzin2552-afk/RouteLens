import { matchIpSpec, matchPortSpec } from './ip';
import type {
  FirewallRule,
  ParsedConfig,
  RuleEvalStep,
  SimulationResult,
  StageTrace,
  TestPacket,
} from './types';

function matchInterface(iface: string | undefined, spec: string): boolean {
  let trimmed = spec.trim();
  let negate = false;
  if (trimmed.startsWith('!')) {
    negate = true;
    trimmed = trimmed.slice(1).trim();
  }
  const actual = iface ?? '';
  const hit = actual === trimmed;
  return negate ? !hit : hit;
}

function matchInterfaceList(
  config: ParsedConfig,
  iface: string | undefined,
  spec: string
): boolean {
  let trimmed = spec.trim();
  let negate = false;
  if (trimmed.startsWith('!')) {
    negate = true;
    trimmed = trimmed.slice(1).trim();
  }
  const actual = iface ?? '';
  if (trimmed === 'all') {
    const hit = actual.length > 0;
    return negate ? !hit : hit;
  }
  if (trimmed === 'none') {
    const hit = actual.length === 0;
    return negate ? !hit : hit;
  }
  const members = config.interfaceLists[trimmed] ?? [];
  const hit = members.includes(actual);
  return negate ? !hit : hit;
}

function matchAddressList(config: ParsedConfig, ip: string, spec: string): boolean {
  let trimmed = spec.trim();
  let negate = false;
  if (trimmed.startsWith('!')) {
    negate = true;
    trimmed = trimmed.slice(1).trim();
  }
  const entries = (config.addressLists[trimmed] ?? []).filter((e) => !e.disabled);
  const hit = entries.some((e) => matchIpSpec(ip, e.address));
  return negate ? !hit : hit;
}

function matchConnectionState(state: string, spec: string): boolean {
  const states = spec
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return states.includes(state.toLowerCase());
}

function matchNatState(isDstNatted: boolean, spec: string): boolean {
  const tokens = spec
    .toLowerCase()
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  return tokens.some((t) => {
    const neg = t.startsWith('!');
    const val = neg ? t.slice(1) : t;
    const hit = val === 'dstnat' ? isDstNatted : false;
    return neg ? !hit : hit;
  });
}

function evaluateRule(
  config: ParsedConfig,
  rule: FirewallRule,
  pkt: TestPacket,
  outInterface: string | undefined,
  isDstNatted: boolean
): { matched: boolean; reasons: string[] } {
  const reasons: string[] = [];

  if (rule.inInterface && !matchInterface(pkt.inInterface, rule.inInterface)) {
    reasons.push(`in-interface=${rule.inInterface} ≠ ${pkt.inInterface}`);
  }
  if (rule.inInterfaceList && !matchInterfaceList(config, pkt.inInterface, rule.inInterfaceList)) {
    reasons.push(`in-interface-list=${rule.inInterfaceList} не включает ${pkt.inInterface}`);
  }
  if (rule.outInterface && !matchInterface(outInterface, rule.outInterface)) {
    reasons.push(`out-interface=${rule.outInterface} ≠ ${outInterface ?? '—'}`);
  }
  if (rule.outInterfaceList && !matchInterfaceList(config, outInterface, rule.outInterfaceList)) {
    reasons.push(`out-interface-list=${rule.outInterfaceList} не включает ${outInterface ?? '—'}`);
  }
  if (rule.protocol && rule.protocol !== 'all' && rule.protocol !== pkt.protocol) {
    reasons.push(`protocol=${rule.protocol} ≠ ${pkt.protocol}`);
  }
  if (rule.srcAddress && !matchIpSpec(pkt.srcIp, rule.srcAddress)) {
    reasons.push(`src-address=${rule.srcAddress} не совпал с ${pkt.srcIp}`);
  }
  if (rule.dstAddress && !matchIpSpec(pkt.dstIp, rule.dstAddress)) {
    reasons.push(`dst-address=${rule.dstAddress} не совпал с ${pkt.dstIp}`);
  }
  if (rule.srcAddressList && !matchAddressList(config, pkt.srcIp, rule.srcAddressList)) {
    reasons.push(`src-address-list=${rule.srcAddressList} не содержит ${pkt.srcIp}`);
  }
  if (rule.dstAddressList && !matchAddressList(config, pkt.dstIp, rule.dstAddressList)) {
    reasons.push(`dst-address-list=${rule.dstAddressList} не содержит ${pkt.dstIp}`);
  }
  if (rule.srcPort) {
    if (pkt.protocol === 'icmp' || !matchPortSpec(pkt.srcPort, rule.srcPort)) {
      reasons.push(`src-port=${rule.srcPort} не совпал с ${pkt.srcPort}`);
    }
  }
  if (rule.dstPort) {
    if (pkt.protocol === 'icmp' || !matchPortSpec(pkt.dstPort, rule.dstPort)) {
      reasons.push(`dst-port=${rule.dstPort} не совпал с ${pkt.dstPort}`);
    }
  }
  if (rule.connectionState && !matchConnectionState(pkt.connectionState, rule.connectionState)) {
    reasons.push(`connection-state=${rule.connectionState} ≠ ${pkt.connectionState}`);
  }
  if (rule.connectionNatState && !matchNatState(isDstNatted, rule.connectionNatState)) {
    reasons.push(
      `connection-nat-state=${rule.connectionNatState} (пакет ${isDstNatted ? 'с dst-nat' : 'без dst-nat'})`
    );
  }

  return {
    matched: reasons.length === 0,
    reasons: reasons.length === 0 ? ['Все условия правила совпали'] : reasons,
  };
}

function decideOutInterface(config: ParsedConfig, pkt: TestPacket): string | undefined {
  // Если dstIp попадает в локальную подсеть одного из интерфейсов роутера
  for (const addr of config.routerAddresses) {
    if (matchIpSpec(pkt.dstIp, addr.cidr)) {
      return addr.interface;
    }
  }
  // Иначе предполагаем маршрут по умолчанию через первый WAN-интерфейс
  const wanList = config.interfaceLists['WAN'] ?? [];
  if (wanList.length > 0) return wanList[0];
  return config.interfaces.find((i) => i !== pkt.inInterface) ?? config.interfaces[0];
}

export function simulatePacket(config: ParsedConfig, originalPacket: TestPacket): SimulationResult {
  const pkt: TestPacket = { ...originalPacket };
  const stages: StageTrace[] = [];
  const natApplied: { dstNat?: string; srcNat?: string } = {};
  let isDstNatted = false;

  // 1. RAW (prerouting)
  const rawSteps: RuleEvalStep[] = [];
  let rawDropped: FirewallRule | undefined;
  for (const rule of config.rules.raw.filter((r) => r.chain === 'prerouting')) {
    if (rule.disabled) {
      rawSteps.push({ rule, status: 'DISABLED', reasons: ['Правило отключено (disabled=yes)'] });
      continue;
    }
    const ev = evaluateRule(config, rule, pkt, undefined, false);
    if (!ev.matched) {
      rawSteps.push({ rule, status: 'SKIP', reasons: ev.reasons });
      continue;
    }
    if (rule.action === 'drop') {
      rawSteps.push({ rule, status: 'MATCH', reasons: ev.reasons, effect: 'Пакет отброшен в RAW' });
      rawDropped = rule;
      break;
    }
    if (rule.action === 'accept') {
      rawSteps.push({ rule, status: 'MATCH', reasons: ev.reasons, effect: 'Выход из RAW → дальше' });
      break;
    }
    rawSteps.push({
      rule,
      status: 'MATCH_PASSTHROUGH',
      reasons: ev.reasons,
      effect: `Действие ${rule.action} (пакет идёт дальше)`,
    });
  }
  stages.push({
    id: 'raw',
    title: 'RAW (prerouting)',
    chain: 'prerouting',
    summary: rawDropped
      ? `Отброшен правилом #${rawDropped.index}`
      : config.rules.raw.length === 0
      ? 'Правил нет — пропуск'
      : 'Пройден успешно',
    steps: rawSteps,
  });

  if (rawDropped) {
    return {
      verdict: 'DROP',
      routeType: 'input',
      decidingRule: rawDropped,
      originalPacket,
      finalPacket: { ...pkt },
      natApplied,
      stages,
    };
  }

  // 2. NAT (dstnat)
  const dstNatSteps: RuleEvalStep[] = [];
  let dstNatSummary = 'Без изменений';
  for (const rule of config.rules.nat.filter((r) => r.chain === 'dstnat')) {
    if (rule.disabled) {
      dstNatSteps.push({ rule, status: 'DISABLED', reasons: ['Правило отключено (disabled=yes)'] });
      continue;
    }
    const ev = evaluateRule(config, rule, pkt, undefined, isDstNatted);
    if (!ev.matched) {
      dstNatSteps.push({ rule, status: 'SKIP', reasons: ev.reasons });
      continue;
    }
    if (rule.action === 'dst-nat' || rule.action === 'netmap' || rule.action === 'redirect') {
      const oldDst = `${pkt.dstIp}${pkt.protocol !== 'icmp' ? `:${pkt.dstPort}` : ''}`;
      if (rule.action === 'redirect') {
        const routerAddr = config.routerAddresses.find((a) => a.interface === pkt.inInterface);
        if (routerAddr) pkt.dstIp = routerAddr.ip;
      } else if (rule.toAddresses) {
        pkt.dstIp = rule.toAddresses.split('-')[0].trim();
      }
      if (rule.toPorts && pkt.protocol !== 'icmp') {
        const p = Number(rule.toPorts.split('-')[0].trim());
        if (!Number.isNaN(p)) pkt.dstPort = p;
      }
      const newDst = `${pkt.dstIp}${pkt.protocol !== 'icmp' ? `:${pkt.dstPort}` : ''}`;
      isDstNatted = true;
      natApplied.dstNat = `${oldDst} → ${newDst}`;
      dstNatSummary = `Проброс ${natApplied.dstNat}`;
      dstNatSteps.push({
        rule,
        status: 'MATCH',
        reasons: ev.reasons,
        effect: `DST-NAT: ${natApplied.dstNat}`,
      });
      break;
    }
    if (rule.action === 'accept') {
      dstNatSteps.push({ rule, status: 'MATCH', reasons: ev.reasons, effect: 'Без NAT → выход из dstnat' });
      break;
    }
    dstNatSteps.push({ rule, status: 'MATCH_PASSTHROUGH', reasons: ev.reasons, effect: rule.action });
  }
  stages.push({
    id: 'dstnat',
    title: 'NAT (dstnat)',
    chain: 'dstnat',
    summary: dstNatSummary,
    steps: dstNatSteps,
  });

  // 3. Routing Decision
  const isToRouter = config.routerAddresses.some((a) => a.ip === pkt.dstIp);
  const routeType: 'input' | 'forward' = isToRouter ? 'input' : 'forward';
  const outInterface = routeType === 'forward' ? decideOutInterface(config, pkt) : undefined;
  stages.push({
    id: 'routing',
    title: 'Маршрутизация',
    summary:
      routeType === 'input'
        ? `Назначен самому роутеру (${pkt.dstIp}) → цепочка input`
        : `Транзит через роутер → out: ${outInterface ?? '—'} → цепочка forward`,
    steps: [],
  });

  // 4. FILTER (input или forward) с поддержкой jump (глубина до 5)
  const filterSteps: RuleEvalStep[] = [];
  let filterVerdict: 'ACCEPT' | 'DROP' | 'REJECT' | undefined;
  let decidingRule: FirewallRule | 'IMPLICIT_DEFAULT_ACCEPT' | 'IMPLICIT_DEFAULT_DROP' | undefined;

  const runFilterChain = (chainName: string, depth: number): boolean => {
    if (depth > 5) return false;
    const chainRules = config.rules.filter.filter((r) => r.chain === chainName);
    for (const rule of chainRules) {
      if (rule.disabled) {
        filterSteps.push({ rule, status: 'DISABLED', reasons: ['Правило отключено (disabled=yes)'] });
        continue;
      }
      const ev = evaluateRule(config, rule, pkt, outInterface, isDstNatted);
      if (!ev.matched) {
        filterSteps.push({ rule, status: 'SKIP', reasons: ev.reasons });
        continue;
      }
      if (rule.action === 'accept') {
        filterSteps.push({ rule, status: 'MATCH', reasons: ev.reasons, effect: 'Пакет разрешён (ACCEPT)' });
        filterVerdict = 'ACCEPT';
        decidingRule = rule;
        return true;
      }
      if (rule.action === 'drop' || rule.action === 'tarpit') {
        filterSteps.push({ rule, status: 'MATCH', reasons: ev.reasons, effect: 'Пакет отброшен (DROP)' });
        filterVerdict = 'DROP';
        decidingRule = rule;
        return true;
      }
      if (rule.action === 'reject') {
        filterSteps.push({ rule, status: 'MATCH', reasons: ev.reasons, effect: 'Пакет отклонён (REJECT)' });
        filterVerdict = 'REJECT';
        decidingRule = rule;
        return true;
      }
      if (rule.action === 'jump' && rule.jumpTarget) {
        filterSteps.push({
          rule,
          status: 'MATCH_PASSTHROUGH',
          reasons: ev.reasons,
          effect: `Переход в цепочку ${rule.jumpTarget}`,
        });
        if (runFilterChain(rule.jumpTarget, depth + 1)) return true;
        continue;
      }
      if (rule.action === 'return') {
        filterSteps.push({ rule, status: 'MATCH_PASSTHROUGH', reasons: ev.reasons, effect: 'Возврат из цепочки' });
        return false;
      }
      // fasttrack-connection, log, passthrough и др. — пакет продолжает идти по цепочке
      const note =
        rule.action === 'fasttrack-connection'
          ? 'Помечен FastTrack (пакет идёт к следующему правилу)'
          : `Действие ${rule.action} (пакет идёт дальше)`;
      filterSteps.push({ rule, status: 'MATCH_PASSTHROUGH', reasons: ev.reasons, effect: note });
    }
    return false;
  };

  runFilterChain(routeType, 0);

  if (!filterVerdict) {
    const defPol = config.defaultPolicies?.[routeType] ?? 'ACCEPT';
    filterVerdict = defPol;
    decidingRule = defPol === 'DROP' ? 'IMPLICIT_DEFAULT_DROP' : 'IMPLICIT_DEFAULT_ACCEPT';
  }

  stages.push({
    id: 'filter',
    title: `FILTER (${routeType})`,
    chain: routeType,
    summary:
      decidingRule === 'IMPLICIT_DEFAULT_DROP'
        ? 'Ни одно правило не сработало → политика по умолчанию DROP'
        : decidingRule === 'IMPLICIT_DEFAULT_ACCEPT'
        ? 'Ни одно правило не сработало → политика по умолчанию ACCEPT'
        : `${filterVerdict} правилом #${decidingRule?.index}`,
    steps: filterSteps,
  });

  // 5. NAT (srcnat) — только для транзитного разрешённого трафика
  if (routeType === 'forward' && filterVerdict === 'ACCEPT') {
    const srcNatSteps: RuleEvalStep[] = [];
    let srcNatSummary = 'Без изменений';
    for (const rule of config.rules.nat.filter((r) => r.chain === 'srcnat')) {
      if (rule.disabled) {
        srcNatSteps.push({ rule, status: 'DISABLED', reasons: ['Правило отключено (disabled=yes)'] });
        continue;
      }
      const ev = evaluateRule(config, rule, pkt, outInterface, isDstNatted);
      if (!ev.matched) {
        srcNatSteps.push({ rule, status: 'SKIP', reasons: ev.reasons });
        continue;
      }
      if (rule.action === 'masquerade' || rule.action === 'src-nat') {
        const oldSrc = pkt.srcIp;
        if (rule.action === 'masquerade') {
          const outAddr = config.routerAddresses.find((a) => a.interface === outInterface);
          if (outAddr) pkt.srcIp = outAddr.ip;
        } else if (rule.toAddresses) {
          pkt.srcIp = rule.toAddresses.split('-')[0].trim();
        }
        natApplied.srcNat = `${oldSrc} → ${pkt.srcIp}`;
        srcNatSummary = `${rule.action}: ${natApplied.srcNat}`;
        srcNatSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: `SRC-NAT (${rule.action}): ${natApplied.srcNat}`,
        });
        break;
      }
      srcNatSteps.push({ rule, status: 'MATCH_PASSTHROUGH', reasons: ev.reasons, effect: rule.action });
    }
    stages.push({
      id: 'srcnat',
      title: 'NAT (srcnat)',
      chain: 'srcnat',
      summary: srcNatSummary,
      steps: srcNatSteps,
    });
  }

  return {
    verdict: filterVerdict,
    routeType,
    decidingRule,
    originalPacket,
    finalPacket: { ...pkt, outInterface },
    natApplied,
    stages,
  };
}
