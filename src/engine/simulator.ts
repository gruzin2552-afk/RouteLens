import { matchIpSpec, matchPortSpec } from './ip';
import type { Locale } from '../i18n';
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

function matchProtocol(proto: string, spec: string): boolean {
  let trimmed = spec.toLowerCase().trim();
  let negate = false;
  if (trimmed.startsWith('!')) {
    negate = true;
    trimmed = trimmed.slice(1).trim();
  }
  if (trimmed === 'all') return !negate;
  const hit = proto.toLowerCase() === trimmed;
  return negate ? !hit : hit;
}

function matchConnectionState(state: string, spec: string): boolean {
  let trimmed = spec.toLowerCase().trim();
  let negate = false;
  if (trimmed.startsWith('!')) {
    negate = true;
    trimmed = trimmed.slice(1).trim();
  }
  const states = trimmed
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  const hit = states.includes(state.toLowerCase());
  return negate ? !hit : hit;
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

function matchIpsecPolicy(pktIpsec: 'none' | 'in' | 'out', spec: string): boolean {
  const norm = spec.toLowerCase().replace(/\s+/g, '');
  if (norm === 'in,ipsec') return pktIpsec === 'in';
  if (norm === 'out,ipsec') return pktIpsec === 'out';
  if (norm === 'in,none') return pktIpsec !== 'in';
  if (norm === 'out,none') return pktIpsec !== 'out';
  return false;
}

function matchDstAddressType(config: ParsedConfig, dstIp: string, spec: string): boolean {
  const norm = spec.toLowerCase().trim();
  const isLocal =
    config.routerAddresses.some((a) => a.ip === dstIp) ||
    matchIpSpec(dstIp, '127.0.0.0/8');
  if (norm === 'local') return isLocal;
  if (norm === '!local') return !isLocal;
  return false;
}

function formatUnsupportedStep(rule: FirewallRule, locale: Locale): RuleEvalStep {
  const list = Object.entries(rule.unsupportedMatchers ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join(', ');
  return {
    rule,
    status: 'UNSUPPORTED',
    reasons: [
      locale === 'en'
        ? `Unsupported matcher(s): ${list} — skipped to avoid false match (verify manually)`
        : `Неподдерживаемые матчеры: ${list} — пропущено во избежание ложного срабатывания (проверь вручную)`,
    ],
  };
}

function evaluateRule(
  config: ParsedConfig,
  rule: FirewallRule,
  pkt: TestPacket,
  outInterface: string | undefined,
  isDstNatted: boolean,
  locale: Locale
): { matched: boolean; reasons: string[] } {
  const en = locale === 'en';
  const reasons: string[] = [];

  if (rule.inInterface && !matchInterface(pkt.inInterface, rule.inInterface)) {
    reasons.push(`in-interface=${rule.inInterface} ≠ ${pkt.inInterface}`);
  }
  if (rule.inInterfaceList && !matchInterfaceList(config, pkt.inInterface, rule.inInterfaceList)) {
    reasons.push(
      en
        ? `in-interface-list=${rule.inInterfaceList} excludes ${pkt.inInterface}`
        : `in-interface-list=${rule.inInterfaceList} не включает ${pkt.inInterface}`
    );
  }
  if (rule.outInterface && !matchInterface(outInterface, rule.outInterface)) {
    reasons.push(`out-interface=${rule.outInterface} ≠ ${outInterface ?? '—'}`);
  }
  if (rule.outInterfaceList && !matchInterfaceList(config, outInterface, rule.outInterfaceList)) {
    reasons.push(
      en
        ? `out-interface-list=${rule.outInterfaceList} excludes ${outInterface ?? '—'}`
        : `out-interface-list=${rule.outInterfaceList} не включает ${outInterface ?? '—'}`
    );
  }
  if (rule.protocol && !matchProtocol(pkt.protocol, rule.protocol)) {
    reasons.push(`protocol=${rule.protocol} ≠ ${pkt.protocol}`);
  }
  if (rule.srcAddress && !matchIpSpec(pkt.srcIp, rule.srcAddress)) {
    reasons.push(
      en
        ? `src-address=${rule.srcAddress} does not match ${pkt.srcIp}`
        : `src-address=${rule.srcAddress} не совпал с ${pkt.srcIp}`
    );
  }
  if (rule.dstAddress && !matchIpSpec(pkt.dstIp, rule.dstAddress)) {
    reasons.push(
      en
        ? `dst-address=${rule.dstAddress} does not match ${pkt.dstIp}`
        : `dst-address=${rule.dstAddress} не совпал с ${pkt.dstIp}`
    );
  }
  if (rule.srcAddressList && !matchAddressList(config, pkt.srcIp, rule.srcAddressList)) {
    reasons.push(
      en
        ? `src-address-list=${rule.srcAddressList} does not contain ${pkt.srcIp}`
        : `src-address-list=${rule.srcAddressList} не содержит ${pkt.srcIp}`
    );
  }
  if (rule.dstAddressList && !matchAddressList(config, pkt.dstIp, rule.dstAddressList)) {
    reasons.push(
      en
        ? `dst-address-list=${rule.dstAddressList} does not contain ${pkt.dstIp}`
        : `dst-address-list=${rule.dstAddressList} не содержит ${pkt.dstIp}`
    );
  }
  if (rule.srcPort) {
    if (pkt.protocol === 'icmp' || !matchPortSpec(pkt.srcPort, rule.srcPort)) {
      reasons.push(
        en
          ? `src-port=${rule.srcPort} does not match ${pkt.srcPort}`
          : `src-port=${rule.srcPort} не совпал с ${pkt.srcPort}`
      );
    }
  }
  if (rule.dstPort) {
    if (pkt.protocol === 'icmp' || !matchPortSpec(pkt.dstPort, rule.dstPort)) {
      reasons.push(
        en
          ? `dst-port=${rule.dstPort} does not match ${pkt.dstPort}`
          : `dst-port=${rule.dstPort} не совпал с ${pkt.dstPort}`
      );
    }
  }
  if (rule.connectionState && !matchConnectionState(pkt.connectionState, rule.connectionState)) {
    reasons.push(`connection-state=${rule.connectionState} ≠ ${pkt.connectionState}`);
  }
  if (rule.connectionNatState && !matchNatState(isDstNatted, rule.connectionNatState)) {
    reasons.push(
      en
        ? `connection-nat-state=${rule.connectionNatState} (packet ${isDstNatted ? 'is dst-natted' : 'is not dst-natted'})`
        : `connection-nat-state=${rule.connectionNatState} (пакет ${isDstNatted ? 'с dst-nat' : 'без dst-nat'})`
    );
  }
  if (rule.ipsecPolicy) {
    const pktIpsec = pkt.ipsec ?? 'none';
    if (!matchIpsecPolicy(pktIpsec, rule.ipsecPolicy)) {
      reasons.push(
        en
          ? `ipsec-policy=${rule.ipsecPolicy} (packet ipsec=${pktIpsec})`
          : `ipsec-policy=${rule.ipsecPolicy} (у пакета ipsec=${pktIpsec})`
      );
    }
  }
  if (rule.dstAddressType && !matchDstAddressType(config, pkt.dstIp, rule.dstAddressType)) {
    reasons.push(
      en
        ? `dst-address-type=${rule.dstAddressType} does not match ${pkt.dstIp}`
        : `dst-address-type=${rule.dstAddressType} не совпал с ${pkt.dstIp}`
    );
  }

  return {
    matched: reasons.length === 0,
    reasons:
      reasons.length === 0
        ? [en ? 'All rule conditions matched' : 'Все условия правила совпали']
        : reasons,
  };
}

function decideOutInterface(config: ParsedConfig, pkt: TestPacket): string | undefined {
  for (const addr of config.routerAddresses) {
    if (matchIpSpec(pkt.dstIp, addr.cidr)) {
      return addr.interface;
    }
  }
  const wanList = config.interfaceLists['WAN'] ?? [];
  if (wanList.length > 0) return wanList[0];
  return config.interfaces.find((i) => i !== pkt.inInterface) ?? config.interfaces[0];
}

function couldRuleAffectVerdict(
  rule: FirewallRule,
  finalVerdict: 'ACCEPT' | 'DROP' | 'REJECT'
): boolean {
  if (rule.table === 'nat') {
    // Любое неподдерживаемое правило в dstnat может изменить маршрут (input <-> forward) и вердикт
    return rule.chain === 'dstnat' || rule.action === 'jump';
  }
  if (rule.action === 'log' || rule.action === 'passthrough' || rule.action === 'fasttrack-connection') {
    return false;
  }
  if (rule.action === 'jump' || rule.action === 'return') return true;
  if (rule.action === 'accept') return finalVerdict !== 'ACCEPT';
  if (rule.action === 'drop' || rule.action === 'reject' || rule.action === 'tarpit') {
    return finalVerdict === 'ACCEPT';
  }
  return true;
}

export function simulatePacket(
  config: ParsedConfig,
  originalPacket: TestPacket,
  locale: Locale = 'ru'
): SimulationResult {
  const en = locale === 'en';
  const pkt: TestPacket = { ...originalPacket };
  const stages: StageTrace[] = [];
  const natApplied: { dstNat?: string; srcNat?: string } = {};
  const unsupportedRulesEncountered: FirewallRule[] = [];
  let isDstNatted = false;

  // 1. RAW (prerouting) с поддержкой jump/return
  const rawSteps: RuleEvalStep[] = [];
  let rawDropped: FirewallRule | undefined;
  const runRawChain = (chainName: string, depth: number): boolean => {
    if (depth > 5) return false;
    for (const rule of config.rules.raw.filter((r) => r.chain === chainName)) {
      if (rule.disabled) {
        rawSteps.push({
          rule,
          status: 'DISABLED',
          reasons: [en ? 'Rule disabled (disabled=yes)' : 'Правило отключено (disabled=yes)'],
        });
        continue;
      }
      if (rule.unsupportedMatchers) {
        rawSteps.push(formatUnsupportedStep(rule, locale));
        unsupportedRulesEncountered.push(rule);
        continue;
      }
      const ev = evaluateRule(config, rule, pkt, undefined, false, locale);
      if (!ev.matched) {
        rawSteps.push({ rule, status: 'SKIP', reasons: ev.reasons });
        continue;
      }
      if (rule.action === 'drop') {
        rawSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: en ? 'Packet dropped in RAW' : 'Пакет отброшен в RAW',
        });
        rawDropped = rule;
        return true;
      }
      if (rule.action === 'accept') {
        rawSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: en ? 'Exit RAW → continue' : 'Выход из RAW → дальше',
        });
        return true;
      }
      if (rule.action === 'jump' && rule.jumpTarget) {
        rawSteps.push({
          rule,
          status: 'MATCH_PASSTHROUGH',
          reasons: ev.reasons,
          effect: en ? `Jump to chain ${rule.jumpTarget}` : `Переход в цепочку ${rule.jumpTarget}`,
        });
        if (runRawChain(rule.jumpTarget, depth + 1)) return true;
        continue;
      }
      if (rule.action === 'return') {
        rawSteps.push({
          rule,
          status: 'MATCH_PASSTHROUGH',
          reasons: ev.reasons,
          effect: en ? 'Return from chain' : 'Возврат из цепочки',
        });
        return false;
      }
      rawSteps.push({
        rule,
        status: 'MATCH_PASSTHROUGH',
        reasons: ev.reasons,
        effect: en ? `Action ${rule.action} (pass-through)` : `Действие ${rule.action} (пакет идёт дальше)`,
      });
    }
    return false;
  };
  runRawChain('prerouting', 0);

  stages.push({
    id: 'raw',
    title: 'RAW (prerouting)',
    chain: 'prerouting',
    summary: rawDropped
      ? en ? `Dropped by rule #${rawDropped.index}` : `Отброшен правилом #${rawDropped.index}`
      : config.rules.raw.length === 0
      ? en ? 'No rules — skipped' : 'Правил нет — пропуск'
      : en ? 'Passed' : 'Пройден успешно',
    steps: rawSteps,
  });

  if (rawDropped) {
    const ambiguous = unsupportedRulesEncountered.some((r) => couldRuleAffectVerdict(r, 'DROP'));
    return {
      verdict: ambiguous ? 'UNKNOWN' : 'DROP',
      provisionalVerdict: ambiguous ? 'DROP' : undefined,
      routeType: 'input',
      decidingRule: rawDropped,
      originalPacket,
      finalPacket: { ...pkt },
      natApplied,
      stages,
      unsupportedRulesEncountered:
        unsupportedRulesEncountered.length > 0 ? unsupportedRulesEncountered : undefined,
    };
  }

  // 2. NAT (dstnat) с поддержкой jump/return
  const dstNatSteps: RuleEvalStep[] = [];
  let dstNatSummary = en ? 'No changes' : 'Без изменений';
  const runDstNatChain = (chainName: string, depth: number): boolean => {
    if (depth > 5) return false;
    for (const rule of config.rules.nat.filter((r) => r.chain === chainName)) {
      if (rule.disabled) {
        dstNatSteps.push({
          rule,
          status: 'DISABLED',
          reasons: [en ? 'Rule disabled (disabled=yes)' : 'Правило отключено (disabled=yes)'],
        });
        continue;
      }
      if (rule.unsupportedMatchers) {
        dstNatSteps.push(formatUnsupportedStep(rule, locale));
        unsupportedRulesEncountered.push(rule);
        continue;
      }
      const ev = evaluateRule(config, rule, pkt, undefined, isDstNatted, locale);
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
        dstNatSummary = en ? `Forwarded ${natApplied.dstNat}` : `Проброс ${natApplied.dstNat}`;
        dstNatSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: `DST-NAT: ${natApplied.dstNat}`,
        });
        return true;
      }
      if (rule.action === 'accept') {
        dstNatSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: en ? 'No NAT → exit dstnat' : 'Без NAT → выход из dstnat',
        });
        return true;
      }
      if (rule.action === 'jump' && rule.jumpTarget) {
        dstNatSteps.push({
          rule,
          status: 'MATCH_PASSTHROUGH',
          reasons: ev.reasons,
          effect: en ? `Jump to chain ${rule.jumpTarget}` : `Переход в цепочку ${rule.jumpTarget}`,
        });
        if (runDstNatChain(rule.jumpTarget, depth + 1)) return true;
        continue;
      }
      if (rule.action === 'return') {
        dstNatSteps.push({
          rule,
          status: 'MATCH_PASSTHROUGH',
          reasons: ev.reasons,
          effect: en ? 'Return from chain' : 'Возврат из цепочки',
        });
        return false;
      }
      dstNatSteps.push({ rule, status: 'MATCH_PASSTHROUGH', reasons: ev.reasons, effect: rule.action });
    }
    return false;
  };
  runDstNatChain('dstnat', 0);

  stages.push({
    id: 'dstnat',
    title: 'NAT (dstnat)',
    chain: 'dstnat',
    summary: dstNatSummary,
    steps: dstNatSteps,
  });

  // 3. Routing Decision (учитываем принудительный forceRouteType для проб управления)
  const isToRouter = config.routerAddresses.some((a) => a.ip === pkt.dstIp);
  const routeType: 'input' | 'forward' = pkt.forceRouteType ?? (isToRouter ? 'input' : 'forward');
  const outInterface = routeType === 'forward' ? decideOutInterface(config, pkt) : undefined;
  stages.push({
    id: 'routing',
    title: en ? 'Routing Decision' : 'Маршрутизация',
    summary:
      routeType === 'input'
        ? en
          ? `Destined for router (${pkt.dstIp}) → input chain`
          : `Назначен самому роутеру (${pkt.dstIp}) → цепочка input`
        : en
        ? `Transit through router → out: ${outInterface ?? '—'} → forward chain`
        : `Транзит через роутер → out: ${outInterface ?? '—'} → цепочка forward`,
    steps: [],
  });

  // 4. FILTER (input или forward) с поддержкой jump/return
  const filterSteps: RuleEvalStep[] = [];
  let filterVerdict: 'ACCEPT' | 'DROP' | 'REJECT' | undefined;
  let decidingRule: FirewallRule | 'IMPLICIT_DEFAULT_ACCEPT' | 'IMPLICIT_DEFAULT_DROP' | undefined;

  const runFilterChain = (chainName: string, depth: number): boolean => {
    if (depth > 5) return false;
    const chainRules = config.rules.filter.filter((r) => r.chain === chainName);
    for (const rule of chainRules) {
      if (rule.disabled) {
        filterSteps.push({
          rule,
          status: 'DISABLED',
          reasons: [en ? 'Rule disabled (disabled=yes)' : 'Правило отключено (disabled=yes)'],
        });
        continue;
      }
      if (rule.unsupportedMatchers) {
        filterSteps.push(formatUnsupportedStep(rule, locale));
        unsupportedRulesEncountered.push(rule);
        continue;
      }
      const ev = evaluateRule(config, rule, pkt, outInterface, isDstNatted, locale);
      if (!ev.matched) {
        filterSteps.push({ rule, status: 'SKIP', reasons: ev.reasons });
        continue;
      }
      if (rule.action === 'accept') {
        filterSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: en ? 'Packet allowed (ACCEPT)' : 'Пакет разрешён (ACCEPT)',
        });
        filterVerdict = 'ACCEPT';
        decidingRule = rule;
        return true;
      }
      if (rule.action === 'drop' || rule.action === 'tarpit') {
        filterSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: en ? 'Packet dropped (DROP)' : 'Пакет отброшен (DROP)',
        });
        filterVerdict = 'DROP';
        decidingRule = rule;
        return true;
      }
      if (rule.action === 'reject') {
        filterSteps.push({
          rule,
          status: 'MATCH',
          reasons: ev.reasons,
          effect: en ? 'Packet rejected (REJECT)' : 'Пакет отклонён (REJECT)',
        });
        filterVerdict = 'REJECT';
        decidingRule = rule;
        return true;
      }
      if (rule.action === 'jump' && rule.jumpTarget) {
        filterSteps.push({
          rule,
          status: 'MATCH_PASSTHROUGH',
          reasons: ev.reasons,
          effect: en ? `Jump to chain ${rule.jumpTarget}` : `Переход в цепочку ${rule.jumpTarget}`,
        });
        if (runFilterChain(rule.jumpTarget, depth + 1)) return true;
        continue;
      }
      if (rule.action === 'return') {
        filterSteps.push({
          rule,
          status: 'MATCH_PASSTHROUGH',
          reasons: ev.reasons,
          effect: en ? 'Return from chain' : 'Возврат из цепочки',
        });
        return false;
      }
      const note =
        rule.action === 'fasttrack-connection'
          ? en
            ? 'Marked FastTrack (packet continues to next rule)'
            : 'Помечен FastTrack (пакет идёт к следующему правилу)'
          : en
          ? `Action ${rule.action} (pass-through)`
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
        ? en
          ? 'No rule matched → default policy DROP'
          : 'Ни одно правило не сработало → политика по умолчанию DROP'
        : decidingRule === 'IMPLICIT_DEFAULT_ACCEPT'
        ? en
          ? 'No rule matched → default policy ACCEPT'
          : 'Ни одно правило не сработало → политика по умолчанию ACCEPT'
        : en
        ? `${filterVerdict} by rule #${decidingRule?.index}`
        : `${filterVerdict} правилом #${decidingRule?.index}`,
    steps: filterSteps,
  });

  // 5. NAT (srcnat) — только для транзитного разрешённого трафика (с поддержкой accept-bypass и jump/return)
  if (routeType === 'forward' && filterVerdict === 'ACCEPT') {
    const srcNatSteps: RuleEvalStep[] = [];
    let srcNatSummary = en ? 'No changes' : 'Без изменений';
    const runSrcNatChain = (chainName: string, depth: number): boolean => {
      if (depth > 5) return false;
      for (const rule of config.rules.nat.filter((r) => r.chain === chainName)) {
        if (rule.disabled) {
          srcNatSteps.push({
            rule,
            status: 'DISABLED',
            reasons: [en ? 'Rule disabled (disabled=yes)' : 'Правило отключено (disabled=yes)'],
          });
          continue;
        }
        if (rule.unsupportedMatchers) {
          srcNatSteps.push(formatUnsupportedStep(rule, locale));
          unsupportedRulesEncountered.push(rule);
          continue;
        }
        const ev = evaluateRule(config, rule, pkt, outInterface, isDstNatted, locale);
        if (!ev.matched) {
          srcNatSteps.push({ rule, status: 'SKIP', reasons: ev.reasons });
          continue;
        }
        if (rule.action === 'accept') {
          srcNatSummary = en ? 'NAT bypass (accept)' : 'Без NAT (accept)';
          srcNatSteps.push({
            rule,
            status: 'MATCH',
            reasons: ev.reasons,
            effect: en ? 'NAT bypass (accept) → stop srcnat' : 'Без NAT (accept) → выход из srcnat',
          });
          return true;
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
          return true;
        }
        if (rule.action === 'jump' && rule.jumpTarget) {
          srcNatSteps.push({
            rule,
            status: 'MATCH_PASSTHROUGH',
            reasons: ev.reasons,
            effect: en ? `Jump to chain ${rule.jumpTarget}` : `Переход в цепочку ${rule.jumpTarget}`,
          });
          if (runSrcNatChain(rule.jumpTarget, depth + 1)) return true;
          continue;
        }
        if (rule.action === 'return') {
          srcNatSteps.push({
            rule,
            status: 'MATCH_PASSTHROUGH',
            reasons: ev.reasons,
            effect: en ? 'Return from chain' : 'Возврат из цепочки',
          });
          return false;
        }
        srcNatSteps.push({ rule, status: 'MATCH_PASSTHROUGH', reasons: ev.reasons, effect: rule.action });
      }
      return false;
    };
    runSrcNatChain('srcnat', 0);

    stages.push({
      id: 'srcnat',
      title: 'NAT (srcnat)',
      chain: 'srcnat',
      summary: srcNatSummary,
      steps: srcNatSteps,
    });
  }

  const ambiguous = unsupportedRulesEncountered.some((r) =>
    couldRuleAffectVerdict(r, filterVerdict!)
  );

  return {
    verdict: ambiguous ? 'UNKNOWN' : filterVerdict,
    provisionalVerdict: ambiguous ? filterVerdict : undefined,
    routeType,
    decidingRule,
    originalPacket,
    finalPacket: { ...pkt, outInterface },
    natApplied,
    stages,
    unsupportedRulesEncountered:
      unsupportedRulesEncountered.length > 0 ? unsupportedRulesEncountered : undefined,
  };
}
