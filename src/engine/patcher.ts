import type { Locale } from '../i18n';
import type { FirewallRule, FirewallTable, ParsedConfig } from './types';

function formatRouterOsValue(value: string): string {
  if (/[\s"\\]/.test(value)) {
    const escaped = value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
    return `"${escaped}"`;
  }
  return value;
}

function formatMikrotikAdd(rule: FirewallRule, pos: number): string {
  const parts: string[] = [`/ip firewall ${rule.table} add`];

  if (rule.rawParams && Object.keys(rule.rawParams).length > 0) {
    // Гарантируем, что chain и action идут первыми, а остальные параметры (включая
    // src-address-list, dst-address-list, src-port, to-addresses, to-ports,
    // jump-target, connection-nat-state, ipsec-policy, dst-address-type и unsupported) НЕ теряются!
    const orderedKeys = [
      'chain',
      'action',
      ...Object.keys(rule.rawParams).filter(
        (k) => k !== 'chain' && k !== 'action' && k !== 'place-before'
      ),
    ];
    for (const k of orderedKeys) {
      const v = rule.rawParams[k];
      if (v === undefined || v === '') continue;
      parts.push(`${k}=${formatRouterOsValue(v)}`);
    }
  } else {
    parts.push(`chain=${rule.chain}`, `action=${rule.action}`);
    if (rule.inInterface) parts.push(`in-interface=${formatRouterOsValue(rule.inInterface)}`);
    if (rule.inInterfaceList) parts.push(`in-interface-list=${formatRouterOsValue(rule.inInterfaceList)}`);
    if (rule.outInterface) parts.push(`out-interface=${formatRouterOsValue(rule.outInterface)}`);
    if (rule.outInterfaceList) parts.push(`out-interface-list=${formatRouterOsValue(rule.outInterfaceList)}`);
    if (rule.protocol) parts.push(`protocol=${rule.protocol}`);
    if (rule.srcPort) parts.push(`src-port=${rule.srcPort}`);
    if (rule.dstPort) parts.push(`dst-port=${rule.dstPort}`);
    if (rule.srcAddress) parts.push(`src-address=${rule.srcAddress}`);
    if (rule.dstAddress) parts.push(`dst-address=${rule.dstAddress}`);
    if (rule.srcAddressList) parts.push(`src-address-list=${formatRouterOsValue(rule.srcAddressList)}`);
    if (rule.dstAddressList) parts.push(`dst-address-list=${formatRouterOsValue(rule.dstAddressList)}`);
    if (rule.connectionState) parts.push(`connection-state=${rule.connectionState}`);
    if (rule.connectionNatState) parts.push(`connection-nat-state=${rule.connectionNatState}`);
    if (rule.ipsecPolicy) parts.push(`ipsec-policy=${rule.ipsecPolicy}`);
    if (rule.dstAddressType) parts.push(`dst-address-type=${rule.dstAddressType}`);
    if (rule.toAddresses) parts.push(`to-addresses=${rule.toAddresses}`);
    if (rule.toPorts) parts.push(`to-ports=${rule.toPorts}`);
    if (rule.jumpTarget) parts.push(`jump-target=${formatRouterOsValue(rule.jumpTarget)}`);
    if (rule.unsupportedMatchers) {
      for (const [k, v] of Object.entries(rule.unsupportedMatchers)) {
        parts.push(`${k}=${formatRouterOsValue(v)}`);
      }
    }
    if (rule.comment) parts.push(`comment=${formatRouterOsValue(rule.comment)}`);
  }

  if (pos === 0) parts.push('place-before=0');
  return parts.join(' ');
}

function buildMikrotikSelector(rule: FirewallRule, allRulesInTable: FirewallRule[]): { selector: string; ambiguous: boolean } {
  if (rule.comment) {
    const sameCommentInChain = allRulesInTable.filter(
      (r) => r.chain === rule.chain && r.comment === rule.comment
    );
    const parts = [`chain=${rule.chain}`, `comment=${formatRouterOsValue(rule.comment)}`];
    if (sameCommentInChain.length > 1) {
      parts.push(`action=${rule.action}`);
      if (rule.connectionState) parts.push(`connection-state=${rule.connectionState}`);
      if (rule.protocol) parts.push(`protocol=${rule.protocol}`);
      if (rule.dstPort) parts.push(`dst-port=${rule.dstPort}`);
      if (rule.inInterfaceList) parts.push(`in-interface-list=${formatRouterOsValue(rule.inInterfaceList)}`);
      return { selector: `[find ${parts.join(' ')}]`, ambiguous: true };
    }
    return { selector: `[find ${parts.join(' ')}]`, ambiguous: false };
  }
  return { selector: `${rule.index - 1}`, ambiguous: false };
}

function formatIptablesAdd(rule: FirewallRule, pos: number): string {
  const tableFlag = rule.table !== 'filter' ? `-t ${rule.table} ` : '';
  const chain = rule.chain.toUpperCase();
  const verb = pos === 0 ? `-I ${chain} 1` : `-A ${chain}`;
  const parts = [`sudo iptables ${tableFlag}${verb}`];
  if (rule.inInterface) parts.push(`-i ${rule.inInterface}`);
  if (rule.protocol) parts.push(`-p ${rule.protocol}`);
  if (rule.dstPort) parts.push(`--dport ${rule.dstPort}`);
  if (rule.srcAddress) parts.push(`-s ${rule.srcAddress}`);
  if (rule.action === 'dst-nat' && rule.toAddresses) {
    parts.push(`-j DNAT --to-destination ${rule.toAddresses}${rule.toPorts ? `:${rule.toPorts}` : ''}`);
  } else {
    parts.push(`-j ${rule.action.toUpperCase()}`);
  }
  return parts.join(' ');
}

function formatNftablesAdd(rule: FirewallRule, pos: number): string {
  const verb = pos === 0 ? 'insert rule' : 'add rule';
  const parts = [`sudo nft ${verb} inet filter ${rule.chain}`];
  if (rule.protocol && rule.dstPort) parts.push(`${rule.protocol} dport ${rule.dstPort}`);
  if (rule.srcAddress) parts.push(`ip saddr ${rule.srcAddress}`);
  parts.push(rule.action);
  return parts.join(' ');
}

function formatUfwAdd(rule: FirewallRule, pos: number): string {
  const action = rule.action === 'accept' ? 'allow' : rule.action === 'reject' ? 'reject' : 'deny';
  const target = rule.dstPort ? `${rule.dstPort}/${rule.protocol ?? 'tcp'}` : 'any';
  return pos === 0
    ? `sudo ufw insert 1 ${action} in ${target}`
    : `sudo ufw ${action} in ${target}`;
}

export function generateSafePatch(
  baseline: ParsedConfig,
  modified: ParsedConfig,
  locale: Locale = 'ru'
): { commands: string; hasChanges: boolean; safetyTip: string } {
  const en = locale === 'en';
  const fmt = baseline.format;
  const lines: string[] = [];

  for (const table of ['raw', 'nat', 'filter'] as FirewallTable[]) {
    const baseList = baseline.rules[table];
    const modList = modified.rules[table];
    const baseById = new Map(baseList.map((r) => [r.id, r]));

    // 1. Новые правила
    modList.forEach((rule, idx) => {
      if (!baseById.has(rule.id)) {
        if (fmt === 'mikrotik') lines.push(formatMikrotikAdd(rule, idx));
        else if (fmt === 'iptables') lines.push(formatIptablesAdd(rule, idx));
        else if (fmt === 'nftables') lines.push(formatNftablesAdd(rule, idx));
        else lines.push(formatUfwAdd(rule, idx));
      }
    });

    // 2. Включение/выключение существующих правил
    for (const rule of modList) {
      const orig = baseById.get(rule.id);
      if (!orig || orig.disabled === rule.disabled) continue;
      if (fmt === 'mikrotik') {
        const { selector, ambiguous } = buildMikrotikSelector(rule, baseList);
        if (ambiguous) {
          lines.push(
            en
              ? `# Multiple rules share comment "${rule.comment}" in chain ${rule.chain} — verify with /ip firewall ${table} print`
              : `# Несколько правил с комментарием "${rule.comment}" в цепочке ${rule.chain} — проверь через /ip firewall ${table} print`
          );
        }
        lines.push(
          `/ip firewall ${table} set ${selector} disabled=${rule.disabled ? 'yes' : 'no'}`
        );
      } else {
        lines.push(
          en
            ? `# ${rule.disabled ? 'Disable' : 'Enable'} rule ${table}/${rule.chain} #${rule.index}: ${rule.rawLine}`
            : `# ${rule.disabled ? 'Отключить' : 'Включить'} правило ${table}/${rule.chain} #${rule.index}: ${rule.rawLine}`
        );
      }
    }

    // 3. Изменение порядка существующих правил — генерируем конкретные команды move для MikroTik
    const baseOrder = baseList.map((r) => r.id);
    const modExisting = modList.filter((r) => baseById.has(r.id));
    const modExistingOrder = modExisting.map((r) => r.id);
    if (baseOrder.join(',') !== modExistingOrder.join(',')) {
      if (fmt === 'mikrotik') {
        lines.push(
          en
            ? `# Reorder rules in /ip firewall ${table} (verify indices with /ip firewall ${table} print first):`
            : `# Перестановка правил в /ip firewall ${table} (сначала проверь номера через /ip firewall ${table} print):`
        );
        const working = [...baseOrder];
        for (let targetIdx = 0; targetIdx < modExistingOrder.length; targetIdx++) {
          const id = modExistingOrder[targetIdx];
          const curIdx = working.indexOf(id);
          if (curIdx !== targetIdx && curIdx !== -1) {
            const rule = baseById.get(id)!;
            const { selector } = buildMikrotikSelector(rule, baseList);
            lines.push(`/ip firewall ${table} move ${selector} destination=${targetIdx}`);
            working.splice(curIdx, 1);
            working.splice(targetIdx, 0, id);
          }
        }
      } else {
        lines.push(
          en
            ? `# Rule order changed in table ${table} — update the order in your config file before applying.`
            : `# Порядок правил в таблице ${table} изменён — обнови порядок в файле конфига перед применением.`
        );
      }
    }
  }

  const safetyTip =
    fmt === 'mikrotik'
      ? en
        ? 'Press Ctrl+X in WinBox Terminal before pasting (enables Safe Mode — auto-rollback on disconnect).'
        : 'Перед вставкой нажми Ctrl+X в WinBox Terminal (включится Safe Mode — при обрыве связи всё откатится само).'
      : fmt === 'iptables'
      ? en
        ? 'Save rules to a file and apply with `sudo iptables-apply` (auto-rollback if SSH drops).'
        : 'Сохрани новые правила в файл и применяй через `sudo iptables-apply` (авто-откат при потере SSH).'
      : fmt === 'nftables'
      ? en
        ? 'Always validate syntax first with `sudo nft -c -f /etc/nftables.conf`.'
        : 'Перед применением обязательно проверь синтаксис командой `sudo nft -c -f /etc/nftables.conf`.'
      : en
      ? 'Check `sudo ufw status numbered` before and after changes while keeping your SSH session open.'
      : 'Проверь `sudo ufw status numbered` до и после изменений, не закрывая текущую SSH-сессию.';

  if (lines.length === 0) {
    return { commands: '', hasChanges: false, safetyTip };
  }

  const header = `# ${safetyTip}\n`;
  return {
    commands: header + lines.join('\n'),
    hasChanges: true,
    safetyTip,
  };
}
