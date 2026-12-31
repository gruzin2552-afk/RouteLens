import type { Locale } from '../i18n';
import type { FirewallRule, FirewallTable, ParsedConfig } from './types';

function formatMikrotikAdd(rule: FirewallRule, pos: number): string {
  const parts = [`/ip firewall ${rule.table} add chain=${rule.chain} action=${rule.action}`];
  if (rule.inInterface) parts.push(`in-interface=${rule.inInterface}`);
  if (rule.inInterfaceList) parts.push(`in-interface-list=${rule.inInterfaceList}`);
  if (rule.outInterface) parts.push(`out-interface=${rule.outInterface}`);
  if (rule.outInterfaceList) parts.push(`out-interface-list=${rule.outInterfaceList}`);
  if (rule.protocol) parts.push(`protocol=${rule.protocol}`);
  if (rule.dstPort) parts.push(`dst-port=${rule.dstPort}`);
  if (rule.srcAddress) parts.push(`src-address=${rule.srcAddress}`);
  if (rule.dstAddress) parts.push(`dst-address=${rule.dstAddress}`);
  if (rule.connectionState) parts.push(`connection-state=${rule.connectionState}`);
  if (rule.comment) parts.push(`comment="${rule.comment}"`);
  if (pos === 0) parts.push(`place-before=0`);
  return parts.join(' ');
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
  const target = rule.dstPort
    ? `${rule.dstPort}/${rule.protocol ?? 'tcp'}`
    : 'any';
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
        const selector = rule.comment ? `[find comment="${rule.comment}"]` : `${rule.index - 1}`;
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

    // 3. Проверка изменения порядка существующих правил
    const baseOrder = baseList.map((r) => r.id);
    const modExistingOrder = modList.filter((r) => baseById.has(r.id)).map((r) => r.id);
    if (baseOrder.join(',') !== modExistingOrder.join(',')) {
      lines.push(
        fmt === 'mikrotik'
          ? en
            ? `# Rule order changed in /ip firewall ${table} — reorder using move inside Safe Mode.`
            : `# Порядок правил в /ip firewall ${table} изменён — перенеси правила командой move в Safe Mode.`
          : en
          ? `# Rule order changed in table ${table} — update the order in your config file before applying.`
          : `# Порядок правил в таблице ${table} изменён — обнови порядок в файле конфига перед применением.`
      );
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
