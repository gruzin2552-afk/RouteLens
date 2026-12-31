import type { FirewallRule, FirewallTable, ParsedConfig } from '../types';

function addUnique(arr: string[], value?: string): void {
  if (!value) return;
  const clean = value.replace(/^!/, '').replace(/"/g, '').trim();
  if (!clean) return;
  if (!arr.includes(clean)) arr.push(clean);
}

function normalizeSetValue(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    return trimmed
      .slice(1, -1)
      .split(',')
      .map((s) => s.trim().replace(/"/g, ''))
      .filter(Boolean)
      .join(',');
  }
  return trimmed.replace(/"/g, '');
}

export function parseNftablesConfig(text: string): ParsedConfig {
  const config: ParsedConfig = {
    format: 'nftables',
    defaultPolicies: { input: 'ACCEPT', forward: 'ACCEPT' },
    interfaces: [],
    interfaceLists: { WAN: [], LAN: [] },
    routerAddresses: [],
    addressLists: {},
    rules: { raw: [], nat: [], filter: [] },
    parseWarnings: [],
  };

  let currentTable: FirewallTable = 'filter';
  let currentChain = '';
  let braceDepth = 0;

  const lines = text.replace(/\r\n/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    // table inet filter {
    const tableMatch = line.match(/^table\s+(?:inet|ip|ip6)\s+(\S+)/i);
    if (tableMatch) {
      const name = tableMatch[1].toLowerCase();
      currentTable = name.includes('nat') ? 'nat' : name.includes('raw') ? 'raw' : 'filter';
    }

    // chain input {
    const chainMatch = line.match(/^chain\s+(\S+)\s*\{?/i);
    if (chainMatch) {
      const ch = chainMatch[1].toLowerCase();
      currentChain =
        ch === 'prerouting' ? 'dstnat' : ch === 'postrouting' ? 'srcnat' : ch;
    }

    // type nat hook prerouting
    const hookMatch = line.match(/type\s+(filter|nat)\s+hook\s+(input|forward|prerouting|postrouting)/i);
    if (hookMatch) {
      const hookType = hookMatch[1].toLowerCase();
      const hook = hookMatch[2].toLowerCase();
      currentTable = hookType === 'nat' ? 'nat' : 'filter';
      currentChain =
        hook === 'prerouting' ? 'dstnat' : hook === 'postrouting' ? 'srcnat' : hook;
    }

    // policy drop;
    const polMatch = line.match(/policy\s+(accept|drop)/i);
    if (polMatch && currentTable === 'filter') {
      const pol = polMatch[1].toUpperCase() as 'ACCEPT' | 'DROP';
      if (currentChain === 'input') config.defaultPolicies.input = pol;
      if (currentChain === 'forward') config.defaultPolicies.forward = pol;
    }

    // Подсчёт вложенности { }
    for (const ch of line) {
      if (ch === '{') braceDepth++;
      else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        if (braceDepth <= 1) currentChain = '';
      }
    }

    // Пропускаем заголовки table/chain/type/policy
    if (
      !currentChain ||
      line.startsWith('table ') ||
      line.startsWith('chain ') ||
      line.startsWith('type ') ||
      line === '{' ||
      line === '}'
    ) {
      continue;
    }

    // Парсинг строки правила
    const rule: Partial<FirewallRule> = {
      chain: currentChain,
      table: currentTable,
      disabled: false,
    };

    const commentMatch = line.match(/comment\s+"([^"]*)"/i);
    if (commentMatch) rule.comment = commentMatch[1];

    const iifMatch = line.match(/\biif(?:name)?\s+(!=\s*)?"?([^\s";]+)"?/i);
    if (iifMatch) {
      const neg = iifMatch[1] ? '!' : '';
      rule.inInterface = `${neg}${iifMatch[2]}`;
      addUnique(config.interfaces, iifMatch[2]);
    }
    const oifMatch = line.match(/\boif(?:name)?\s+(!=\s*)?"?([^\s";]+)"?/i);
    if (oifMatch) {
      const neg = oifMatch[1] ? '!' : '';
      rule.outInterface = `${neg}${oifMatch[2]}`;
      addUnique(config.interfaces, oifMatch[2]);
    }

    const ctMatch = line.match(/\bct\s+state\s+(\{[^}]+\}|\S+)/i);
    if (ctMatch) {
      rule.connectionState = normalizeSetValue(ctMatch[1]).toLowerCase();
    }

    const saddrMatch = line.match(/\bip\s+saddr\s+(!=\s*)?(\{[^}]+\}|\S+)/i);
    if (saddrMatch) {
      rule.srcAddress = `${saddrMatch[1] ? '!' : ''}${normalizeSetValue(saddrMatch[2])}`;
    }
    const daddrMatch = line.match(/\bip\s+daddr\s+(!=\s*)?(\{[^}]+\}|\S+)/i);
    if (daddrMatch) {
      rule.dstAddress = `${daddrMatch[1] ? '!' : ''}${normalizeSetValue(daddrMatch[2])}`;
    }

    const dportMatch = line.match(/\b(tcp|udp)\s+dport\s+(\{[^}]+\}|\S+)/i);
    if (dportMatch) {
      rule.protocol = dportMatch[1].toLowerCase();
      rule.dstPort = normalizeSetValue(dportMatch[2]);
    } else if (/\bicmp\b/i.test(line)) {
      rule.protocol = 'icmp';
    } else if (/\btcp\b/i.test(line)) {
      rule.protocol = 'tcp';
    } else if (/\budp\b/i.test(line)) {
      rule.protocol = 'udp';
    }

    const dnatMatch = line.match(/\bdnat\s+to\s+([^\s:;]+)(?::(\d+))?/i);
    const snatMatch = line.match(/\bsnat\s+to\s+([^\s:;]+)/i);

    if (dnatMatch) {
      rule.action = 'dst-nat';
      rule.toAddresses = dnatMatch[1];
      if (dnatMatch[2]) rule.toPorts = dnatMatch[2];
    } else if (snatMatch) {
      rule.action = 'src-nat';
      rule.toAddresses = snatMatch[1];
    } else if (/\bmasquerade\b/i.test(line)) {
      rule.action = 'masquerade';
    } else if (/\baccept\b/i.test(line)) {
      rule.action = 'accept';
    } else if (/\bdrop\b/i.test(line)) {
      rule.action = 'drop';
    } else if (/\breject\b/i.test(line)) {
      rule.action = 'reject';
    } else if (/\blog\b/i.test(line)) {
      rule.action = 'log';
    } else {
      continue;
    }

    const index = config.rules[currentTable].length + 1;
    config.rules[currentTable].push({
      id: `${currentTable}-${index}`,
      table: currentTable,
      index,
      chain: currentChain,
      action: rule.action,
      disabled: false,
      comment: rule.comment,
      rawLine: line,
      srcAddress: rule.srcAddress,
      dstAddress: rule.dstAddress,
      protocol: rule.protocol,
      dstPort: rule.dstPort,
      inInterface: rule.inInterface,
      outInterface: rule.outInterface,
      connectionState: rule.connectionState,
      toAddresses: rule.toAddresses,
      toPorts: rule.toPorts,
    });
  }

  if (config.interfaces.length === 0) {
    config.interfaces = ['eth0', 'lo'];
  }
  const primaryWan = config.interfaces.find((i) => i !== 'lo') ?? config.interfaces[0];
  config.routerAddresses = [
    {
      address: '198.51.100.10/24',
      ip: '198.51.100.10',
      cidr: '198.51.100.0/24',
      interface: primaryWan,
    },
  ];
  if (config.interfaces.includes('lo')) {
    config.routerAddresses.push({
      address: '127.0.0.1/8',
      ip: '127.0.0.1',
      cidr: '127.0.0.0/8',
      interface: 'lo',
    });
  }
  config.interfaceLists.WAN = [primaryWan];
  const lanCandidates = config.interfaces.filter((i) => i !== primaryWan && i !== 'lo');
  config.interfaceLists.LAN = lanCandidates.length > 0 ? lanCandidates : ['lo'];

  return config;
}
