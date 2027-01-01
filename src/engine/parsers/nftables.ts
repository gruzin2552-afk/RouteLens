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

  let currentFamily = 'inet';
  let currentTableName = 'filter';
  let currentTable: FirewallTable = 'filter';
  let currentChain = '';
  let currentRawChainName = '';
  let braceDepth = 0;
  let inIgnoredFamily = false;
  let setBlockDepth = 0;

  const ignoredSections: string[] = [];
  const lines = text.replace(/\r\n/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    // table inet filter {
    const tableMatch = line.match(/^table\s+(inet|ip|ip6|arp|bridge|netdev)\s+(\S+)/i);
    if (tableMatch) {
      currentFamily = tableMatch[1].toLowerCase();
      currentTableName = tableMatch[2].replace(/\{$/, '');
      if (currentFamily !== 'inet' && currentFamily !== 'ip') {
        inIgnoredFamily = true;
        const sec = `table ${currentFamily} ${currentTableName}`;
        if (!ignoredSections.includes(sec)) ignoredSections.push(sec);
      } else {
        inIgnoredFamily = false;
        const name = currentTableName.toLowerCase();
        currentTable = name.includes('nat') ? 'nat' : name.includes('raw') ? 'raw' : 'filter';
      }
    }

    // set / map block detection (including multi-line)
    const isSetHeader = /^(set|map)\s+\S+\s*\{?/i.test(line);
    if (isSetHeader && setBlockDepth === 0) {
      const opens = (line.match(/\{/g) ?? []).length;
      const closes = (line.match(/\}/g) ?? []).length;
      if (opens > closes) {
        setBlockDepth = opens - closes;
      }
      braceDepth = Math.max(0, braceDepth + opens - closes);
      continue;
    }

    if (setBlockDepth > 0) {
      for (const ch of line) {
        if (ch === '{') {
          setBlockDepth++;
          braceDepth++;
        } else if (ch === '}') {
          setBlockDepth = Math.max(0, setBlockDepth - 1);
          braceDepth = Math.max(0, braceDepth - 1);
          if (braceDepth <= 1) {
            currentChain = '';
            currentRawChainName = '';
          }
        }
      }
      continue;
    }

    // chain input {
    const chainMatch = line.match(/^chain\s+(\S+)\s*\{?/i);
    if (chainMatch) {
      currentRawChainName = chainMatch[1].replace(/\{$/, '');
      const ch = currentRawChainName.toLowerCase();
      currentChain =
        ch === 'prerouting' ? 'dstnat' : ch === 'postrouting' ? 'srcnat' : ch;
    }

    // type nat hook prerouting
    const hookMatch = line.match(
      /type\s+(filter|nat)\s+hook\s+(input|forward|prerouting|postrouting)/i
    );
    if (hookMatch && !inIgnoredFamily) {
      const hookType = hookMatch[1].toLowerCase();
      const hook = hookMatch[2].toLowerCase();
      currentTable = hookType === 'nat' ? 'nat' : 'filter';
      currentChain =
        hook === 'prerouting' ? 'dstnat' : hook === 'postrouting' ? 'srcnat' : hook;
    }

    // policy drop;
    const polMatch = line.match(/policy\s+(accept|drop)/i);
    if (polMatch && currentTable === 'filter' && !inIgnoredFamily) {
      const pol = polMatch[1].toUpperCase() as 'ACCEPT' | 'DROP';
      if (currentChain === 'input') config.defaultPolicies.input = pol;
      if (currentChain === 'forward') config.defaultPolicies.forward = pol;
    }

    // Подсчёт вложенности { }
    for (const ch of line) {
      if (ch === '{') braceDepth++;
      else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        if (braceDepth <= 1) {
          currentChain = '';
          currentRawChainName = '';
        }
        if (braceDepth === 0) {
          inIgnoredFamily = false;
        }
      }
    }

    // Пропускаем заголовки table/chain/type/policy и игнорируемые ip6-таблицы
    if (
      inIgnoredFamily ||
      !currentChain ||
      line.startsWith('table ') ||
      line.startsWith('chain ') ||
      line.startsWith('type ') ||
      /^policy\s+(accept|drop)\s*;?$/i.test(line) ||
      /^flags\s+/i.test(line) ||
      /^flush\s+/i.test(line) ||
      line === '{' ||
      line === '}'
    ) {
      continue;
    }

    // Парсинг строки правила с residual check
    const rule: Partial<FirewallRule> = {
      chain: currentChain,
      table: currentTable,
      disabled: false,
      nftFamily: currentFamily,
      nftTableName: currentTableName,
      nftChainName: currentRawChainName || currentChain,
    };
    const unsupported: Record<string, string> = {};
    let residual = line;

    const consume = (pattern: RegExp, onMatch: (m: RegExpMatchArray) => void): boolean => {
      const m = residual.match(pattern);
      if (!m) return false;
      onMatch(m);
      residual = residual.replace(m[0], ' ');
      return true;
    };

    consume(/comment\s+"([^"]*)"/i, (m) => {
      rule.comment = m[1];
    });

    consume(/\biif(?:name)?\s+(!=\s*)?"?([^\s";]+)"?/i, (m) => {
      if (m[2].startsWith('@')) {
        unsupported['nft-set'] = m[2];
        return;
      }
      const neg = m[1] ? '!' : '';
      rule.inInterface = `${neg}${m[2]}`;
      addUnique(config.interfaces, m[2]);
    });

    consume(/\boif(?:name)?\s+(!=\s*)?"?([^\s";]+)"?/i, (m) => {
      if (m[2].startsWith('@')) {
        unsupported['nft-set'] = m[2];
        return;
      }
      const neg = m[1] ? '!' : '';
      rule.outInterface = `${neg}${m[2]}`;
      addUnique(config.interfaces, m[2]);
    });

    consume(/\bct\s+state\s+(!=\s*)?(\{[^}]+\}|\S+)/i, (m) => {
      if (m[2].startsWith('@')) {
        unsupported['nft-set'] = m[2];
        return;
      }
      rule.connectionState = `${m[1] ? '!' : ''}${normalizeSetValue(m[2]).toLowerCase()}`;
    });

    consume(/\bip\s+saddr\s+(!=\s*)?(\{[^}]+\}|\S+)/i, (m) => {
      if (m[2].startsWith('@')) {
        unsupported['nft-set'] = m[2];
        return;
      }
      rule.srcAddress = `${m[1] ? '!' : ''}${normalizeSetValue(m[2])}`;
    });

    consume(/\bip\s+daddr\s+(!=\s*)?(\{[^}]+\}|\S+)/i, (m) => {
      if (m[2].startsWith('@')) {
        unsupported['nft-set'] = m[2];
        return;
      }
      rule.dstAddress = `${m[1] ? '!' : ''}${normalizeSetValue(m[2])}`;
    });

    consume(/\b(tcp|udp)\s+sport\s+(!=\s*)?(\{[^}]+\}|\S+)/i, (m) => {
      rule.protocol = m[1].toLowerCase();
      if (m[3].startsWith('@')) {
        unsupported['nft-set'] = m[3];
        return;
      }
      rule.srcPort = `${m[2] ? '!' : ''}${normalizeSetValue(m[3])}`;
    });

    const hasDport = consume(/\b(tcp|udp)\s+dport\s+(!=\s*)?(\{[^}]+\}|\S+)/i, (m) => {
      rule.protocol = m[1].toLowerCase();
      if (m[3].startsWith('@')) {
        unsupported['nft-set'] = m[3];
        return;
      }
      rule.dstPort = `${m[2] ? '!' : ''}${normalizeSetValue(m[3])}`;
    });

    if (!hasDport && !rule.protocol) {
      if (consume(/\bip\s+protocol\s+icmp\b/i, () => {})) {
        rule.protocol = 'icmp';
      } else if (consume(/\bmeta\s+l4proto\s+(tcp|udp|icmp)\b/i, (m) => {
        rule.protocol = m[1].toLowerCase();
      })) {
        // handled
      } else if (consume(/\bicmp\b/i, () => {})) {
        rule.protocol = 'icmp';
      }
    }

    // Действия
    if (/\bvmap\b/i.test(line)) {
      rule.action = 'jump';
      unsupported['nft-vmap'] = line;
      residual = '';
    } else if (
      consume(/\bdnat\s+to\s+([^\s:;]+)(?::(\d+))?/i, (m) => {
        rule.action = 'dst-nat';
        rule.toAddresses = m[1];
        if (m[2]) rule.toPorts = m[2];
      })
    ) {
      // handled
    } else if (
      consume(/\bsnat\s+to\s+([^\s:;]+)/i, (m) => {
        rule.action = 'src-nat';
        rule.toAddresses = m[1];
      })
    ) {
      // handled
    } else if (consume(/\bmasquerade\b/i, () => { rule.action = 'masquerade'; })) {
      // handled
    } else if (
      consume(/\bgoto\s+(\S+)/i, (m) => {
        rule.action = 'jump';
        rule.jumpTarget = m[1].replace(/;$/, '');
        unsupported['nft-goto'] = rule.jumpTarget;
      })
    ) {
      // handled
    } else if (
      consume(/\bjump\s+(\S+)/i, (m) => {
        rule.action = 'jump';
        rule.jumpTarget = m[1].replace(/;$/, '');
      })
    ) {
      // handled
    } else if (consume(/\breturn\b/i, () => { rule.action = 'return'; })) {
      // handled
    } else if (consume(/\baccept\b/i, () => { rule.action = 'accept'; })) {
      // handled
    } else if (consume(/\bdrop\b/i, () => { rule.action = 'drop'; })) {
      // handled
    } else if (consume(/\breject\b/i, () => { rule.action = 'reject'; })) {
      // handled
    } else if (consume(/\blog\b/i, () => { rule.action = 'log'; })) {
      // handled
    } else {
      const cleanedResidual = residual
        .replace(/\bcounter\b/gi, ' ')
        .replace(/;/g, ' ')
        .replace(/\s+/g, ' ')
        .trim();
      if (!cleanedResidual && Object.keys(unsupported).length === 0) {
        continue;
      }
      if (/\bnotrack\b/i.test(line)) {
        rule.action = 'notrack';
      } else if (/\bqueue\b/i.test(line)) {
        rule.action = 'queue';
      } else if (/\b(?:meta|ct)\s+mark\s+set\b/i.test(line)) {
        rule.action = 'mark';
      } else {
        rule.action = 'statement';
      }
      unsupported['nft-statement'] = cleanedResidual || line;
      residual = '';
    }

    // Убираем безвредные мета-токены из остатка
    residual = residual
      .replace(/\bcounter\b/gi, ' ')
      .replace(/;/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();

    if (residual.length > 0) {
      unsupported['nft-expr'] = residual;
    }

    const index = config.rules[currentTable].length + 1;
    config.rules[currentTable].push({
      id: `${currentTable}-${index}`,
      table: currentTable,
      index,
      chain: currentChain,
      action: rule.action!,
      disabled: false,
      comment: rule.comment,
      rawLine: line,
      srcAddress: rule.srcAddress,
      dstAddress: rule.dstAddress,
      protocol: rule.protocol,
      srcPort: rule.srcPort,
      dstPort: rule.dstPort,
      inInterface: rule.inInterface,
      outInterface: rule.outInterface,
      connectionState: rule.connectionState,
      toAddresses: rule.toAddresses,
      toPorts: rule.toPorts,
      jumpTarget: rule.jumpTarget,
      nftFamily: rule.nftFamily,
      nftTableName: rule.nftTableName,
      nftChainName: rule.nftChainName,
      unsupportedMatchers: Object.keys(unsupported).length > 0 ? unsupported : undefined,
    });
  }

  if (ignoredSections.length > 0) {
    config.ignoredSections = ignoredSections;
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
