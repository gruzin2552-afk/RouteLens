import type { ParsedConfig } from '../types';

export function parseUfwConfig(text: string): ParsedConfig {
  const config: ParsedConfig = {
    format: 'ufw',
    defaultPolicies: { input: 'DROP', forward: 'DROP' },
    interfaces: ['eth0', 'lo'],
    interfaceLists: { WAN: ['eth0'], LAN: ['lo'] },
    routerAddresses: [
      {
        address: '198.51.100.10/24',
        ip: '198.51.100.10',
        cidr: '198.51.100.0/24',
        interface: 'eth0',
      },
    ],
    addressLists: {},
    rules: { raw: [], nat: [], filter: [] },
    parseWarnings: [],
  };

  // Всегда разрешаем established,related как в стандартных цепочках UFW
  config.rules.filter.push({
    id: 'filter-1',
    table: 'filter',
    index: 1,
    chain: 'input',
    action: 'accept',
    disabled: false,
    comment: 'UFW default: established,related',
    rawLine: 'Default conntrack: accept established,related',
    connectionState: 'established,related',
  });

  const lines = text.replace(/\r\n/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('---') || /^Status:/i.test(line) || /^To\s+Action/i.test(line) || /^Logging:/i.test(line)) {
      continue;
    }

    // Default: deny (incoming), allow (outgoing), disabled (routed)
    if (/^Default:/i.test(line)) {
      const inc = line.match(/(allow|deny|reject)\s*\(incoming\)/i);
      if (inc) config.defaultPolicies.input = inc[1].toLowerCase() === 'allow' ? 'ACCEPT' : 'DROP';
      const fwd = line.match(/(allow|deny|reject|disabled)\s*\(routed\)/i);
      if (fwd) config.defaultPolicies.forward = fwd[1].toLowerCase() === 'allow' ? 'ACCEPT' : 'DROP';
      continue;
    }

    // Пропускаем IPv6-дубли в `ufw status`
    if (/\(v6\)/i.test(line)) continue;

    // Строка вида: [ 1] 22/tcp ALLOW IN Anywhere  или  80,443/tcp ALLOW IN 10.0.0.0/8
    const statusMatch = line.match(/^(?:\[\s*\d+\]\s*)?(\S+)\s+(ALLOW|DENY|REJECT)\s*(IN|OUT|FWD)?\s*(.*)$/i);
    if (statusMatch) {
      const toPart = statusMatch[1];
      const actRaw = statusMatch[2].toUpperCase();
      const dir = (statusMatch[3] ?? 'IN').toUpperCase();
      const fromPart = statusMatch[4].trim();

      if (dir === 'OUT') continue;
      const chain = dir === 'FWD' ? 'forward' : 'input';
      const action = actRaw === 'ALLOW' ? 'accept' : actRaw === 'REJECT' ? 'reject' : 'drop';

      let dstPort: string | undefined;
      let protocol: string | undefined;
      const portProto = toPart.match(/^([\d,:-]+)(?:\/(tcp|udp))?$/i);
      if (portProto) {
        dstPort = portProto[1].replace(/:/g, '-');
        protocol = portProto[2]?.toLowerCase() ?? 'tcp';
      } else if (/^anywhere$/i.test(toPart)) {
        // any port
      }

      const commentMatch = fromPart.match(/#\s*(.+)$/);
      const comment = commentMatch ? commentMatch[1].trim() : undefined;
      const fromClean = fromPart.replace(/#.*$/, '').trim();
      const srcAddress =
        fromClean && !/^anywhere$/i.test(fromClean) && /^\d+\.\d+\.\d+\.\d+/.test(fromClean)
          ? fromClean
          : undefined;

      const index = config.rules.filter.length + 1;
      config.rules.filter.push({
        id: `filter-${index}`,
        table: 'filter',
        index,
        chain,
        action,
        disabled: false,
        comment,
        rawLine: line,
        protocol,
        dstPort,
        srcAddress,
      });
      continue;
    }

    // Команда вида: ufw allow 22/tcp
    const cmdMatch = line.match(/^(?:sudo\s+)?ufw\s+(allow|deny|reject)\s+(\S+)/i);
    if (cmdMatch) {
      const action = cmdMatch[1].toLowerCase() === 'allow' ? 'accept' : cmdMatch[1].toLowerCase() === 'reject' ? 'reject' : 'drop';
      const portProto = cmdMatch[2].match(/^([\d,:-]+)(?:\/(tcp|udp))?$/i);
      const index = config.rules.filter.length + 1;
      config.rules.filter.push({
        id: `filter-${index}`,
        table: 'filter',
        index,
        chain: 'input',
        action,
        disabled: false,
        rawLine: line,
        dstPort: portProto ? portProto[1].replace(/:/g, '-') : undefined,
        protocol: portProto?.[2]?.toLowerCase() ?? (portProto ? 'tcp' : undefined),
      });
    }
  }

  return config;
}
