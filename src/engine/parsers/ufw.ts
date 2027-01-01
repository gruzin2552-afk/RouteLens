import type { ParsedConfig } from '../types';

function addUnique(arr: string[], value?: string): void {
  if (!value) return;
  const clean = value.trim();
  if (!clean) return;
  if (!arr.includes(clean)) arr.push(clean);
}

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

  let hasIgnoredIpv6 = false;
  let hasIgnoredOut = false;
  const lines = text.replace(/\r\n/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (
      !line ||
      line.startsWith('#') ||
      line.startsWith('---') ||
      /^Status:/i.test(line) ||
      /^To\s+Action/i.test(line) ||
      /^Logging:/i.test(line)
    ) {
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
    if (/\(v6\)/i.test(line)) {
      hasIgnoredIpv6 = true;
      continue;
    }

    // Строка вида:
    //   [ 1] 22/tcp ALLOW IN Anywhere
    //   22/tcp on eth0 ALLOW IN 10.0.0.5 # comment
    //   OpenSSH ALLOW IN Anywhere
    //   22/tcp LIMIT IN Anywhere
    const statusMatch = line.match(
      /^(?:\[\s*\d+\]\s*)?(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)\s*(IN|OUT|FWD)?(?:\s+(.*))?$/i
    );
    if (statusMatch) {
      let toPart = statusMatch[1].trim();
      const actRaw = statusMatch[2].toUpperCase();
      const dir = (statusMatch[3] ?? 'IN').toUpperCase();
      let fromPart = (statusMatch[4] ?? '').trim();

      if (dir === 'OUT') {
        hasIgnoredOut = true;
        continue;
      }
      const chain = dir === 'FWD' ? 'forward' : 'input';
      const action =
        actRaw === 'ALLOW' || actRaw === 'LIMIT'
          ? 'accept'
          : actRaw === 'REJECT'
          ? 'reject'
          : 'drop';

      const unsupported: Record<string, string> = {};
      if (actRaw === 'LIMIT') {
        unsupported['ufw-limit'] = 'LIMIT';
      }

      const commentMatch = fromPart.match(/#\s*(.+)$/);
      const comment = commentMatch ? commentMatch[1].trim() : undefined;
      fromPart = fromPart.replace(/#.*$/, '').trim();

      let inInterface: string | undefined;
      const toOnMatch = toPart.match(/\bon\s+(\S+)/i);
      if (toOnMatch) {
        inInterface = toOnMatch[1];
        addUnique(config.interfaces, inInterface);
        toPart = toPart.replace(toOnMatch[0], '').trim();
      }
      const fromOnMatch = fromPart.match(/\bon\s+(\S+)/i);
      if (fromOnMatch) {
        if (!inInterface) inInterface = fromOnMatch[1];
        addUnique(config.interfaces, fromOnMatch[1]);
        fromPart = fromPart.replace(fromOnMatch[0], '').trim();
      }

      let dstPort: string | undefined;
      let protocol: string | undefined;
      const portProto = toPart.match(/^([\d,:-]+)(?:\/(tcp|udp))?$/i);
      if (portProto) {
        dstPort = portProto[1].replace(/:/g, '-');
        protocol = portProto[2]?.toLowerCase() ?? 'tcp';
      } else if (/^anywhere$/i.test(toPart)) {
        // any port
      } else if (toPart) {
        unsupported['ufw-app'] = toPart;
      }

      let srcAddress: string | undefined;
      if (fromPart && !/^anywhere$/i.test(fromPart)) {
        if (/^\d+\.\d+\.\d+\.\d+(?:\/\d{1,2})?$/.test(fromPart)) {
          srcAddress = fromPart;
        } else {
          unsupported['ufw-from'] = fromPart;
        }
      }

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
        inInterface,
        unsupportedMatchers: Object.keys(unsupported).length > 0 ? unsupported : undefined,
      });
      continue;
    }

    // Команда вида: ufw [insert N] (allow|deny|reject|limit) ...
    const cmdMatch = line.match(
      /^(?:sudo\s+)?ufw\s+(?:insert\s+\d+\s+)?(allow|deny|reject|limit)\s+(.+)$/i
    );
    if (cmdMatch) {
      const actRaw = cmdMatch[1].toLowerCase();
      const rest = cmdMatch[2].trim();
      const action =
        actRaw === 'allow' || actRaw === 'limit'
          ? 'accept'
          : actRaw === 'reject'
          ? 'reject'
          : 'drop';
      const unsupported: Record<string, string> = {};
      if (actRaw === 'limit') unsupported['ufw-limit'] = 'LIMIT';

      let work = rest;
      let inInterface: string | undefined;
      const onMatch = work.match(/\bon\s+(\S+)/i);
      if (onMatch) {
        inInterface = onMatch[1];
        addUnique(config.interfaces, inInterface);
        work = work.replace(onMatch[0], ' ');
      }
      work = work.replace(/^\s*in\b/i, ' ').trim();

      let srcAddress: string | undefined;
      let dstPort: string | undefined;
      let protocol: string | undefined;

      const fromToMatch = work.match(
        /^from\s+(\S+)(?:\s+to\s+any)?(?:\s+port\s+([\d,:-]+))?(?:\s+proto\s+(tcp|udp))?\s*$/i
      );
      if (fromToMatch) {
        if (!/^any$/i.test(fromToMatch[1])) {
          if (/^\d+\.\d+\.\d+\.\d+(?:\/\d{1,2})?$/.test(fromToMatch[1])) {
            srcAddress = fromToMatch[1];
          } else {
            unsupported['ufw-from'] = fromToMatch[1];
          }
        }
        if (fromToMatch[2]) dstPort = fromToMatch[2].replace(/:/g, '-');
        if (fromToMatch[3]) protocol = fromToMatch[3].toLowerCase();
      } else {
        const portProto = work.match(/^([\d,:-]+)(?:\/(tcp|udp))?$/i);
        if (portProto) {
          dstPort = portProto[1].replace(/:/g, '-');
          protocol = portProto[2]?.toLowerCase() ?? 'tcp';
        } else {
          unsupported['ufw-expr'] = work;
        }
      }

      const index = config.rules.filter.length + 1;
      config.rules.filter.push({
        id: `filter-${index}`,
        table: 'filter',
        index,
        chain: 'input',
        action,
        disabled: false,
        rawLine: line,
        dstPort,
        protocol,
        srcAddress,
        inInterface,
        unsupportedMatchers: Object.keys(unsupported).length > 0 ? unsupported : undefined,
      });
    }
  }

  const ignoredSections: string[] = [];
  if (hasIgnoredOut) ignoredSections.push('UFW OUT rules');
  if (hasIgnoredIpv6) ignoredSections.push('UFW IPv6 (v6) rules');
  if (ignoredSections.length > 0) {
    config.ignoredSections = ignoredSections;
  }

  return config;
}
