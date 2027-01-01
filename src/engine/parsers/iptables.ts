import { ipToNetworkCidr } from '../ip';
import type { FirewallRule, FirewallTable, ParsedConfig } from '../types';

function addUnique(arr: string[], value?: string): void {
  if (!value) return;
  const clean = value.replace(/^!/, '').trim();
  if (!clean) return;
  if (!arr.includes(clean)) arr.push(clean);
}

function tokenizeArgs(line: string): string[] {
  const tokens: string[] = [];
  let i = 0;
  while (i < line.length) {
    while (i < line.length && /\s/.test(line[i])) i++;
    if (i >= line.length) break;
    if (line[i] === '"') {
      i++;
      let tok = '';
      while (i < line.length && line[i] !== '"') {
        if (line[i] === '\\' && i + 1 < line.length) {
          i++;
          tok += line[i];
        } else {
          tok += line[i];
        }
        i++;
      }
      if (i < line.length && line[i] === '"') i++;
      tokens.push(tok);
    } else {
      const start = i;
      while (i < line.length && !/\s/.test(line[i])) i++;
      tokens.push(line.slice(start, i));
    }
  }
  return tokens;
}

function mapChainName(chain: string, table: FirewallTable): string {
  const upper = chain.toUpperCase();
  if (table === 'filter') {
    if (upper === 'INPUT') return 'input';
    if (upper === 'FORWARD') return 'forward';
    if (upper === 'OUTPUT') return 'output';
  }
  if (table === 'nat') {
    if (upper === 'PREROUTING') return 'dstnat';
    if (upper === 'POSTROUTING') return 'srcnat';
  }
  if (table === 'raw') {
    if (upper === 'PREROUTING') return 'prerouting';
  }
  return chain.toLowerCase();
}

function mapAction(target: string): { action: string; jumpTarget?: string } {
  const upper = target.toUpperCase();
  if (upper === 'ACCEPT') return { action: 'accept' };
  if (upper === 'DROP') return { action: 'drop' };
  if (upper === 'REJECT') return { action: 'reject' };
  if (upper === 'DNAT') return { action: 'dst-nat' };
  if (upper === 'SNAT') return { action: 'src-nat' };
  if (upper === 'MASQUERADE') return { action: 'masquerade' };
  if (upper === 'LOG') return { action: 'log' };
  if (upper === 'RETURN') return { action: 'return' };
  if (upper === 'REDIRECT') return { action: 'redirect' };
  return { action: 'jump', jumpTarget: target.toLowerCase() };
}

export function parseIptablesConfig(text: string): ParsedConfig {
  const config: ParsedConfig = {
    format: 'iptables',
    defaultPolicies: { input: 'ACCEPT', forward: 'ACCEPT' },
    interfaces: [],
    interfaceLists: { WAN: [], LAN: [] },
    routerAddresses: [],
    addressLists: {},
    rules: { raw: [], nat: [], filter: [] },
    parseWarnings: [],
  };

  let currentTable: FirewallTable | null = 'filter';
  const ignoredSections: string[] = [];
  const addIgnored = (sec: string) => {
    const clean = sec.trim().toLowerCase();
    if (clean && !ignoredSections.includes(clean)) {
      ignoredSections.push(clean);
    }
  };
  const lines = text.replace(/\r\n/g, '\n').split('\n');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;

    // Опциональные мета-комментарии: # ip eth0 198.51.100.10/24
    if (line.startsWith('#')) {
      const m = line.match(/^#\s*ip\s+(\S+)\s+(\S+)/i);
      if (m) {
        const parsed = ipToNetworkCidr(m[2]);
        if (parsed) {
          config.routerAddresses.push({
            address: m[2],
            ip: parsed.ip,
            cidr: parsed.cidr,
            interface: m[1],
          });
          addUnique(config.interfaces, m[1]);
        }
      }
      continue;
    }

    if (line === '*raw') {
      currentTable = 'raw';
      continue;
    }
    if (line === '*nat') {
      currentTable = 'nat';
      continue;
    }
    if (line === '*filter') {
      currentTable = 'filter';
      continue;
    }
    if (line === 'COMMIT') {
      currentTable = null;
      continue;
    }
    if (line.startsWith('*')) {
      currentTable = null;
      addIgnored(line.split(/\s+/)[0]);
      continue;
    }

    // Политика цепочки: :INPUT DROP [0:0]
    if (line.startsWith(':')) {
      const m = line.match(/^:(\S+)\s+(ACCEPT|DROP)/i);
      if (m && currentTable === 'filter') {
        const ch = m[1].toUpperCase();
        const pol = m[2].toUpperCase() as 'ACCEPT' | 'DROP';
        if (ch === 'INPUT') config.defaultPolicies.input = pol;
        if (ch === 'FORWARD') config.defaultPolicies.forward = pol;
      }
      continue;
    }

    // Команда iptables -t nat -A PREROUTING ... или -A INPUT ...
    let ruleLine = line.replace(/^sudo\s+/, '');
    const isCliCmd = /^iptables\s+/i.test(ruleLine);
    if (!isCliCmd && currentTable === null) {
      continue;
    }
    let table: FirewallTable | null = isCliCmd ? 'filter' : currentTable;

    if (isCliCmd) {
      ruleLine = ruleLine.replace(/^iptables\s+/i, '').trim();
    }

    const tokens = tokenizeArgs(ruleLine);
    let chain = '';
    const rule: Partial<FirewallRule> = {};
    const unsupported: Record<string, string> = {};
    const SUPPORTED_MODULES = new Set(['conntrack', 'state', 'multiport', 'comment', 'tcp', 'udp', 'icmp']);
    let negateNext = false;

    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok === '!') {
        negateNext = true;
        continue;
      }
      const pref = negateNext ? '!' : '';
      negateNext = false;

      if (tok === '-t' && tokens[i + 1]) {
        const t = tokens[++i].toLowerCase();
        if (t === 'raw' || t === 'nat' || t === 'filter') {
          table = t;
        } else {
          table = null;
          addIgnored(`*${t}`);
        }
      } else if ((tok === '-A' || tok === '-I') && tokens[i + 1]) {
        chain = tokens[++i];
        // -I CHAIN <num>
        if (tok === '-I' && tokens[i + 1] && /^\d+$/.test(tokens[i + 1])) {
          i++;
        }
      } else if (tok === '-i' && tokens[i + 1]) {
        const val = tokens[++i];
        rule.inInterface = `${pref}${val}`;
        addUnique(config.interfaces, val);
      } else if (tok === '-o' && tokens[i + 1]) {
        const val = tokens[++i];
        rule.outInterface = `${pref}${val}`;
        addUnique(config.interfaces, val);
      } else if (tok === '-p' && tokens[i + 1]) {
        rule.protocol = `${pref}${tokens[++i].toLowerCase()}`;
      } else if (tok === '-s' && tokens[i + 1]) {
        rule.srcAddress = `${pref}${tokens[++i]}`;
      } else if (tok === '-d' && tokens[i + 1]) {
        rule.dstAddress = `${pref}${tokens[++i]}`;
      } else if ((tok === '--dport' || tok === '--dports') && tokens[i + 1]) {
        rule.dstPort = `${pref}${tokens[++i].replace(/:/g, '-')}`;
      } else if ((tok === '--sport' || tok === '--sports') && tokens[i + 1]) {
        rule.srcPort = `${pref}${tokens[++i].replace(/:/g, '-')}`;
      } else if ((tok === '--ctstate' || tok === '--state') && tokens[i + 1]) {
        rule.connectionState = `${pref}${tokens[++i].toLowerCase()}`;
      } else if (tok === '--comment' && tokens[i + 1]) {
        rule.comment = tokens[++i];
      } else if (tok === '--to-destination' && tokens[i + 1]) {
        const val = tokens[++i];
        const parts = val.split(':');
        rule.toAddresses = parts[0];
        if (parts[1]) rule.toPorts = parts[1];
      } else if (tok === '--to-source' && tokens[i + 1]) {
        rule.toAddresses = tokens[++i].split(':')[0];
      } else if (tok === '--to-ports' && tokens[i + 1]) {
        rule.toPorts = tokens[++i];
      } else if (tok === '--reject-with' && tokens[i + 1]) {
        i++; // безопасные метаданные действия REJECT
      } else if (tok === '-m' && tokens[i + 1]) {
        const mod = tokens[++i].toLowerCase();
        if (!SUPPORTED_MODULES.has(mod)) {
          unsupported[`-m:${mod}`] = 'yes';
        }
      } else if (tok === '-j' && tokens[i + 1]) {
        const mapped = mapAction(tokens[++i]);
        rule.action = mapped.action;
        if (mapped.jumpTarget) rule.jumpTarget = mapped.jumpTarget;
      } else if (tok.startsWith('-')) {
        if (tokens[i + 1] && !tokens[i + 1].startsWith('-') && tokens[i + 1] !== '!') {
          unsupported[tok] = tokens[++i];
        } else {
          unsupported[tok] = 'yes';
        }
      }
    }

    if (!table || !chain || !rule.action) continue;
    const index = config.rules[table].length + 1;
    config.rules[table].push({
      id: `${table}-${index}`,
      table,
      index,
      chain: mapChainName(chain, table),
      action: rule.action,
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
      unsupportedMatchers: Object.keys(unsupported).length > 0 ? unsupported : undefined,
    });
  }

  if (ignoredSections.length > 0) {
    config.ignoredSections = ignoredSections;
  }

  // Дефолтные интерфейсы и IP для работы симулятора из коробки
  if (config.interfaces.length === 0) {
    config.interfaces = ['eth0', 'lo'];
  }
  const primaryWan = config.interfaces.find((i) => i !== 'lo') ?? config.interfaces[0];
  if (config.routerAddresses.length === 0) {
    config.routerAddresses.push({
      address: '198.51.100.10/24',
      ip: '198.51.100.10',
      cidr: '198.51.100.0/24',
      interface: primaryWan,
    });
    if (config.interfaces.includes('lo')) {
      config.routerAddresses.push({
        address: '127.0.0.1/8',
        ip: '127.0.0.1',
        cidr: '127.0.0.0/8',
        interface: 'lo',
      });
    }
  }
  config.interfaceLists.WAN = [primaryWan];
  const lanCandidates = config.interfaces.filter((i) => i !== primaryWan && i !== 'lo');
  config.interfaceLists.LAN = lanCandidates.length > 0 ? lanCandidates : ['lo'];

  return config;
}
