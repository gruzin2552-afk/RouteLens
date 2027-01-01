import { ipToNetworkCidr } from './ip';
import type { FirewallRule, FirewallTable, ParsedConfig } from './types';

function splitLogicalLines(text: string): string[] {
  const rawLines = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  const merged: string[] = [];
  let buffer = '';

  for (const line of rawLines) {
    const trimmedRight = line.trimEnd();
    if (!buffer && (trimmedRight.trim() === '' || trimmedRight.trim().startsWith('#'))) {
      continue;
    }
    if (trimmedRight.endsWith('\\')) {
      buffer += trimmedRight.slice(0, -1).trimStart() + ' ';
    } else {
      buffer += trimmedRight.trimStart();
      if (buffer.trim() && !buffer.trim().startsWith('#')) {
        merged.push(buffer.trim());
      }
      buffer = '';
    }
  }
  if (buffer.trim() && !buffer.trim().startsWith('#')) {
    merged.push(buffer.trim());
  }
  return merged;
}

/**
 * Токенизирует `key=value` с поддержкой кавычек и экранирования `\"`.
 */
export function parseKeyValues(input: string): Record<string, string> {
  const out: Record<string, string> = {};
  let i = 0;
  const len = input.length;

  while (i < len) {
    while (i < len && /\s/.test(input[i])) i++;
    if (i >= len) break;

    // Ключ до '=' или пробела
    const keyStart = i;
    while (i < len && input[i] !== '=' && !/\s/.test(input[i])) i++;
    const key = input.slice(keyStart, i).trim();

    if (i >= len || input[i] !== '=') {
      // Флаг без значения (например, в редких командах)
      if (key) out[key] = 'yes';
      continue;
    }

    i++; // пропустить '='
    let value = '';

    if (i < len && input[i] === '"') {
      i++; // открывающая кавычка
      while (i < len && input[i] !== '"') {
        if (input[i] === '\\' && i + 1 < len) {
          i++;
          value += input[i];
        } else {
          value += input[i];
        }
        i++;
      }
      if (i < len && input[i] === '"') i++; // закрывающая кавычка
    } else {
      const valStart = i;
      while (i < len && !/\s/.test(input[i])) i++;
      value = input.slice(valStart, i);
    }

    if (key) {
      out[key] = value;
    }
  }

  return out;
}

function addUnique(arr: string[], value?: string): void {
  if (!value) return;
  const clean = value.startsWith('!') ? value.slice(1).trim() : value.trim();
  if (!clean || clean === 'all' || clean === 'none') return;
  if (!arr.includes(clean)) {
    arr.push(clean);
  }
}

const HANDLED_PARAMS = new Set([
  // Метаданные и действия
  'chain',
  'action',
  'disabled',
  'comment',
  'log',
  'log-prefix',
  'place-before',
  'dynamic',
  'invalid',
  'bytes',
  'packets',
  'to-addresses',
  'to-ports',
  'jump-target',
  'reject-with',
  'hw-offload',
  'passthrough',
  // Поддерживаемые матчеры
  'src-address',
  'dst-address',
  'src-address-list',
  'dst-address-list',
  'protocol',
  'src-port',
  'dst-port',
  'in-interface',
  'out-interface',
  'in-interface-list',
  'out-interface-list',
  'connection-state',
  'connection-nat-state',
  'ipsec-policy',
  'dst-address-type',
]);

export function buildRuleFromParams(
  table: FirewallTable,
  index: number,
  params: Record<string, string>,
  rawLine: string,
  customId?: string
): FirewallRule {
  const disabledVal = (params['disabled'] ?? '').toLowerCase();
  const disabled = disabledVal === 'yes' || disabledVal === 'true';

  const unsupported: Record<string, string> = {};
  for (const [k, v] of Object.entries(params)) {
    if (!HANDLED_PARAMS.has(k)) {
      unsupported[k] = v;
    }
  }

  return {
    id: customId ?? `${table}-${index}`,
    table,
    index,
    chain: params['chain'] ?? (table === 'raw' ? 'prerouting' : table === 'nat' ? 'srcnat' : 'forward'),
    action: params['action'] ?? 'accept',
    disabled,
    comment: params['comment'],
    rawLine,
    srcAddress: params['src-address'],
    dstAddress: params['dst-address'],
    srcAddressList: params['src-address-list'],
    dstAddressList: params['dst-address-list'],
    protocol: params['protocol']?.toLowerCase(),
    srcPort: params['src-port'],
    dstPort: params['dst-port'],
    inInterface: params['in-interface'],
    outInterface: params['out-interface'],
    inInterfaceList: params['in-interface-list'],
    outInterfaceList: params['out-interface-list'],
    connectionState: params['connection-state']?.toLowerCase(),
    connectionNatState: params['connection-nat-state']?.toLowerCase(),
    ipsecPolicy: params['ipsec-policy']?.toLowerCase(),
    dstAddressType: params['dst-address-type']?.toLowerCase(),
    toAddresses: params['to-addresses'],
    toPorts: params['to-ports'],
    jumpTarget: params['jump-target'],
    unsupportedMatchers: Object.keys(unsupported).length > 0 ? unsupported : undefined,
  };
}

const KNOWN_SECTIONS = [
  '/interface list member',
  '/interface list',
  '/ip address',
  '/ip firewall address-list',
  '/ip firewall raw',
  '/ip firewall nat',
  '/ip firewall filter',
  '/tool mac-server mac-winbox',
];

export function parseRouterOsConfig(text: string): ParsedConfig {
  const config: ParsedConfig = {
    format: 'mikrotik',
    defaultPolicies: { input: 'ACCEPT', forward: 'ACCEPT' },
    interfaces: [],
    interfaceLists: {},
    routerAddresses: [],
    addressLists: {},
    rules: {
      raw: [],
      nat: [],
      filter: [],
    },
    parseWarnings: [],
  };

  const lines = splitLogicalLines(text);
  let currentSection = '';

  for (const line of lines) {
    // Определение секции
    if (line.startsWith('/')) {
      const matchedSection = KNOWN_SECTIONS.find((s) => line === s || line.startsWith(s + ' '));
      if (!matchedSection) {
        currentSection = '';
        continue;
      }
      currentSection = matchedSection;
      const rest = line.slice(matchedSection.length).trim();
      if (matchedSection === '/tool mac-server mac-winbox' && rest.startsWith('set ')) {
        const params = parseKeyValues(rest.slice(4));
        if (params['allowed-interface-list']) {
          config.macWinboxAllowedList = params['allowed-interface-list'];
        }
        continue;
      }
      if (!rest.startsWith('add ')) {
        continue;
      }
      processAdd(matchedSection, rest.slice(4), line, config);
      continue;
    }

    if (currentSection === '/tool mac-server mac-winbox' && line.startsWith('set ')) {
      const params = parseKeyValues(line.slice(4));
      if (params['allowed-interface-list']) {
        config.macWinboxAllowedList = params['allowed-interface-list'];
      }
      continue;
    }

    if (currentSection && line.startsWith('add ')) {
      processAdd(currentSection, line.slice(4), line, config);
    }
  }

  // Сортируем интерфейсы для аккуратного отображения (ether1/WAN первыми или как добавлены)
  return config;
}

function processAdd(section: string, argsStr: string, rawLine: string, config: ParsedConfig): void {
  const params = parseKeyValues(argsStr);

  switch (section) {
    case '/interface list': {
      const name = params['name'];
      if (name && !config.interfaceLists[name]) {
        config.interfaceLists[name] = [];
      }
      break;
    }
    case '/interface list member': {
      const list = params['list'];
      const iface = params['interface'];
      if (list && iface) {
        if (!config.interfaceLists[list]) config.interfaceLists[list] = [];
        if (!config.interfaceLists[list].includes(iface)) {
          config.interfaceLists[list].push(iface);
        }
        addUnique(config.interfaces, iface);
      }
      break;
    }
    case '/ip address': {
      const address = params['address'];
      const iface = params['interface'];
      if (address && iface) {
        const parsed = ipToNetworkCidr(address);
        if (parsed) {
          config.routerAddresses.push({
            address,
            ip: parsed.ip,
            cidr: parsed.cidr,
            interface: iface,
          });
          addUnique(config.interfaces, iface);
        } else {
          config.parseWarnings.push(`Не удалось разобрать IP-адрес: ${address}`);
        }
      }
      break;
    }
    case '/ip firewall address-list': {
      const list = params['list'];
      const address = params['address'];
      if (list && address) {
        if (!config.addressLists[list]) config.addressLists[list] = [];
        config.addressLists[list].push({
          list,
          address,
          disabled: (params['disabled'] ?? '').toLowerCase() === 'yes',
          comment: params['comment'],
        });
      }
      break;
    }
    case '/ip firewall raw':
    case '/ip firewall nat':
    case '/ip firewall filter': {
      const table = section.split(' ').pop() as FirewallTable;
      const index = config.rules[table].length + 1;
      const rule = buildRuleFromParams(table, index, params, rawLine);
      config.rules[table].push(rule);
      addUnique(config.interfaces, rule.inInterface);
      addUnique(config.interfaces, rule.outInterface);
      break;
    }
  }
}
