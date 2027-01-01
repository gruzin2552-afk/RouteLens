import type { Locale } from '../i18n';
import type { FirewallRule, FirewallTable, ParsedConfig } from './types';

function hasControlChars(value: string): boolean {
  return /[\r\n\0]/.test(value);
}

function isSafeShellToken(value: string): boolean {
  return /^[A-Za-z0-9_.:\/!,+@-]+$/.test(value);
}

function hasUnsafeShellComment(value: string): boolean {
  return /[\r\n\0$`\\]/.test(value);
}

function validateLinuxShellSafety(
  tokenFields: Array<[string, string | undefined]>,
  comment?: string,
  allowSingleQuotedComment = false
): string[] {
  const unsafe: string[] = [];
  for (const [name, value] of tokenFields) {
    if (value !== undefined && value !== '' && !isSafeShellToken(value)) {
      unsafe.push(`unsafe shell chars in ${name}`);
    }
  }
  if (comment !== undefined && comment !== '') {
    if (allowSingleQuotedComment ? hasControlChars(comment) : hasUnsafeShellComment(comment)) {
      unsafe.push('unsafe shell chars in comment');
    }
  }
  return unsafe;
}

function formatRouterOsValue(value: string): string {
  if (/[\s"\\$\[\]]/.test(value)) {
    const escaped = value
      .replace(/\\/g, '\\\\')
      .replace(/"/g, '\\"')
      .replace(/\$/g, '\\$');
    return `"${escaped}"`;
  }
  return value;
}

function formatMikrotikAdd(
  rule: FirewallRule,
  pos: number,
  isAtEnd: boolean,
  warnings: string[]
): string {
  const parts: string[] = [`/ip firewall ${rule.table} add`];

  if (rule.rawParams && Object.keys(rule.rawParams).length > 0) {
    for (const [k, v] of Object.entries(rule.rawParams)) {
      if (!/^[a-z0-9-]+$/i.test(k) || hasControlChars(v)) {
        return blockedCliLine('mikrotik', rule, [`unsafe chars in ${k}`], warnings);
      }
    }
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
    const mtFields: Array<[string, string | undefined]> = [
      ['chain', rule.chain],
      ['action', rule.action],
      ['inInterface', rule.inInterface],
      ['inInterfaceList', rule.inInterfaceList],
      ['outInterface', rule.outInterface],
      ['outInterfaceList', rule.outInterfaceList],
      ['protocol', rule.protocol],
      ['srcPort', rule.srcPort],
      ['dstPort', rule.dstPort],
      ['srcAddress', rule.srcAddress],
      ['dstAddress', rule.dstAddress],
      ['srcAddressList', rule.srcAddressList],
      ['dstAddressList', rule.dstAddressList],
      ['connectionState', rule.connectionState],
      ['connectionNatState', rule.connectionNatState],
      ['ipsecPolicy', rule.ipsecPolicy],
      ['dstAddressType', rule.dstAddressType],
      ['toAddresses', rule.toAddresses],
      ['toPorts', rule.toPorts],
      ['jumpTarget', rule.jumpTarget],
      ['comment', rule.comment],
    ];
    for (const [k, v] of mtFields) {
      if (v !== undefined && hasControlChars(v)) {
        return blockedCliLine('mikrotik', rule, [`unsafe chars in ${k}`], warnings);
      }
    }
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
        if (!/^[a-z0-9-]+$/i.test(k) || hasControlChars(v)) {
          return blockedCliLine('mikrotik', rule, [`unsafe chars in ${k}`], warnings);
        }
        parts.push(`${k}=${formatRouterOsValue(v)}`);
      }
    }
    if (rule.comment) parts.push(`comment=${formatRouterOsValue(rule.comment)}`);
  }

  if (!isAtEnd) parts.push(`place-before=${pos}`);
  return parts.join(' ');
}

function buildMikrotikSelector(
  rule: FirewallRule,
  allRulesInTable: FirewallRule[]
): { selector: string; ambiguous: boolean; byIndex: boolean } {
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
      const exactMatches = sameCommentInChain.filter(
        (r) =>
          r.action === rule.action &&
          (r.connectionState ?? '') === (rule.connectionState ?? '') &&
          (r.protocol ?? '') === (rule.protocol ?? '') &&
          (r.dstPort ?? '') === (rule.dstPort ?? '') &&
          (r.inInterfaceList ?? '') === (rule.inInterfaceList ?? '')
      );
      return { selector: `[find ${parts.join(' ')}]`, ambiguous: exactMatches.length > 1, byIndex: false };
    }
    return { selector: `[find ${parts.join(' ')}]`, ambiguous: false, byIndex: false };
  }
  return { selector: `${rule.index - 1}`, ambiguous: false, byIndex: true };
}

function collectUnsupportedCliFields(
  rule: FirewallRule,
  supportedKeys: Set<string>
): string[] {
  const candidates: Array<[string, unknown]> = [
    ['srcAddress', rule.srcAddress],
    ['dstAddress', rule.dstAddress],
    ['srcAddressList', rule.srcAddressList],
    ['dstAddressList', rule.dstAddressList],
    ['protocol', rule.protocol],
    ['srcPort', rule.srcPort],
    ['dstPort', rule.dstPort],
    ['inInterface', rule.inInterface],
    ['outInterface', rule.outInterface],
    ['inInterfaceList', rule.inInterfaceList],
    ['outInterfaceList', rule.outInterfaceList],
    ['connectionState', rule.connectionState],
    ['connectionNatState', rule.connectionNatState],
    ['ipsecPolicy', rule.ipsecPolicy],
    ['dstAddressType', rule.dstAddressType],
    ['toAddresses', rule.toAddresses],
    ['toPorts', rule.toPorts],
    ['jumpTarget', rule.jumpTarget],
  ];
  const missing: string[] = [];
  for (const [key, value] of candidates) {
    if (value !== undefined && value !== '' && !supportedKeys.has(key)) {
      missing.push(key);
    }
  }
  if (rule.unsupportedMatchers && Object.keys(rule.unsupportedMatchers).length > 0) {
    for (const k of Object.keys(rule.unsupportedMatchers)) {
      missing.push(k);
    }
  }
  return missing;
}

function blockedCliLine(
  fmt: string,
  rule: FirewallRule,
  missing: string[],
  warnings: string[]
): string {
  const msg = `BLOCKED (${fmt}): rule ${rule.table}/${rule.chain} has unsupported conditions (${missing.join(', ')}) — apply manually to avoid widening access`;
  warnings.push(msg);
  return `# ${msg}`;
}

function pushIptablesFlag(parts: string[], flag: string, value: string): void {
  const trimmed = value.trim();
  if (trimmed.startsWith('!')) {
    parts.push('!', flag, trimmed.slice(1).trim());
  } else {
    parts.push(flag, trimmed);
  }
}

function escapeDoubleQuoted(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function mapIptablesChain(rule: FirewallRule): string {
  const lower = rule.chain.toLowerCase();
  if (rule.table === 'nat') {
    if (lower === 'dstnat') return 'PREROUTING';
    if (lower === 'srcnat') return 'POSTROUTING';
    return rule.chain.toUpperCase();
  }
  if (rule.table === 'raw') {
    if (lower === 'prerouting') return 'PREROUTING';
    return rule.chain.toUpperCase();
  }
  if (lower === 'input') return 'INPUT';
  if (lower === 'forward') return 'FORWARD';
  if (lower === 'output') return 'OUTPUT';
  return rule.chain;
}

const IPTABLES_SUPPORTED = new Set([
  'srcAddress',
  'dstAddress',
  'protocol',
  'srcPort',
  'dstPort',
  'inInterface',
  'outInterface',
  'connectionState',
  'toAddresses',
  'toPorts',
  'jumpTarget',
]);

function formatIptablesAdd(
  rule: FirewallRule,
  posInChain: number,
  isAtEndOfChain: boolean,
  warnings: string[]
): string {
  const missing = collectUnsupportedCliFields(rule, IPTABLES_SUPPORTED);
  if (missing.length > 0) {
    return blockedCliLine('iptables', rule, missing, warnings);
  }
  const unsafe = validateLinuxShellSafety(
    [
      ['chain', rule.chain],
      ['inInterface', rule.inInterface],
      ['outInterface', rule.outInterface],
      ['protocol', rule.protocol],
      ['srcAddress', rule.srcAddress],
      ['dstAddress', rule.dstAddress],
      ['srcPort', rule.srcPort],
      ['dstPort', rule.dstPort],
      ['connectionState', rule.connectionState],
      ['toAddresses', rule.toAddresses],
      ['toPorts', rule.toPorts],
      ['jumpTarget', rule.jumpTarget],
    ],
    rule.comment
  );
  if (unsafe.length > 0) {
    return blockedCliLine('iptables', rule, unsafe, warnings);
  }
  if ((rule.srcPort || rule.dstPort) && !rule.protocol) {
    return blockedCliLine('iptables', rule, ['protocol (required for ports)'], warnings);
  }
  if (rule.srcAddress && /[,\s]/.test(rule.srcAddress)) {
    return blockedCliLine('iptables', rule, ['srcAddress (list)'], warnings);
  }
  if (rule.dstAddress && /[,\s]/.test(rule.dstAddress)) {
    return blockedCliLine('iptables', rule, ['dstAddress (list)'], warnings);
  }
  if (rule.srcAddress && /\d-\d/.test(rule.srcAddress)) {
    return blockedCliLine('iptables', rule, ['srcAddress (range)'], warnings);
  }
  if (rule.dstAddress && /\d-\d/.test(rule.dstAddress)) {
    return blockedCliLine('iptables', rule, ['dstAddress (range)'], warnings);
  }

  const tableFlag = rule.table !== 'filter' ? `-t ${rule.table} ` : '';
  const chain = mapIptablesChain(rule);
  const verb = isAtEndOfChain ? `-A ${chain}` : `-I ${chain} ${posInChain + 1}`;
  const parts = [`sudo iptables ${tableFlag}${verb}`];

  if (rule.inInterface) pushIptablesFlag(parts, '-i', rule.inInterface);
  if (rule.outInterface) pushIptablesFlag(parts, '-o', rule.outInterface);
  if (rule.protocol) pushIptablesFlag(parts, '-p', rule.protocol);
  if (rule.srcAddress) pushIptablesFlag(parts, '-s', rule.srcAddress);
  if (rule.dstAddress) pushIptablesFlag(parts, '-d', rule.dstAddress);

  if (rule.srcPort) {
    const val = rule.srcPort.replace(/-/g, ':');
    const neg = val.startsWith('!');
    const clean = neg ? val.slice(1).trim() : val;
    if (clean.includes(',')) {
      parts.push('-m', 'multiport');
      if (neg) parts.push('!');
      parts.push('--sports', clean);
    } else {
      if (neg) parts.push('!');
      parts.push('--sport', clean);
    }
  }

  if (rule.dstPort) {
    const val = rule.dstPort.replace(/-/g, ':');
    const neg = val.startsWith('!');
    const clean = neg ? val.slice(1).trim() : val;
    if (clean.includes(',')) {
      parts.push('-m', 'multiport');
      if (neg) parts.push('!');
      parts.push('--dports', clean);
    } else {
      if (neg) parts.push('!');
      parts.push('--dport', clean);
    }
  }

  if (rule.connectionState) {
    const val = rule.connectionState.trim();
    const neg = val.startsWith('!');
    const clean = (neg ? val.slice(1).trim() : val).toUpperCase();
    parts.push('-m', 'conntrack');
    if (neg) parts.push('!');
    parts.push('--ctstate', clean);
  }

  if (rule.comment) {
    parts.push('-m', 'comment', '--comment', `"${escapeDoubleQuoted(rule.comment)}"`);
  }

  const action = rule.action.toLowerCase();
  if (action === 'dst-nat') {
    if (!rule.toAddresses) {
      return blockedCliLine('iptables', rule, ['toAddresses (required for dst-nat)'], warnings);
    }
    parts.push(
      `-j DNAT --to-destination ${rule.toAddresses}${rule.toPorts ? `:${rule.toPorts}` : ''}`
    );
  } else if (action === 'src-nat') {
    if (!rule.toAddresses) {
      return blockedCliLine('iptables', rule, ['toAddresses (required for src-nat)'], warnings);
    }
    parts.push(
      `-j SNAT --to-source ${rule.toAddresses}${rule.toPorts ? `:${rule.toPorts}` : ''}`
    );
  } else if (action === 'masquerade') {
    parts.push('-j MASQUERADE');
  } else if (action === 'redirect') {
    parts.push('-j REDIRECT');
    if (rule.toPorts) parts.push('--to-ports', rule.toPorts);
  } else if (action === 'jump') {
    if (!rule.jumpTarget) {
      return blockedCliLine('iptables', rule, ['jumpTarget (required for jump)'], warnings);
    }
    parts.push('-j', rule.jumpTarget);
  } else if (
    action === 'accept' ||
    action === 'drop' ||
    action === 'reject' ||
    action === 'log' ||
    action === 'return'
  ) {
    parts.push(`-j ${action.toUpperCase()}`);
  } else {
    return blockedCliLine('iptables', rule, [`action=${rule.action}`], warnings);
  }

  return parts.join(' ');
}

function formatNftSet(raw: string): string {
  const trimmed = raw.trim();
  const neg = trimmed.startsWith('!');
  const clean = neg ? trimmed.slice(1).trim() : trimmed;
  const formatted = clean.includes(',')
    ? `{ ${clean.split(',').map((s) => s.trim()).filter(Boolean).join(', ')} }`
    : clean;
  return neg ? `!= ${formatted}` : formatted;
}

const NFTABLES_SUPPORTED = new Set([
  'srcAddress',
  'dstAddress',
  'protocol',
  'srcPort',
  'dstPort',
  'inInterface',
  'outInterface',
  'connectionState',
  'toAddresses',
  'toPorts',
  'jumpTarget',
]);

function formatNftablesAdd(
  rule: FirewallRule,
  posInChain: number,
  isAtEndOfChain: boolean,
  warnings: string[]
): string {
  const missing = collectUnsupportedCliFields(rule, NFTABLES_SUPPORTED);
  if (missing.length > 0) {
    return blockedCliLine('nftables', rule, missing, warnings);
  }

  const family = rule.nftFamily ?? (rule.table === 'nat' ? 'ip' : 'inet');
  const tableName =
    rule.nftTableName ??
    (rule.table === 'nat' ? 'nat' : rule.table === 'raw' ? 'raw' : 'filter');
  const chainName =
    rule.nftChainName ??
    (rule.chain === 'dstnat'
      ? 'prerouting'
      : rule.chain === 'srcnat'
      ? 'postrouting'
      : rule.chain);

  const unsafe = validateLinuxShellSafety(
    [
      ['nftFamily', family],
      ['nftTableName', tableName],
      ['nftChainName', chainName],
      ['inInterface', rule.inInterface],
      ['outInterface', rule.outInterface],
      ['protocol', rule.protocol],
      ['srcAddress', rule.srcAddress],
      ['dstAddress', rule.dstAddress],
      ['srcPort', rule.srcPort],
      ['dstPort', rule.dstPort],
      ['connectionState', rule.connectionState],
      ['toAddresses', rule.toAddresses],
      ['toPorts', rule.toPorts],
      ['jumpTarget', rule.jumpTarget],
    ],
    rule.comment
  );
  if (unsafe.length > 0) {
    return blockedCliLine('nftables', rule, unsafe, warnings);
  }

  const verb = !isAtEndOfChain && posInChain === 0 ? 'insert rule' : 'add rule';
  const parts = [`sudo nft ${verb} ${family} ${tableName} ${chainName}`];

  if (rule.inInterface) {
    const val = rule.inInterface.trim();
    const neg = val.startsWith('!');
    const clean = neg ? val.slice(1).trim() : val;
    parts.push(neg ? `iifname != "${clean}"` : `iifname "${clean}"`);
  }
  if (rule.outInterface) {
    const val = rule.outInterface.trim();
    const neg = val.startsWith('!');
    const clean = neg ? val.slice(1).trim() : val;
    parts.push(neg ? `oifname != "${clean}"` : `oifname "${clean}"`);
  }
  if (rule.connectionState) {
    parts.push(`ct state ${formatNftSet(rule.connectionState)}`);
  }
  if (rule.srcAddress) {
    parts.push(`ip saddr ${formatNftSet(rule.srcAddress)}`);
  }
  if (rule.dstAddress) {
    parts.push(`ip daddr ${formatNftSet(rule.dstAddress)}`);
  }

  if (rule.srcPort || rule.dstPort) {
    if (!rule.protocol) {
      return blockedCliLine('nftables', rule, ['protocol (required for ports)'], warnings);
    }
    const proto = rule.protocol.toLowerCase();
    if (rule.srcPort) parts.push(`${proto} sport ${formatNftSet(rule.srcPort)}`);
    if (rule.dstPort) parts.push(`${proto} dport ${formatNftSet(rule.dstPort)}`);
  } else if (rule.protocol) {
    const proto = rule.protocol.toLowerCase();
    if (proto === 'icmp') parts.push('ip protocol icmp');
    else parts.push(`meta l4proto ${formatNftSet(proto)}`);
  }

  const action = rule.action.toLowerCase();
  if (action === 'dst-nat') {
    if (!rule.toAddresses) {
      return blockedCliLine('nftables', rule, ['toAddresses (required for dst-nat)'], warnings);
    }
    parts.push(`dnat to ${rule.toAddresses}${rule.toPorts ? `:${rule.toPorts}` : ''}`);
  } else if (action === 'src-nat') {
    if (!rule.toAddresses) {
      return blockedCliLine('nftables', rule, ['toAddresses (required for src-nat)'], warnings);
    }
    parts.push(`snat to ${rule.toAddresses}`);
  } else if (action === 'masquerade') {
    parts.push('masquerade');
  } else if (action === 'jump') {
    if (!rule.jumpTarget) {
      return blockedCliLine('nftables', rule, ['jumpTarget (required for jump)'], warnings);
    }
    parts.push(`jump ${rule.jumpTarget}`);
  } else if (
    action === 'accept' ||
    action === 'drop' ||
    action === 'reject' ||
    action === 'log' ||
    action === 'return'
  ) {
    parts.push(action);
  } else {
    return blockedCliLine('nftables', rule, [`action=${rule.action}`], warnings);
  }

  if (rule.comment) {
    parts.push(`comment "${escapeDoubleQuoted(rule.comment)}"`);
  }

  if (!isAtEndOfChain && posInChain > 0) {
    const note = `nftables: rule should be inserted at position ${posInChain + 1} in ${family} ${tableName} ${chainName} — use 'sudo nft -a list chain ${family} ${tableName} ${chainName}' and replace <handle> with 'position <handle>'`;
    warnings.push(note);
    const handleParts = [...parts];
    handleParts[0] = `sudo nft add rule ${family} ${tableName} ${chainName} position <handle>`;
    return `# MANUAL (${note})\n# ${handleParts.join(' ')}`;
  }
  return parts.join(' ');
}

const UFW_SUPPORTED = new Set([
  'srcAddress',
  'dstAddress',
  'protocol',
  'dstPort',
  'inInterface',
]);

function formatUfwAdd(
  rule: FirewallRule,
  posInChain: number,
  isAtEndOfChain: boolean,
  warnings: string[]
): string {
  if (rule.table !== 'filter') {
    return blockedCliLine('ufw', rule, [`table=${rule.table}`], warnings);
  }
  const chain = rule.chain.toLowerCase();
  if (chain !== 'input' && chain !== 'forward') {
    return blockedCliLine('ufw', rule, [`chain=${rule.chain}`], warnings);
  }
  const missing = collectUnsupportedCliFields(rule, UFW_SUPPORTED);
  if (missing.length > 0) {
    return blockedCliLine('ufw', rule, missing, warnings);
  }
  const unsafe = validateLinuxShellSafety(
    [
      ['inInterface', rule.inInterface],
      ['protocol', rule.protocol],
      ['srcAddress', rule.srcAddress],
      ['dstAddress', rule.dstAddress],
      ['dstPort', rule.dstPort],
    ],
    rule.comment,
    true
  );
  if (unsafe.length > 0) {
    return blockedCliLine('ufw', rule, unsafe, warnings);
  }

  const negated = [
    rule.srcAddress && ['srcAddress (negation)', rule.srcAddress],
    rule.dstAddress && ['dstAddress (negation)', rule.dstAddress],
    rule.dstPort && ['dstPort (negation)', rule.dstPort],
    rule.inInterface && ['inInterface (negation)', rule.inInterface],
  ].filter((entry): entry is [string, string] => Boolean(entry && entry[1].trim().startsWith('!')));
  if (negated.length > 0) {
    return blockedCliLine('ufw', rule, negated.map(([k]) => k), warnings);
  }
  if (rule.srcAddress && rule.srcAddress.includes(',')) {
    return blockedCliLine('ufw', rule, ['srcAddress (list)'], warnings);
  }
  if (rule.dstAddress && rule.dstAddress.includes(',')) {
    return blockedCliLine('ufw', rule, ['dstAddress (list)'], warnings);
  }

  const actRaw = rule.action.toLowerCase();
  const action =
    actRaw === 'accept' ? 'allow' : actRaw === 'reject' ? 'reject' : actRaw === 'drop' ? 'deny' : '';
  if (!action) {
    return blockedCliLine('ufw', rule, [`action=${rule.action}`], warnings);
  }

  const parts: string[] = [isAtEndOfChain ? 'sudo ufw' : `sudo ufw insert ${posInChain + 1}`];
  if (chain === 'forward') parts.push('route');
  parts.push(action);
  if (rule.inInterface) {
    parts.push('in', 'on', rule.inInterface);
  } else if (chain === 'input') {
    parts.push('in');
  }

  if (rule.srcAddress || rule.dstAddress) {
    parts.push('from', rule.srcAddress ?? 'any', 'to', rule.dstAddress ?? 'any');
    if (rule.dstPort) {
      parts.push('port', rule.dstPort.replace(/-/g, ':'));
    }
    if (rule.protocol) {
      parts.push('proto', rule.protocol.toLowerCase());
    }
  } else if (rule.dstPort) {
    parts.push(`${rule.dstPort.replace(/-/g, ':')}/${rule.protocol?.toLowerCase() ?? 'tcp'}`);
  } else if (rule.protocol) {
    parts.push('proto', rule.protocol.toLowerCase());
  } else {
    parts.push('any');
  }

  if (rule.comment) {
    const escaped = rule.comment.replace(/'/g, "'\\''");
    parts.push(`comment '${escaped}'`);
  }

  return parts.join(' ');
}

export function generateSafePatch(
  baseline: ParsedConfig,
  modified: ParsedConfig,
  locale: Locale = 'ru'
): { commands: string; hasChanges: boolean; safetyTip: string; warnings: string[] } {
  const en = locale === 'en';
  const fmt = baseline.format;
  const lines: string[] = [];
  const warnings: string[] = [];

  for (const table of ['raw', 'nat', 'filter'] as FirewallTable[]) {
    const baseList = baseline.rules[table];
    const modList = modified.rules[table];
    const baseById = new Map(baseList.map((r) => [r.id, r]));
    const modById = new Map(modList.map((r) => [r.id, r]));

    // 1. Новые правила
    modList.forEach((rule, idx) => {
      if (!baseById.has(rule.id)) {
        if (fmt === 'mikrotik') {
          lines.push(formatMikrotikAdd(rule, idx, idx === modList.length - 1, warnings));
          return;
        }
        const sameChainMod = modList.filter(
          (r) =>
            r.chain === rule.chain &&
            !(fmt === 'ufw' && r.rawLine === 'Default conntrack: accept established,related')
        );
        const posInChain = sameChainMod.findIndex((r) => r.id === rule.id);
        const isAtEndOfChain = posInChain === sameChainMod.length - 1;
        if (fmt === 'iptables') lines.push(formatIptablesAdd(rule, posInChain, isAtEndOfChain, warnings));
        else if (fmt === 'nftables') lines.push(formatNftablesAdd(rule, posInChain, isAtEndOfChain, warnings));
        else lines.push(formatUfwAdd(rule, posInChain, isAtEndOfChain, warnings));
      }
    });

    // 2. Удалённые правила
    for (const rule of baseList) {
      if (modById.has(rule.id)) continue;
      if (fmt === 'mikrotik') {
        const { selector, ambiguous, byIndex } = buildMikrotikSelector(rule, baseList);
        if (hasControlChars(rule.comment ?? '') || ambiguous) {
          const msg = `BLOCKED (mikrotik): ambiguous selector for remove in ${table}/${rule.chain} (comment="${rule.comment ?? ''}") — verify with /ip firewall ${table} print and remove manually`;
          warnings.push(msg);
          lines.push(`# ${msg}`);
        } else if (byIndex) {
          const msg = `MANUAL (mikrotik): rule ${table}/${rule.chain} #${rule.index} has no comment — verify with /ip firewall ${table} print and remove by number`;
          warnings.push(msg);
          lines.push(`# ${msg}`);
        } else {
          lines.push(`/ip firewall ${table} remove ${selector}`);
        }
      } else if (fmt === 'iptables') {
        const raw = rule.rawLine.trim();
        const sameRawCount = baseList.filter((r) => r.rawLine.trim() === raw).length;
        const appendMatch = raw.match(/^(?:sudo\s+)?(?:iptables\s+)?(?:-t\s+\S+\s+)?-A\s+(.+)$/);
        if (appendMatch && sameRawCount === 1 && !/[\r\n\0$`\\;|&<>]/.test(appendMatch[1])) {
          const tblFlag = table !== 'filter' ? ` -t ${table}` : '';
          lines.push(`sudo iptables${tblFlag} -D ${appendMatch[1]}`);
        } else {
          const msg = `MANUAL (iptables): delete rule ${table}/${rule.chain} #${rule.index} — check 'sudo iptables${table !== 'filter' ? ` -t ${table}` : ''} -L --line-numbers' and run -D <chain> <num>`;
          warnings.push(msg);
          lines.push(`# ${msg}  # ${raw}`);
        }
      } else if (fmt === 'nftables') {
        const family = rule.nftFamily ?? 'inet';
        const tableName = rule.nftTableName ?? table;
        const chainName = rule.nftChainName ?? rule.chain;
        const msg = `MANUAL (nftables): run 'sudo nft -a list chain ${family} ${tableName} ${chainName}' and 'sudo nft delete rule ${family} ${tableName} ${chainName} handle <handle>'`;
        warnings.push(msg);
        lines.push(`# ${msg}  # ${rule.rawLine}`);
      } else {
        if (rule.rawLine === 'Default conntrack: accept established,related') continue;
        const msg = `MANUAL (ufw): run 'sudo ufw status numbered' and 'sudo ufw delete <num>'`;
        warnings.push(msg);
        lines.push(`# ${msg}  # ${rule.rawLine}`);
      }
    }

    // 3. Включение/выключение существующих правил
    for (const rule of modList) {
      const orig = baseById.get(rule.id);
      if (!orig || orig.disabled === rule.disabled) continue;
      if (fmt === 'mikrotik') {
        const { selector, ambiguous } = buildMikrotikSelector(rule, baseList);
        if (ambiguous) {
          const msg = `BLOCKED (mikrotik): ambiguous selector for set in ${table}/${rule.chain} (comment="${rule.comment ?? ''}") — verify with /ip firewall ${table} print`;
          warnings.push(msg);
          lines.push(`# ${msg}`);
        } else {
          lines.push(
            `/ip firewall ${table} set ${selector} disabled=${rule.disabled ? 'yes' : 'no'}`
          );
        }
      } else {
        const msg = `MANUAL (${fmt}): ${rule.disabled ? 'disable' : 'enable'} rule ${table}/${rule.chain} #${rule.index} (Linux firewalls have no disabled flag — edit/remove manually)`;
        warnings.push(msg);
        lines.push(
          en
            ? `# ${msg}: ${rule.rawLine}`
            : `# MANUAL (${fmt}): ${rule.disabled ? 'отключить' : 'включить'} правило ${table}/${rule.chain} #${rule.index} (в Linux нет флага disabled — отредактируй вручную): ${rule.rawLine}`
        );
      }
    }

    // 4. Изменение порядка существующих правил — сравниваем только оставшиеся правила (без удалённых)
    const baseExistingOrder = baseList.filter((r) => modById.has(r.id)).map((r) => r.id);
    const modExisting = modList.filter((r) => baseById.has(r.id));
    const modExistingOrder = modExisting.map((r) => r.id);
    if (baseExistingOrder.join(',') !== modExistingOrder.join(',')) {
      if (fmt === 'mikrotik') {
        lines.push(
          en
            ? `# Reorder rules in /ip firewall ${table} (verify indices with /ip firewall ${table} print first):`
            : `# Перестановка правил в /ip firewall ${table} (сначала проверь номера через /ip firewall ${table} print):`
        );
        const working = [...baseExistingOrder];
        for (let targetIdx = 0; targetIdx < modExistingOrder.length; targetIdx++) {
          const id = modExistingOrder[targetIdx];
          const curIdx = working.indexOf(id);
          if (curIdx !== targetIdx && curIdx !== -1) {
            const rule = baseById.get(id)!;
            const { selector, ambiguous } = buildMikrotikSelector(rule, baseList);
            if (ambiguous) {
              const msg = `BLOCKED (mikrotik): ambiguous selector for move in ${table}/${rule.chain} (comment="${rule.comment ?? ''}") — reorder manually`;
              warnings.push(msg);
              lines.push(`# ${msg}`);
            } else {
              lines.push(`/ip firewall ${table} move ${selector} destination=${targetIdx}`);
            }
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
    return { commands: '', hasChanges: false, safetyTip, warnings };
  }

  const header = `# ${safetyTip}\n`;
  return {
    commands: header + lines.join('\n'),
    hasChanges: true,
    safetyTip,
    warnings,
  };
}
