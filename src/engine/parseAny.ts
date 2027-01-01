import { parseRouterOsConfig } from './parser';
import { parseIptablesConfig } from './parsers/iptables';
import { parseNftablesConfig } from './parsers/nftables';
import { parseUfwConfig } from './parsers/ufw';
import type { FirewallFormat, ParsedConfig } from './types';

export function detectFirewallFormat(text: string): FirewallFormat {
  const sample = text.trim();
  if (
    /\/ip[\s/]+firewall/i.test(sample) ||
    /\/interface[\s/]+list/i.test(sample) ||
    /\bchain=(input|forward|dstnat|srcnat)\b/i.test(sample)
  ) {
    return 'mikrotik';
  }
  if (
    /^\s*(table\s+(inet|ip|ip6)\s+|flush\s+ruleset)/im.test(sample) ||
    /\btype\s+(filter|nat)\s+hook\s+/i.test(sample)
  ) {
    return 'nftables';
  }
  if (
    /^\s*(Status:\s*active|Default:\s*(allow|deny))/im.test(sample) ||
    /\b(ALLOW|DENY|REJECT)\s+(IN|OUT|FWD)\b/i.test(sample) ||
    /^\s*(?:sudo\s+)?ufw\s+(allow|deny|reject)/im.test(sample)
  ) {
    return 'ufw';
  }
  if (
    /^\s*\*(filter|nat|raw|mangle)/im.test(sample) ||
    /^\s*:(INPUT|FORWARD|OUTPUT)\s+(ACCEPT|DROP)/im.test(sample) ||
    /(?:^|\s)-(A|I)\s+(INPUT|FORWARD|PREROUTING|POSTROUTING)/im.test(sample)
  ) {
    return 'iptables';
  }
  return 'mikrotik';
}

export function parseFirewallConfig(
  text: string,
  formatHint: FirewallFormat | 'auto' = 'auto'
): ParsedConfig {
  const fmt = formatHint === 'auto' ? detectFirewallFormat(text) : formatHint;
  switch (fmt) {
    case 'iptables':
      return parseIptablesConfig(text);
    case 'nftables':
      return parseNftablesConfig(text);
    case 'ufw':
      return parseUfwConfig(text);
    case 'mikrotik':
    default:
      return parseRouterOsConfig(text);
  }
}

export const FORMAT_LABELS: Record<FirewallFormat, string> = {
  mikrotik: 'MikroTik',
  iptables: 'iptables',
  nftables: 'nftables',
  ufw: 'UFW',
};
