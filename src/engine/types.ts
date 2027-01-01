export type FirewallFormat = 'mikrotik' | 'iptables' | 'nftables' | 'ufw';

export type FirewallTable = 'raw' | 'nat' | 'filter';

export interface FirewallRule {
  id: string;
  table: FirewallTable;
  index: number; // 1-based внутри таблицы
  chain: string;
  action: string;
  disabled: boolean;
  comment?: string;
  rawLine: string;
  srcAddress?: string;
  dstAddress?: string;
  srcAddressList?: string;
  dstAddressList?: string;
  protocol?: string;
  srcPort?: string;
  dstPort?: string;
  inInterface?: string;
  outInterface?: string;
  inInterfaceList?: string;
  outInterfaceList?: string;
  connectionState?: string;
  connectionNatState?: string;
  ipsecPolicy?: string;
  dstAddressType?: string;
  toAddresses?: string;
  toPorts?: string;
  jumpTarget?: string;
  nftFamily?: string;
  nftTableName?: string;
  nftChainName?: string;
  unsupportedMatchers?: Record<string, string>;
  rawParams?: Record<string, string>;
}

export interface RouterAddress {
  address: string;
  ip: string;
  cidr: string;
  interface: string;
}

export interface AddressListEntry {
  list: string;
  address: string;
  disabled: boolean;
  comment?: string;
}

export interface RouterService {
  name: string;
  port: number;
  disabled: boolean;
  address?: string;
}

export interface ParsedConfig {
  format: FirewallFormat;
  defaultPolicies: {
    input: 'ACCEPT' | 'DROP';
    forward: 'ACCEPT' | 'DROP';
  };
  interfaces: string[];
  interfaceLists: Record<string, string[]>;
  routerAddresses: RouterAddress[];
  addressLists: Record<string, AddressListEntry[]>;
  macWinboxAllowedList?: string;
  ipServices?: Record<string, RouterService>;
  ignoredSections?: string[];
  rules: {
    raw: FirewallRule[];
    nat: FirewallRule[];
    filter: FirewallRule[];
  };
  parseWarnings: string[];
}

export interface TestPacket {
  srcIp: string;
  dstIp: string;
  protocol: 'tcp' | 'udp' | 'icmp';
  srcPort: number;
  dstPort: number;
  inInterface: string;
  connectionState: 'new' | 'established' | 'related' | 'invalid';
  ipsec?: 'none' | 'in' | 'out';
  forceRouteType?: 'input' | 'forward';
}

export interface RuleEvalStep {
  rule: FirewallRule;
  status: 'MATCH' | 'MATCH_PASSTHROUGH' | 'SKIP' | 'DISABLED' | 'UNSUPPORTED';
  reasons: string[];
  effect?: string;
}

export interface StageTrace {
  id: 'raw' | 'dstnat' | 'routing' | 'filter' | 'srcnat';
  title: string;
  chain?: string;
  summary: string;
  steps: RuleEvalStep[];
}

export interface SimulationResult {
  verdict: 'ACCEPT' | 'DROP' | 'REJECT' | 'UNKNOWN';
  provisionalVerdict?: 'ACCEPT' | 'DROP' | 'REJECT';
  routeType: 'input' | 'forward';
  decidingRule?: FirewallRule | 'IMPLICIT_DEFAULT_ACCEPT' | 'IMPLICIT_DEFAULT_DROP';
  originalPacket: TestPacket;
  finalPacket: TestPacket & { outInterface?: string };
  natApplied: {
    dstNat?: string;
    srcNat?: string;
  };
  stages: StageTrace[];
  unsupportedRulesEncountered?: FirewallRule[];
}

export interface AuditFinding {
  id: string;
  severity: 'critical' | 'warning' | 'info';
  title: string;
  description: string;
  recommendation: string;
  ruleIds?: string[];
  probePacket?: TestPacket;
}

export interface PreFlightProbe {
  id: string;
  label: string;
  expectedVerdict: 'ACCEPT' | 'DROP';
  probePacket: TestPacket;
}

export interface PreFlightProbeResult {
  id: string;
  label: string;
  expectedVerdict: 'ACCEPT' | 'DROP';
  beforeVerdict: 'ACCEPT' | 'DROP' | 'REJECT' | 'UNKNOWN';
  afterVerdict: 'ACCEPT' | 'DROP' | 'REJECT' | 'UNKNOWN';
  status: 'REGRESSION' | 'IMPROVEMENT' | 'UNCHANGED';
  details: string;
  probePacket: TestPacket;
}
