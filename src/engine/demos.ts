import type { FirewallFormat, TestPacket } from './types';

export interface DemoPreset {
  id: string;
  label: string;
  labelEn: string;
  packet: TestPacket;
}

export interface DemoConfig {
  id: string;
  name: string;
  nameEn: string;
  format: FirewallFormat;
  badge: string;
  badgeEn: string;
  badgeColor: 'emerald' | 'amber' | 'rose';
  description: string;
  descriptionEn: string;
  configText: string;
  presets: DemoPreset[];
}

export const DEMO_CONFIGS: DemoConfig[] = [
  {
    id: 'defconf',
    name: 'Defconf (эталон)',
    nameEn: 'Defconf (clean)',
    format: 'mikrotik',
    badge: 'Чистый',
    badgeEn: 'Clean',
    badgeColor: 'emerald',
    description: 'Каноничный заводской фаервол MikroTik: fasttrack, защита input/forward, masquerade.',
    descriptionEn: 'Canonical default MikroTik firewall: fasttrack, input/forward protection, masquerade.',
    configText: `/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=198.51.100.10/24 interface=ether1
add address=192.168.88.1/24 interface=bridge
/ip firewall filter
add action=accept chain=input comment="defconf: accept established,related,untracked" \\
    connection-state=established,related,untracked
add action=drop chain=input comment="defconf: drop invalid" connection-state=invalid
add action=accept chain=input comment="defconf: accept ICMP" protocol=icmp
add action=drop chain=input comment="defconf: drop all not coming from LAN" \\
    in-interface-list=!LAN
add action=accept chain=forward comment="defconf: accept in ipsec policy" \\
    ipsec-policy=in,ipsec
add action=accept chain=forward comment="defconf: accept out ipsec policy" \\
    ipsec-policy=out,ipsec
add action=fasttrack-connection chain=forward comment="defconf: fasttrack" \\
    connection-state=established,related
add action=accept chain=forward comment="defconf: accept established,related,untracked" \\
    connection-state=established,related,untracked
add action=drop chain=forward comment="defconf: drop invalid" connection-state=invalid
add action=drop chain=forward comment="defconf: drop all from WAN not DSTNATed" \\
    connection-nat-state=!dstnat connection-state=new in-interface-list=WAN
/ip firewall nat
add action=masquerade chain=srcnat comment="defconf: masquerade" out-interface-list=WAN
/tool mac-server mac-winbox
set allowed-interface-list=LAN`,
    presets: [
      {
        id: 'lan-winbox',
        label: 'LAN → WinBox',
        labelEn: 'LAN → WinBox',
        packet: {
          srcIp: '192.168.88.50',
          dstIp: '192.168.88.1',
          protocol: 'tcp',
          srcPort: 51234,
          dstPort: 8291,
          inInterface: 'bridge',
          connectionState: 'new',
        },
      },
      {
        id: 'wan-winbox',
        label: 'WAN → WinBox (атака)',
        labelEn: 'WAN → WinBox (attack)',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 55001,
          dstPort: 8291,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
      {
        id: 'lan-inet',
        label: 'LAN → 1.1.1.1:443',
        labelEn: 'LAN → 1.1.1.1:443',
        packet: {
          srcIp: '192.168.88.50',
          dstIp: '1.1.1.1',
          protocol: 'tcp',
          srcPort: 51500,
          dstPort: 443,
          inInterface: 'bridge',
          connectionState: 'new',
        },
      },
      {
        id: 'lan-est',
        label: 'FastTrack (established)',
        labelEn: 'FastTrack (established)',
        packet: {
          srcIp: '192.168.88.50',
          dstIp: '1.1.1.1',
          protocol: 'tcp',
          srcPort: 51500,
          dstPort: 443,
          inInterface: 'bridge',
          connectionState: 'established',
        },
      },
    ],
  },
  {
    id: 'office',
    name: 'Офис + DST-NAT',
    nameEn: 'Office + DST-NAT',
    format: 'mikrotik',
    badge: 'Есть баги',
    badgeEn: 'Has bugs',
    badgeColor: 'amber',
    description: 'Проброс HTTPS и RDP, address-list админов, одно перекрытое правило (Shadow Rule) и одно отключённое.',
    descriptionEn: 'HTTPS and RDP port forwards, admin address-list, one Shadow Rule, and one disabled rule.',
    configText: `/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=198.51.100.10/24 interface=ether1
add address=192.168.88.1/24 interface=bridge
/ip firewall address-list
add address=203.0.113.100/32 list=trusted_admins comment="Office Admin VPN"
add address=192.168.88.0/24 list=trusted_admins comment="Local LAN"
/ip firewall nat
add action=dst-nat chain=dstnat comment="Forward HTTPS to Web Server" \\
    dst-port=443 in-interface-list=WAN protocol=tcp to-addresses=192.168.88.10 to-ports=443
add action=dst-nat chain=dstnat comment="Forward RDP to Terminal" \\
    dst-port=3389 in-interface-list=WAN protocol=tcp to-addresses=192.168.88.20 to-ports=3389
add action=masquerade chain=srcnat comment="NAT out WAN" out-interface-list=WAN
/ip firewall filter
add action=accept chain=input comment="allow established,related" \\
    connection-state=established,related
add action=drop chain=input comment="drop invalid" connection-state=invalid
add action=accept chain=input comment="WinBox from trusted admins" \\
    dst-port=8291 protocol=tcp src-address-list=trusted_admins
add action=drop chain=input comment="drop all not from LAN" in-interface-list=!LAN
add action=accept chain=input comment="SSH from WAN (DEAD SHADOW RULE!)" \\
    dst-port=22 in-interface-list=!LAN protocol=tcp
add action=accept chain=forward comment="allow established,related" \\
    connection-state=established,related
add action=drop chain=forward comment="drop invalid" connection-state=invalid
add action=accept chain=forward comment="Allow DST-NAT traffic" \\
    connection-nat-state=dstnat
add action=accept chain=forward comment="Temp debug allow all" disabled=yes
add action=drop chain=forward comment="drop all from WAN not DSTNATed" \\
    connection-nat-state=!dstnat connection-state=new in-interface-list=WAN`,
    presets: [
      {
        id: 'wan-https-nat',
        label: 'WAN → 443 (DST-NAT)',
        labelEn: 'WAN → 443 (DST-NAT)',
        packet: {
          srcIp: '203.0.113.80',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 56000,
          dstPort: 443,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
      {
        id: 'wan-rdp-nat',
        label: 'WAN → 3389 (RDP NAT)',
        labelEn: 'WAN → 3389 (RDP NAT)',
        packet: {
          srcIp: '203.0.113.80',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 56001,
          dstPort: 3389,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
      {
        id: 'admin-winbox',
        label: 'Trusted Admin → WinBox',
        labelEn: 'Trusted Admin → WinBox',
        packet: {
          srcIp: '203.0.113.100',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 56002,
          dstPort: 8291,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
      {
        id: 'shadow-ssh',
        label: 'WAN → SSH (Shadow Rule)',
        labelEn: 'WAN → SSH (Shadow Rule)',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 56003,
          dstPort: 22,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
    ],
  },
  {
    id: 'leaky',
    name: 'Дырявый роутер',
    nameEn: 'Leaky router',
    format: 'mikrotik',
    badge: 'Опасно',
    badgeEn: 'Risky',
    badgeColor: 'rose',
    description: 'Типичные ошибки новичка: нет закрывающего drop в input, открыты WinBox, SSH и DNS наружу.',
    descriptionEn: 'Classic beginner mistakes: missing catch-all drop in input, WinBox/SSH/DNS exposed to WAN.',
    configText: `/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=198.51.100.10/24 interface=ether1
add address=192.168.88.1/24 interface=bridge
/ip firewall filter
add action=accept chain=input comment="allow established" connection-state=established,related
add action=accept chain=input comment="allow ping" protocol=icmp
add action=accept chain=forward comment="allow lan to inet" in-interface-list=LAN
/ip firewall nat
add action=masquerade chain=srcnat comment="masquerade" out-interface-list=WAN`,
    presets: [
      {
        id: 'wan-winbox-open',
        label: 'WAN → WinBox (дыра!)',
        labelEn: 'WAN → WinBox (exposed!)',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 55000,
          dstPort: 8291,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
      {
        id: 'wan-dns-open',
        label: 'WAN → DNS 53/udp (дыра!)',
        labelEn: 'WAN → DNS 53/udp (exposed!)',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'udp',
          srcPort: 55001,
          dstPort: 53,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
      {
        id: 'wan-ssh-open',
        label: 'WAN → SSH 22 (дыра!)',
        labelEn: 'WAN → SSH 22 (exposed!)',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 55002,
          dstPort: 22,
          inInterface: 'ether1',
          connectionState: 'new',
        },
      },
    ],
  },
  {
    id: 'iptables-vps',
    name: 'iptables VPS',
    nameEn: 'iptables VPS',
    format: 'iptables',
    badge: 'Redis дыра',
    badgeEn: 'Redis open',
    badgeColor: 'rose',
    description: 'Linux iptables-save с политикой :INPUT DROP, но случайно открытым Redis (6379) и Shadow Rule.',
    descriptionEn: 'Linux iptables-save with :INPUT DROP, accidentally exposed Redis (6379), and a Shadow Rule.',
    configText: `# ip eth0 198.51.100.10/24
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
-A INPUT -p tcp --dport 22 -j ACCEPT -m comment --comment "SSH"
-A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT -m comment --comment "HTTP/HTTPS"
-A INPUT -p tcp --dport 6379 -j ACCEPT -m comment --comment "OOPS: Redis open to world!"
-A INPUT -p tcp --dport 443 -j DROP -m comment --comment "Shadowed HTTPS drop"
COMMIT`,
    presets: [
      {
        id: 'ipt-redis',
        label: 'WAN → Redis 6379',
        labelEn: 'WAN → Redis 6379',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 54000,
          dstPort: 6379,
          inInterface: 'eth0',
          connectionState: 'new',
        },
      },
      {
        id: 'ipt-https',
        label: 'WAN → HTTPS 443',
        labelEn: 'WAN → HTTPS 443',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 54001,
          dstPort: 443,
          inInterface: 'eth0',
          connectionState: 'new',
        },
      },
      {
        id: 'ipt-mysql',
        label: 'WAN → MySQL 3306 (закрыт)',
        labelEn: 'WAN → MySQL 3306 (closed)',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 54002,
          dstPort: 3306,
          inInterface: 'eth0',
          connectionState: 'new',
        },
      },
    ],
  },
  {
    id: 'nftables-srv',
    name: 'nftables',
    nameEn: 'nftables',
    format: 'nftables',
    badge: 'Postgres дыра',
    badgeEn: 'Postgres open',
    badgeColor: 'rose',
    description: 'Linux nftables (table inet filter) с policy drop и открытым PostgreSQL (5432).',
    descriptionEn: 'Linux nftables (table inet filter) with policy drop and exposed PostgreSQL (5432).',
    configText: `table inet filter {
  chain input {
    type filter hook input priority 0; policy drop;
    iifname "lo" accept
    ct state established,related accept
    tcp dport { 22, 80, 443 } accept comment "SSH and Web"
    tcp dport 5432 accept comment "OOPS: PostgreSQL exposed"
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
}`,
    presets: [
      {
        id: 'nft-pg',
        label: 'WAN → Postgres 5432',
        labelEn: 'WAN → Postgres 5432',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 54100,
          dstPort: 5432,
          inInterface: 'eth0',
          connectionState: 'new',
        },
      },
      {
        id: 'nft-https',
        label: 'WAN → HTTPS 443',
        labelEn: 'WAN → HTTPS 443',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 54101,
          dstPort: 443,
          inInterface: 'eth0',
          connectionState: 'new',
        },
      },
    ],
  },
  {
    id: 'ufw-web',
    name: 'Ubuntu UFW',
    nameEn: 'Ubuntu UFW',
    format: 'ufw',
    badge: 'MySQL дыра',
    badgeEn: 'MySQL open',
    badgeColor: 'amber',
    description: 'Вывод `ufw status verbose`: политика deny (incoming), но открыт порт MySQL 3306 для Anywhere.',
    descriptionEn: 'Output of `ufw status verbose`: deny (incoming), but MySQL 3306 is open to Anywhere.',
    configText: `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere                   # SSH
80,443/tcp                 ALLOW IN    Anywhere                   # Nginx
3306/tcp                   ALLOW IN    Anywhere                   # MySQL (опасно!)`,
    presets: [
      {
        id: 'ufw-mysql',
        label: 'WAN → MySQL 3306',
        labelEn: 'WAN → MySQL 3306',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 54200,
          dstPort: 3306,
          inInterface: 'eth0',
          connectionState: 'new',
        },
      },
      {
        id: 'ufw-https',
        label: 'WAN → HTTPS 443',
        labelEn: 'WAN → HTTPS 443',
        packet: {
          srcIp: '203.0.113.55',
          dstIp: '198.51.100.10',
          protocol: 'tcp',
          srcPort: 54201,
          dstPort: 443,
          inInterface: 'eth0',
          connectionState: 'new',
        },
      },
    ],
  },
];
