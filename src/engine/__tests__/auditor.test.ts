import { describe, expect, it } from 'vitest';
import { auditConfig } from '../auditor';
import { DEMO_CONFIGS } from '../demos';
import { parseRouterOsConfig } from '../parser';
import { runPreFlight } from '../preflight';

describe('auditor & preflight', () => {
  it('Defconf не имеет critical находок', () => {
    const defconf = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const findings = auditConfig(defconf);
    expect(findings.filter((f) => f.severity === 'critical')).toHaveLength(0);
  });

  it('Офис: находит Shadow Rule и disabled-правило', () => {
    const office = parseRouterOsConfig(DEMO_CONFIGS[1].configText);
    const findings = auditConfig(office);
    expect(findings.some((f) => f.id.startsWith('shadow-'))).toBe(true);
    expect(findings.some((f) => f.id === 'disabled-rules')).toBe(true);
  });

  it('Дырявый роутер: находит открытые WinBox, SSH, DNS и отсутствие drop', () => {
    const leaky = parseRouterOsConfig(DEMO_CONFIGS[2].configText);
    const findings = auditConfig(leaky);
    expect(findings.some((f) => f.id === 'wan-open-tcp-8291')).toBe(true);
    expect(findings.some((f) => f.id === 'wan-open-tcp-22')).toBe(true);
    expect(findings.some((f) => f.id === 'wan-open-udp-53')).toBe(true);
    expect(findings.some((f) => f.id === 'no-drop-input')).toBe(true);
  });

  it('Pre-Flight ловит регрессию при добавлении drop input в начало', () => {
    const baseline = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const modified = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    modified.rules.filter.unshift({
      id: 'test-drop-all',
      table: 'filter',
      index: 0,
      chain: 'input',
      action: 'drop',
      disabled: false,
      comment: 'test drop all input',
      rawLine: 'add chain=input action=drop',
    });

    const results = runPreFlight(baseline, modified);
    const winboxLan = results.find((r) => r.id === 'lan-winbox')!;
    expect(winboxLan.status).toBe('REGRESSION');
    expect(winboxLan.beforeVerdict).toBe('ACCEPT');
    expect(winboxLan.afterVerdict).toBe('DROP');
    expect(winboxLan.details).toContain('MAC-WinBox');
  });

  it('Pre-Flight различает полный lockout (mac-winbox=none) и не считает unsupported-правило shadow-перекрытием', () => {
    const baseline = parseRouterOsConfig(DEMO_CONFIGS[0].configText);
    const modified = parseRouterOsConfig(
      DEMO_CONFIGS[0].configText.replace('allowed-interface-list=LAN', 'allowed-interface-list=none')
    );
    modified.rules.filter.unshift({
      id: 'test-drop-all-none',
      table: 'filter',
      index: 0,
      chain: 'input',
      action: 'drop',
      disabled: false,
      rawLine: 'add chain=input action=drop',
    });
    const results = runPreFlight(baseline, modified, 'en');
    const winboxLan = results.find((r) => r.id === 'lan-winbox')!;
    expect(winboxLan.status).toBe('REGRESSION');
    expect(winboxLan.details).toContain('FULL LOCKOUT');

    const withUnsupported = parseRouterOsConfig(`/interface list
add name=WAN
add name=LAN
/interface list member
add interface=ether1 list=WAN
add interface=bridge list=LAN
/ip address
add address=198.51.100.10/24 interface=ether1
add address=192.168.88.1/24 interface=bridge
/ip firewall filter
add action=accept chain=forward tcp-flags=syn protocol=tcp
add action=drop chain=forward protocol=tcp`);
    const findings = auditConfig(withUnsupported, 'en');
    expect(findings.some((f) => f.id === 'unsupported-matchers')).toBe(true);
    expect(findings.some((f) => f.id.startsWith('shadow-'))).toBe(false);
  });
});
