import { describe, expect, it } from 'vitest';
import { DEMO_CONFIGS } from '../demos';
import { parseRouterOsConfig } from '../parser';

describe('parser', () => {
  it('парсит все 3 демо-конфига MikroTik без предупреждений', () => {
    for (const demo of DEMO_CONFIGS.filter((d) => d.format === 'mikrotik')) {
      const parsed = parseRouterOsConfig(demo.configText);
      expect(parsed.parseWarnings).toHaveLength(0);
      expect(parsed.interfaces).toContain('ether1');
      expect(parsed.interfaces).toContain('bridge');
      expect(parsed.rules.filter.length).toBeGreaterThan(0);
    }
  });

  it('корректно склеивает многострочные правила с \\ и кавычками', () => {
    const office = DEMO_CONFIGS.find((d) => d.id === 'office')!;
    const parsed = parseRouterOsConfig(office.configText);
    expect(parsed.interfaceLists['WAN']).toContain('ether1');
    expect(parsed.interfaceLists['LAN']).toContain('bridge');
    expect(parsed.addressLists['trusted_admins'].length).toBe(2);
    expect(parsed.rules.nat.length).toBe(3);
    expect(parsed.rules.filter.find((r) => r.disabled)).toBeDefined();
  });
});
