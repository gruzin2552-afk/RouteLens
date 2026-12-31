import { describe, expect, it } from 'vitest';
import { cidrMask, isIpSpecBroaderOrEqual, matchIpSpec, matchPortSpec, parseIpv4 } from '../ip';

describe('ip utils', () => {
  it('корректно парсит IPv4 и отклоняет невалидные значения', () => {
    expect(parseIpv4('192.168.88.1')).toBeTypeOf('number');
    expect(parseIpv4('256.0.0.1')).toBeNull();
    expect(parseIpv4('192.168.1')).toBeNull();
  });

  it('возвращает 0 для маски /0 (защита от сдвига на 32 в JS)', () => {
    expect(cidrMask(0)).toBe(0);
    expect(cidrMask(24)).toBe(0xffffff00);
    expect(cidrMask(32)).toBe(0xffffffff);
  });

  it('проверяет CIDR, диапазоны, списки и инверсии', () => {
    expect(matchIpSpec('192.168.88.50', '192.168.88.0/24')).toBe(true);
    expect(matchIpSpec('10.0.0.1', '192.168.88.0/24')).toBe(false);
    expect(matchIpSpec('10.0.0.1', '!192.168.88.0/24')).toBe(true);
    expect(matchIpSpec('192.168.88.5', '192.168.88.1-192.168.88.10')).toBe(true);
    expect(matchIpSpec('192.168.88.15', '192.168.88.1-192.168.88.10')).toBe(false);
    expect(matchIpSpec('10.0.0.5', '0.0.0.0/0')).toBe(true);
  });

  it('проверяет списки и диапазоны портов', () => {
    expect(matchPortSpec(443, '80,443,8000-8080')).toBe(true);
    expect(matchPortSpec(8050, '80,443,8000-8080')).toBe(true);
    expect(matchPortSpec(22, '80,443,8000-8080')).toBe(false);
    expect(matchPortSpec(22, '!80,443')).toBe(true);
  });

  it('сравнивает ширину IP-условий для shadow rules', () => {
    expect(isIpSpecBroaderOrEqual(undefined, '192.168.88.10')).toBe(true);
    expect(isIpSpecBroaderOrEqual('192.168.0.0/16', '192.168.88.0/24')).toBe(true);
    expect(isIpSpecBroaderOrEqual('192.168.88.0/24', '192.168.0.0/16')).toBe(false);
  });
});
