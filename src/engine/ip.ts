/**
 * Чистые утилиты для работы с IPv4, CIDR, диапазонами и портами.
 * Без зависимостей от Node/браузера.
 */

export function parseIpv4(ip: string): number | null {
  const trimmed = ip.trim();
  const parts = trimmed.split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    result = ((result << 8) | n) >>> 0;
  }
  return result >>> 0;
}

export function intToIpv4(num: number): string {
  const u = num >>> 0;
  return [
    (u >>> 24) & 255,
    (u >>> 16) & 255,
    (u >>> 8) & 255,
    u & 255,
  ].join('.');
}

/**
 * Маска подсети для префикса 0..32.
 * Важно: при prefix === 0 возвращаем 0 (в JS сдвиг ~0 << 32 даёт ~0 << 0 = 0xFFFFFFFF!).
 */
export function cidrMask(prefix: number): number {
  if (prefix <= 0) return 0;
  if (prefix >= 32) return 0xffffffff >>> 0;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

export function parseCidr(spec: string): { network: number; prefix: number; mask: number } | null {
  const trimmed = spec.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx === -1) {
    const ip = parseIpv4(trimmed);
    if (ip === null) return null;
    return { network: ip, prefix: 32, mask: 0xffffffff >>> 0 };
  }
  const ipPart = trimmed.slice(0, slashIdx);
  const prefixPart = trimmed.slice(slashIdx + 1);
  if (!/^\d{1,2}$/.test(prefixPart)) return null;
  const prefix = Number(prefixPart);
  if (prefix < 0 || prefix > 32) return null;
  const ip = parseIpv4(ipPart);
  if (ip === null) return null;
  const mask = cidrMask(prefix);
  return { network: (ip & mask) >>> 0, prefix, mask };
}

export function ipToNetworkCidr(address: string): { ip: string; cidr: string } | null {
  const slashIdx = address.indexOf('/');
  if (slashIdx === -1) {
    const ip = parseIpv4(address);
    if (ip === null) return null;
    return { ip: intToIpv4(ip), cidr: `${intToIpv4(ip)}/32` };
  }
  const ipRaw = address.slice(0, slashIdx).trim();
  const ipNum = parseIpv4(ipRaw);
  const parsed = parseCidr(address);
  if (ipNum === null || !parsed) return null;
  return {
    ip: intToIpv4(ipNum),
    cidr: `${intToIpv4(parsed.network)}/${parsed.prefix}`,
  };
}

function matchSingleIpToken(ipNum: number, token: string): boolean {
  const t = token.trim();
  if (!t) return false;

  // Диапазон a.b.c.d-e.f.g.h
  const dashIdx = t.indexOf('-');
  if (dashIdx !== -1) {
    const start = parseIpv4(t.slice(0, dashIdx));
    const end = parseIpv4(t.slice(dashIdx + 1));
    if (start === null || end === null) return false;
    return ipNum >= Math.min(start, end) && ipNum <= Math.max(start, end);
  }

  // CIDR или одиночный IP
  const cidr = parseCidr(t);
  if (!cidr) return false;
  return ((ipNum & cidr.mask) >>> 0) === cidr.network;
}

/**
 * Проверка IP по спецификации MikroTik: поддержка `!`, списков через запятую, CIDR и диапазонов.
 */
export function matchIpSpec(ip: string, spec: string): boolean {
  const ipNum = parseIpv4(ip);
  if (ipNum === null) return false;
  let trimmed = spec.trim();
  if (!trimmed) return true;

  let negate = false;
  if (trimmed.startsWith('!')) {
    negate = true;
    trimmed = trimmed.slice(1).trim();
  }

  const tokens = trimmed.split(',').map((s) => s.trim()).filter(Boolean);
  const matched = tokens.some((tok) => matchSingleIpToken(ipNum, tok));
  return negate ? !matched : matched;
}

/**
 * Проверка порта по спецификации MikroTik: поддержка `!`, списков `80,443,8000-8080`.
 */
export function matchPortSpec(port: number, spec: string): boolean {
  let trimmed = spec.trim();
  if (!trimmed) return true;

  let negate = false;
  if (trimmed.startsWith('!')) {
    negate = true;
    trimmed = trimmed.slice(1).trim();
  }

  const tokens = trimmed.split(',').map((s) => s.trim()).filter(Boolean);
  let matched = false;
  for (const tok of tokens) {
    const dashIdx = tok.indexOf('-');
    if (dashIdx !== -1) {
      const start = Number(tok.slice(0, dashIdx));
      const end = Number(tok.slice(dashIdx + 1));
      if (!Number.isNaN(start) && !Number.isNaN(end) && port >= start && port <= end) {
        matched = true;
        break;
      }
    } else {
      const p = Number(tok);
      if (!Number.isNaN(p) && port === p) {
        matched = true;
        break;
      }
    }
  }
  return negate ? !matched : matched;
}

/**
 * Проверка, покрывает ли более раннее IP-условие более позднее (для поиска shadow rules).
 */
export function isIpSpecBroaderOrEqual(earlier?: string, later?: string): boolean {
  const e = earlier?.trim();
  const l = later?.trim();
  if (!e) return true;
  if (!l) return false;
  if (e === l) return true;
  if (e.startsWith('!') || l.startsWith('!') || e.includes(',') || l.includes(',') || e.includes('-') || l.includes('-')) {
    return false;
  }
  const eCidr = parseCidr(e);
  const lCidr = parseCidr(l);
  if (!eCidr || !lCidr) return false;
  if (eCidr.prefix > lCidr.prefix) return false;
  return ((lCidr.network & eCidr.mask) >>> 0) === eCidr.network;
}

/**
 * Возвращает валидный IP-хост внутри указанной подсети (удобно для авто-проб и пресетов).
 */
export function getSampleHostInCidr(cidr: string, excludeIp?: string): string {
  const parsed = parseCidr(cidr);
  if (!parsed) return '192.168.88.50';
  if (parsed.prefix === 32) return intToIpv4(parsed.network);
  const size = Math.pow(2, 32 - parsed.prefix);
  const preferredOffsets = size > 60 ? [50, 10, 2, 1] : [2, 3, 1];
  for (const offset of preferredOffsets) {
    if (offset < size - 1) {
      const candidate = intToIpv4((parsed.network + offset) >>> 0);
      if (candidate !== excludeIp) return candidate;
    }
  }
  const fallback = intToIpv4((parsed.network + 1) >>> 0);
  return fallback === excludeIp ? intToIpv4((parsed.network + 2) >>> 0) : fallback;
}
