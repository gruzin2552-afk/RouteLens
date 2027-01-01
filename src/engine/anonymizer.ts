/**
 * Детерминированный обезличиватель IPv4-адресов в тексте конфига фаервола.
 * Публичные IP заменяются на документационные диапазоны RFC 5737 (198.51.100.x / 203.0.113.x),
 * чтобы конфиг оставался валидным и рабочим в симуляторе.
 */

function isPrivateIp(a: number, b: number): boolean {
  if (a === 10) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function isSubnetMask(a: number, b: number, c: number, d: number): boolean {
  const num = (((a << 24) | (b << 16) | (c << 8) | d) >>> 0);
  if (num === 0 || num === 0xffffffff) return true;
  // Смежные старшие единицы: инверсия + 1 является степенью двойки
  const inv = (~num) >>> 0;
  return (inv & (inv + 1)) === 0;
}

function isProtectedIp(a: number, b: number, c: number, d: number): boolean {
  if (isSubnetMask(a, b, c, d)) return true;
  if (a === 127) return true; // loopback
  if (a === 192 && b === 0 && c === 2) return true; // RFC 5737 TEST-NET-1
  if (a === 198 && b === 51 && c === 100) return true; // RFC 5737 TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // RFC 5737 TEST-NET-3
  return false;
}

function parseIpv6(raw: string): number[] | null {
  if (!raw.includes(':')) return null;
  // Не трогаем MAC-адреса (ровно 6 групп по 2 hex-цифры без "::")
  if (/^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$/i.test(raw)) return null;
  const halves = raw.split('::');
  if (halves.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null;
      out.push(parseInt(tok, 16));
    }
    return out;
  };

  const left = parseGroups(halves[0]);
  if (!left) return null;
  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseGroups(halves[1]);
  if (!right) return null;
  if (left.length + right.length >= 8) return null;
  const missing = 8 - left.length - right.length;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function isProtectedIpv6(g: number[]): boolean {
  if (g.every((v) => v === 0)) return true; // ::
  if (g.slice(0, 7).every((v) => v === 0) && g[7] === 1) return true; // ::1
  if ((g[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((g[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true; // RFC 3849 documentation
  return false;
}

function isPrivateIpv6(g: number[]): boolean {
  return (g[0] & 0xfe00) === 0xfc00; // fc00::/7 ULA
}

export function anonymizeConfig(
  text: string,
  options?: { maskPrivate?: boolean }
): { text: string; mappings: Array<{ original: string; masked: string }> } {
  const maskPrivate = options?.maskPrivate ?? false;
  const map = new Map<string, string>();
  let publicCounter = 11;
  let privateCounter = 10;
  let publicV6Counter = 1;
  let privateV6Counter = 1;

  const replacedV4 = text.replace(
    /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g,
    (match, s1, s2, s3, s4) => {
      const a = Number(s1);
      const b = Number(s2);
      const c = Number(s3);
      const d = Number(s4);
      if (a > 255 || b > 255 || c > 255 || d > 255) return match;
      if (isProtectedIp(a, b, c, d)) return match;

      const priv = isPrivateIp(a, b);
      if (priv && !maskPrivate) return match;

      const existing = map.get(match);
      if (existing) return existing;

      let masked: string;
      if (priv) {
        const oct3 = Math.floor(privateCounter / 250) % 250;
        const oct4 = (privateCounter % 250) + 1;
        masked = `10.250.${oct3}.${oct4}`;
        privateCounter++;
      } else {
        const net = publicCounter < 250 ? '198.51.100' : '203.0.113';
        const oct4 = ((publicCounter - 1) % 240) + 1;
        masked = `${net}.${oct4}`;
        publicCounter++;
      }
      map.set(match, masked);
      return masked;
    }
  );

  const replaced = replacedV4.replace(
    /(?<![0-9a-f:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])/gi,
    (match) => {
      const groups = parseIpv6(match);
      if (!groups) return match;
      if (isProtectedIpv6(groups)) return match;

      const priv = isPrivateIpv6(groups);
      if (priv && !maskPrivate) return match;

      const existing = map.get(match);
      if (existing) return existing;

      let masked: string;
      if (priv) {
        masked = `fd00:db8:1::${privateV6Counter.toString(16)}`;
        privateV6Counter++;
      } else {
        masked = `2001:db8:1::${publicV6Counter.toString(16)}`;
        publicV6Counter++;
      }
      map.set(match, masked);
      return masked;
    }
  );

  const mappings = Array.from(map.entries()).map(([original, masked]) => ({
    original,
    masked,
  }));

  return { text: replaced, mappings };
}
