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

export function anonymizeConfig(
  text: string,
  options?: { maskPrivate?: boolean }
): { text: string; mappings: Array<{ original: string; masked: string }> } {
  const maskPrivate = options?.maskPrivate ?? false;
  const map = new Map<string, string>();
  let publicCounter = 11;
  let privateCounter = 10;

  const replaced = text.replace(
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

  const mappings = Array.from(map.entries()).map(([original, masked]) => ({
    original,
    masked,
  }));

  return { text: replaced, mappings };
}
