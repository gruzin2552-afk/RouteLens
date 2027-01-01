/**
 * Детерминированный обезличиватель IPv4/IPv6-адресов и секретов в тексте конфига фаервола.
 * Публичные IP заменяются на документационные диапазоны RFC 5737 (198.51.100.x / 203.0.113.x)
 * и RFC 3849 (2001:db8::/32), чтобы конфиг оставался валидным и рабочим в симуляторе.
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
  options?: { maskPrivate?: boolean; maskSecrets?: boolean }
): { text: string; mappings: Array<{ original: string; masked: string }> } {
  const maskPrivate = options?.maskPrivate ?? false;
  const maskSecrets = options?.maskSecrets ?? true;
  const map = new Map<string, string>();
  const secretMappings: Array<{ original: string; masked: string }> = [];
  let publicCounter = 11;
  let privateCounter = 10;
  let publicV6Counter = 1;
  let privateV6Counter = 1;

  const maskIpv4Parts = (a: number, b: number, c: number, d: number, raw: string): string => {
    if (a > 255 || b > 255 || c > 255 || d > 255) return raw;
    if (isProtectedIp(a, b, c, d)) return raw;

    const priv = isPrivateIp(a, b);
    if (priv && !maskPrivate) return raw;

    const existing = map.get(raw);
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
    map.set(raw, masked);
    return masked;
  };

  let working = text;

  // 1. Секреты (пароли, PSK, приватные ключи, SSH-ключи)
  if (maskSecrets) {
    working = working.replace(
      /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
      () => {
        secretMappings.push({ original: '<redacted:private-key-block>', masked: '***REDACTED_PRIVATE_KEY***' });
        return '***REDACTED_PRIVATE_KEY***';
      }
    );

    working = working.replace(
      /\b(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+[A-Za-z0-9+/=]{20,}/g,
      (_match, algo: string) => {
        secretMappings.push({ original: `<redacted:${algo}>`, masked: '***REDACTED***' });
        return `${algo} ***REDACTED***`;
      }
    );

    working = working.replace(
      /\b(password|secret|preshared-key|private-key|passphrase|auth-password|enc-password|api-key|token)=("(?:[^"\\]|\\.)*"|[^\s]+)/gi,
      (match, key: string, value: string) => {
        const unquoted = value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value;
        if (!unquoted || unquoted.startsWith('***')) return match;
        secretMappings.push({ original: `<redacted:${key.toLowerCase()}>`, masked: '***REDACTED***' });
        return value.startsWith('"') ? `${key}="***REDACTED***"` : `${key}=***REDACTED***`;
      }
    );
  }

  // 2. IPv4-mapped IPv6 (::ffff:a.b.c.d / 0:0:0:0:0:ffff:a.b.c.d, с опциональным %zone)
  const replacedMapped = working.replace(
    /(?<![0-9a-f:])((?:0{1,4}:){5}ffff:|::ffff:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(%[A-Za-z0-9_.-]+)?(?![0-9a-f:.])/gi,
    (match, prefix: string, s1: string, s2: string, s3: string, s4: string, zone?: string) => {
      const a = Number(s1);
      const b = Number(s2);
      const c = Number(s3);
      const d = Number(s4);
      const v4 = `${s1}.${s2}.${s3}.${s4}`;
      const maskedV4 = maskIpv4Parts(a, b, c, d, v4);
      if (maskedV4 === v4) return match;
      return `${prefix}${maskedV4}${zone ?? ''}`;
    }
  );

  // 3. Обычный IPv4 (не трогаем уже обработанные ::ffff:...)
  const replacedV4 = replacedMapped.replace(
    /(?<![0-9a-f:.])\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/gi,
    (match, s1: string, s2: string, s3: string, s4: string) =>
      maskIpv4Parts(Number(s1), Number(s2), Number(s3), Number(s4), match)
  );

  // 4. IPv6 (с опциональным %zone)
  const replaced = replacedV4.replace(
    /(?<![0-9a-f:])((?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4})(%[A-Za-z0-9_.-]+)?(?![0-9a-f:.])/gi,
    (match, addrPart: string, zone?: string) => {
      const groups = parseIpv6(addrPart);
      if (!groups) return match;
      if (isProtectedIpv6(groups)) return match;

      const priv = isPrivateIpv6(groups);
      if (priv && !maskPrivate) return match;

      const existing = map.get(addrPart);
      if (existing) return `${existing}${zone ?? ''}`;

      let masked: string;
      if (priv) {
        masked = `fd00:db8:1::${privateV6Counter.toString(16)}`;
        privateV6Counter++;
      } else {
        masked = `2001:db8:1::${publicV6Counter.toString(16)}`;
        publicV6Counter++;
      }
      map.set(addrPart, masked);
      return `${masked}${zone ?? ''}`;
    }
  );

  const mappings = [
    ...Array.from(map.entries()).map(([original, masked]) => ({ original, masked })),
    ...secretMappings,
  ];

  return { text: replaced, mappings };
}
