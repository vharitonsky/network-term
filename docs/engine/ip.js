// Адреси IPv4 як беззнакові 32-бітні числа.

export function parseIPv4(s) {
  if (typeof s !== 'string') return null;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s.trim());
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}

export function fmtIPv4(n) {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.');
}

export function maskOf(len) {
  return len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
}

export function network(ip, len) {
  return (ip & maskOf(len)) >>> 0;
}

export function broadcast(ip, len) {
  return (network(ip, len) | (~maskOf(len) >>> 0)) >>> 0;
}

export function inPrefix(ip, net, len) {
  return network(ip, len) === net;
}

// "a.b.c.d/len" або "a.b.c.d" (тоді /32). Повертає {ip, len} або null.
export function parseCIDR(s) {
  if (typeof s !== 'string') return null;
  const parts = s.trim().split('/');
  if (parts.length > 2) return null;
  const ip = parseIPv4(parts[0]);
  if (ip === null) return null;
  if (parts.length === 1) return { ip, len: 32 };
  if (!/^\d{1,2}$/.test(parts[1])) return null;
  const len = Number(parts[1]);
  if (len > 32) return null;
  return { ip, len };
}

// Призначення маршруту: "default" або мережа з нульовою вузловою частиною.
// Повертає {net, len}, {error} або null, якщо це взагалі не префікс.
export function parseDst(s) {
  if (s === 'default' || s === '0/0' || s === '0.0.0.0/0') return { net: 0, len: 0 };
  const c = parseCIDR(s);
  if (!c) return null;
  if (network(c.ip, c.len) !== c.ip) return { error: 'host-bits', net: network(c.ip, c.len), len: c.len };
  return { net: c.ip, len: c.len };
}

export function fmtPrefix(net, len) {
  return len === 0 ? 'default' : `${fmtIPv4(net)}/${len}`;
}

// Детермінований 32-бітний хеш (FNV-1a) для MAC-адрес і псевдовипадковості.
export function fnv1a(str) {
  let h = 0x811c9dc5;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

// Приватні та службові діапазони, яких немає в інтернеті (RFC 1918, 6598, 3927).
const BOGONS = [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
  ['100.64.0.0', 10],
  ['169.254.0.0', 16],
  ['127.0.0.0', 8],
].map(([a, l]) => [parseIPv4(a), l]);

export function isPrivate(ip) {
  return BOGONS.some(([n, l]) => inPrefix(ip, n, l));
}
