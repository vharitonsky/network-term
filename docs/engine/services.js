// Служби на вузлах: хто слухає порт, стандартні назви портів, перелік для nmap.

import { parseIPv4 } from './ip.js';

// Назви добре відомих портів (як у /etc/services і nmap).
export const PORT_NAMES = {
  20: 'ftp-data', 21: 'ftp', 22: 'ssh', 23: 'telnet', 25: 'smtp', 53: 'domain', 67: 'dhcps', 68: 'dhcpc',
  69: 'tftp', 80: 'http', 110: 'pop3', 111: 'rpcbind', 123: 'ntp', 135: 'msrpc', 139: 'netbios-ssn',
  143: 'imap', 161: 'snmp', 389: 'ldap', 443: 'https', 445: 'microsoft-ds', 465: 'smtps', 514: 'syslog',
  587: 'submission', 631: 'ipp', 993: 'imaps', 995: 'pop3s', 1433: 'ms-sql-s', 1723: 'pptp', 3306: 'mysql',
  3389: 'ms-wbt-server', 5432: 'postgresql', 5900: 'vnc', 6379: 'redis', 8080: 'http-proxy', 8443: 'https-alt',
  9100: 'jetdirect', 27017: 'mongod',
};

// Найпоширеніші порти: ними nmap перевіряє «типові» порти без -p.
export const TOP_PORTS = [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080];
export const DEFAULT_SCAN_SIZE = 1000; // скільки портів «перевіряє» nmap без -p

export const SSH_SERVICE = { port: 22, proto: 'tcp', name: 'ssh', banner: 'OpenSSH_8.9p1' };
export const INTERNET_SERVICES = [
  { port: 80, proto: 'tcp', name: 'http', banner: 'nginx' },
  { port: 443, proto: 'tcp', name: 'https', banner: 'nginx' },
];

export function portName(port, proto = 'tcp') {
  if (proto === 'udp' && port === 53) return 'domain';
  return PORT_NAMES[port] ?? 'unknown';
}

// Служба вузла, що слухає порт на адресі ip (null, якщо порт закритий).
export function listening(net, nodeId, ip, port, proto = 'tcp') {
  const n = net.node(nodeId);
  const list = n.kind === 'cloud' && net.isForeign(nodeId, ip) ? n.internetServices : n.services;
  for (const s of list) {
    if (s.port !== port || (s.proto ?? 'tcp') !== proto) continue;
    const l = s.listen ?? '0.0.0.0';
    if (l === '0.0.0.0' || l === '*') return s;
    if (parseIPv4(l) === ip) return s;
    if (l.startsWith('127.') && (ip >>> 24) === 127) return s;
  }
  return null;
}

// Усі порти сценарію, що десь фігурують: служби і правила фільтрації.
export function interestingPorts(net) {
  const set = new Set(TOP_PORTS);
  for (const n of Object.values(net.nodes)) {
    for (const s of n.services) set.add(s.port);
    for (const s of n.internetServices ?? []) set.add(s.port);
  }
  for (const f of Object.values(net.filters)) {
    for (const r of f.rules) {
      for (const p of [].concat(r.dst_port ?? [])) {
        const m = /^(\d+)\s*-\s*(\d+)$/.exec(String(p));
        if (m && Number(m[2]) - Number(m[1]) < 2000) for (let x = Number(m[1]); x <= Number(m[2]); x++) set.add(x);
        else if (!m) set.add(Number(p));
      }
    }
  }
  return [...set].filter((p) => Number.isInteger(p) && p > 0 && p < 65536).sort((a, b) => a - b);
}
