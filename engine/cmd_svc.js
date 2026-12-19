// Служби й порти: nmap, ss, nc, curl.

import { parseIPv4, parseCIDR, network, broadcast, fmtIPv4 } from './ip.js';
import { probe, bulk } from './packet.js';
import { resolveName, reverseName, rng } from './cmd_net.js';
import { listening, portName, interestingPorts, DEFAULT_SCAN_SIZE } from './services.js';

const HINT = 'Підказка: ';
const MAX_HOSTS = 1024;

function pad2(x) {
  return String(x).padStart(2, '0');
}

function stamp(d) {
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}

// Список портів з -p: "22", "22,80", "1-1024", "-" (усі). Повертає {ports: Set|null(усі в межах), lo, hi, count}.
function parsePorts(spec) {
  if (spec === undefined) return null;
  if (spec === '-') return { ranges: [[1, 65535]] };
  const ranges = [];
  for (const part of String(spec).split(',')) {
    const m = /^(\d+)?-(\d+)?$/.exec(part);
    if (m) {
      const lo = Number(m[1] ?? 1);
      const hi = Number(m[2] ?? 65535);
      if (lo < 1 || hi > 65535 || lo > hi) return { error: part };
      ranges.push([lo, hi]);
    } else if (/^\d+$/.test(part) && Number(part) >= 1 && Number(part) <= 65535) ranges.push([Number(part), Number(part)]);
    else return { error: part };
  }
  return { ranges };
}

// Цілі nmap: адреса, ім'я, мережа /22 і менша, діапазон останнього октету (10.0.0.1-20).
function parseTargets(net, word) {
  const range = /^(\d+\.\d+\.\d+\.)(\d+)-(\d+)$/.exec(word);
  if (range) {
    const out = [];
    for (let k = Number(range[2]); k <= Number(range[3]) && k <= 255; k++) out.push(parseIPv4(range[1] + k));
    return out.every((x) => x !== null) ? { list: out } : { error: 'bad' };
  }
  if (word.includes('/')) {
    const c = parseCIDR(word);
    if (!c) return { error: 'bad' };
    if (c.len < 22) return { error: 'big' };
    const n = network(c.ip, c.len);
    const b = broadcast(c.ip, c.len);
    const out = [];
    for (let x = c.len >= 31 ? n : n + 1; x <= (c.len >= 31 ? b : b - 1); x++) out.push(x >>> 0);
    return { list: out };
  }
  const t = resolveName(net, word);
  return t ? { list: [t.ip], name: t.name } : { error: 'name' };
}

// Стан TCP-порту так, як його бачить сканер: open | closed | filtered.
function tcpState(sh, r, ip, port) {
  const res = probe(sh.net, r, sh.nodeId, { dst: ip, size: 60, proto: 'tcp', dport: port });
  if (res.kind === 'reply') return { state: res.tcp, rtt: res.rtt };
  return { state: 'filtered' };
}

// Чи вузол «живий»: у своїй мережі достатньо відповіді на ARP; далі ping або TCP 80/443.
function hostUp(sh, r, ip) {
  const net = sh.net;
  if (net.isLocal(sh.nodeId, ip)) return { up: true, rtt: 0.02, local: true };
  const route = net.lookup(sh.nodeId, ip);
  if (!route) return { up: false };
  if (route.via === null) {
    const peer = net.resolve(sh.nodeId, route.dev, ip);
    if (!peer) return { up: false };
    const res = probe(net, r, sh.nodeId, { dst: ip });
    return { up: true, rtt: res.rtt ?? 0.0003, mac: peer.mac };
  }
  const ping = probe(net, r, sh.nodeId, { dst: ip });
  if (ping.kind === 'reply') return { up: true, rtt: ping.rtt };
  for (const port of [443, 80]) {
    const t = tcpState(sh, r, ip, port);
    if (t.state !== 'filtered') return { up: true, rtt: t.rtt };
  }
  return { up: false };
}

function rememberPorts(sh, ip, rows) {
  const id = sh.net.ownerOf(ip);
  if (!id) return;
  const list = sh.ports.get(id) ?? [];
  for (const row of rows) {
    if (row.state !== 'open') continue;
    if (!list.some((x) => x.port === row.port && x.proto === 'tcp')) list.push({ port: row.port, proto: 'tcp', name: row.service });
  }
  list.sort((a, b) => a.port - b.port);
  sh.ports.set(id, list);
}

const REASON = { closed: 'reset', filtered: 'no-response' };

export function nmap(args) {
  const o = { sn: false, Pn: false, sV: false, n: false, p: undefined };
  const targets = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === '-sn') o.sn = true;
    else if (a === '-Pn') o.Pn = true;
    else if (a === '-sV' || a === '-A') o.sV = true;
    else if (a === '-n') o.n = true;
    else if (a === '-sT' || a === '-sS' || a === '-v' || a === '-T4' || a === '-F') continue;
    else if (a === '-p') o.p = args[++k];
    else if (a.startsWith('-p')) o.p = a.slice(2);
    else if (a.startsWith('-')) return { out: `nmap: unrecognized option '${a}'\n${HINT}підтримуються -sn, -Pn, -p, -sV, -n. Див. man nmap` };
    else targets.push(a);
  }
  if (!targets.length) return { out: `Nmap 7.94 ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\n${HINT}nmap 10.20.30.7 або nmap -sn 10.20.30.0/24` };
  if (o.p !== undefined && o.sn) return { out: 'nmap: -sn не можна поєднувати з -p\nQUITTING!' };
  const portSpec = parsePorts(o.p);
  if (portSpec?.error) return { out: `Error #487: Your port specifications are illegal.\n${HINT}приклади: -p 22, -p 22,80,443, -p 1-1024, -p-` };

  const net = this.net;
  const r = rng(this);
  const ips = [];
  for (const t of targets) {
    const res = parseTargets(net, t);
    if (res.error === 'name') return { out: `Failed to resolve "${t}".\nWARNING: No targets were specified, so 0 hosts scanned.` };
    if (res.error === 'big') return { out: `${HINT}у симуляторі можна сканувати мережу не більшу за /22 (1024 адреси).` };
    if (res.error) return { out: `Failed to resolve "${t}".` };
    ips.push(...res.list);
  }
  if (ips.length > MAX_HOSTS) return { out: `${HINT}забагато адрес за раз, найбільше ${MAX_HOSTS}.` };

  // Які порти перевіряти: «цікаві» (служби й правила сценарію + найпоширеніші) реально,
  // решту діапазону представляє один «звичайний» порт: стан у них однаковий.
  const interesting = interestingPorts(net);
  let scanList;
  let total;
  if (!portSpec) {
    scanList = interesting;
    total = Math.max(DEFAULT_SCAN_SIZE, interesting.length);
  } else {
    const inR = (p) => portSpec.ranges.some(([lo, hi]) => p >= lo && p <= hi);
    total = portSpec.ranges.reduce((a, [lo, hi]) => a + hi - lo + 1, 0);
    scanList = total <= 200 ? portSpec.ranges.flatMap(([lo, hi]) => Array.from({ length: hi - lo + 1 }, (_, i) => lo + i)) : interesting.filter(inR);
  }
  const filler = (() => {
    for (const p of [65000, 64999, 50123, 1]) if (!interesting.includes(p)) return p;
    return 65001;
  })();

  const out = [`Starting Nmap 7.94 ( https://nmap.org ) at ${stamp(this.clock())}`];
  let up = 0;
  let seconds = 0.05;
  for (const ip of ips) {
    const h = o.Pn ? { up: true, rtt: null } : hostUp(this, r, ip);
    seconds += h.up ? 0.02 : ips.length > 1 ? 0.01 : 2;
    if (!h.up) continue;
    up++;
    this.seen.add(ip);
    const rn = o.n ? null : reverseName(net, ip);
    out.push(`Nmap scan report for ${rn ? `${rn} (${fmtIPv4(ip)})` : fmtIPv4(ip)}`);
    if (h.rtt != null) out.push(`Host is up (${(h.rtt / 1000).toFixed(h.rtt < 1 ? 5 : 4)}s latency).`);
    else out.push('Host is up.');
    if (!o.sn) {
      const rows = scanList.map((port) => ({ port, ...tcpState(this, r, ip, port) }));
      const restCount = total - rows.length;
      const rest = restCount > 0 ? tcpState(this, r, ip, filler).state : null;
      for (const row of rows) {
        const owner = net.ownerOf(ip);
        const svc = row.state === 'open' ? (owner ? listening(net, owner, ip, row.port) : listening(net, Object.values(net.nodes).find((x) => x.kind === 'cloud')?.id, ip, row.port)) : null;
        row.service = svc?.name ?? portName(row.port);
        row.version = svc?.banner ?? '';
      }
      const counts = { open: 0, closed: 0, filtered: 0 };
      for (const row of rows) counts[row.state]++;
      if (rest) counts[rest] += restCount;
      // Найчисленніший стан не показують поштучно: «Not shown».
      const hidden = Object.entries(counts).filter(([s]) => s !== 'open').sort((a, b) => b[1] - a[1])[0];
      const shown = rows.filter((row) => row.state === 'open' || (row.state !== hidden[0]));
      seconds += (counts.filtered > 0 ? 1.2 : 0.1) + rows.length * 0.002;
      if (!shown.length) {
        out.push(`All ${total} scanned ports on ${rn ?? fmtIPv4(ip)} are in ignored states.`, `Not shown: ${hidden[1]} ${hidden[0]} tcp ports (${REASON[hidden[0]]})`);
      } else {
        if (hidden[1] > 0) out.push(`Not shown: ${hidden[1]} ${hidden[0]} tcp ports (${REASON[hidden[0]]})`);
        const w1 = Math.max(4, ...shown.map((x) => `${x.port}/tcp`.length));
        const w2 = Math.max(5, ...shown.map((x) => x.state.length));
        const w3 = Math.max(7, ...shown.map((x) => x.service.length));
        out.push(`${'PORT'.padEnd(w1)} ${'STATE'.padEnd(w2)} ${o.sV ? `${'SERVICE'.padEnd(w3)} VERSION` : 'SERVICE'}`);
        for (const x of shown) {
          const line = `${`${x.port}/tcp`.padEnd(w1)} ${x.state.padEnd(w2)} ${o.sV ? `${x.service.padEnd(w3)} ${x.version}` : x.service}`;
          out.push(line.trimEnd());
        }
      }
      rememberPorts(this, ip, rows);
    }
    if (h.mac) out.push(`MAC Address: ${h.mac.toUpperCase()} (QEMU virtual NIC)`);
    if (!o.sn) out.push('');
  }
  if (!up && ips.length === 1) out.push('Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn');
  out.push(`Nmap done: ${ips.length} IP address${ips.length === 1 ? '' : 'es'} (${up} host${up === 1 ? '' : 's'} up) scanned in ${seconds.toFixed(2)} seconds`);
  return { out: out.join('\n').replace(/\n\n(Nmap done)/, '\n$1') };
}

// ---------- ss ----------

const PROCESS = { ssh: 'sshd', telnet: 'inetd', http: 'nginx', https: 'nginx', mysql: 'mysqld', domain: 'named', snmp: 'snmpd', ntp: 'chronyd', ftp: 'vsftpd', smtp: 'master', postgresql: 'postgres' };

export function ss(args) {
  const flags = new Set();
  for (const a of args) {
    if (!/^-[a-zA-Z]+$/.test(a)) return { out: `ss: bad argument "${a}"\n${HINT}ss -tuln: які порти слухає цей вузол` };
    for (const c of a.slice(1)) flags.add(c);
  }
  const bad = [...flags].find((c) => !'tulnap'.includes(c));
  if (bad) return { out: `ss: invalid option -- '${bad}'\n${HINT}підтримуються -t -u -l -n -a -p` };
  const tcp = flags.has('t') || !flags.has('u');
  const udp = flags.has('u') || !flags.has('t');
  const listen = flags.has('l') || flags.has('a');
  const n = this.node;
  const rows = [['Netid', 'State', 'Recv-Q', 'Send-Q', 'Local Address:Port', 'Peer Address:Port', ...(flags.has('p') ? ['Process'] : [])]];
  if (listen) {
    for (const s of n.services) {
      const proto = s.proto ?? 'tcp';
      if ((proto === 'tcp' && !tcp) || (proto === 'udp' && !udp)) continue;
      const local = `${s.listen ?? '0.0.0.0'}:${flags.has('n') ? s.port : portName(s.port, proto) === 'unknown' ? s.port : portName(s.port, proto)}`;
      const proc = flags.has('p') ? [`users:(("${s.process ?? PROCESS[s.name] ?? s.name ?? 'daemon'}",pid=${500 + (s.port % 1000)},fd=3))`] : [];
      rows.push([proto, proto === 'tcp' ? 'LISTEN' : 'UNCONN', '0', proto === 'tcp' ? '128' : '0', local, '0.0.0.0:*', ...proc]);
    }
  }
  if (rows.length === 1 && !listen) {
    return { out: `${rows[0].join('  ')}\n${HINT}активних з'єднань у симуляторі поки немає; порти, які слухає вузол: ss -tuln` };
  }
  const widths = rows[0].map((_, c) => Math.max(...rows.map((row) => (row[c] ?? '').length)));
  return { out: rows.map((row) => row.map((v, c) => (c === row.length - 1 ? v : v.padEnd(widths[c]))).join(' ').trimEnd()).join('\n') };
}

// ---------- nc ----------

export function nc(args) {
  const flags = new Set();
  const rest = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === '-w') { k++; continue; }
    if (/^-[a-zA-Z]+$/.test(a)) for (const c of a.slice(1)) flags.add(c);
    else rest.push(a);
  }
  if (!flags.has('z')) return { out: `${HINT}у симуляторі nc лише перевіряє, чи відкрито порт: nc -zv <адреса> <порт>` };
  if (rest.length < 2) return { out: `usage: nc [-zv] host port\n${HINT}nc -zv 10.20.30.7 80` };
  if (flags.has('u')) return { out: `${HINT}перевірка UDP-портів через nc у симуляторі не підтримується; для UDP-служби подивіться ss -uln на самому вузлі.` };
  const t = resolveName(this.net, rest[0]);
  if (!t) return { out: `nc: getaddrinfo for host "${rest[0]}" port ${rest[1]}: Name or service not known` };
  const m = /^(\d+)(?:-(\d+))?$/.exec(rest[1]);
  if (!m) return { out: `nc: port number invalid: ${rest[1]}` };
  const lo = Number(m[1]);
  const hi = Number(m[2] ?? m[1]);
  if (lo < 1 || hi > 65535 || lo > hi) return { out: `nc: port range not valid: ${rest[1]}` };
  if (hi - lo > 100) return { out: `${HINT}за раз не більше 100 портів; для більшого діапазону є nmap -p.` };
  const r = rng(this);
  const host = rest[0];
  const out = [];
  for (let port = lo; port <= hi; port++) {
    const res = probe(this.net, r, this.nodeId, { dst: t.ip, size: 60, proto: 'tcp', dport: port });
    const svc = portName(port);
    if (res.kind === 'local' && res.code === 'net') { out.push(`nc: connect to ${host} port ${port} (tcp) failed: Network is unreachable`); continue; }
    if (res.kind === 'reply' && res.tcp === 'open') {
      this.seen.add(t.ip);
      rememberPorts(this, t.ip, [{ port, state: 'open', service: listening(this.net, this.net.ownerOf(t.ip) ?? this.nodeId, t.ip, port)?.name ?? svc }]);
      if (flags.has('v')) out.push(`Connection to ${host} ${port} port [tcp/${svc === 'unknown' ? '*' : svc}] succeeded!`);
    } else if ((res.kind === 'reply' && res.tcp === 'closed') || (res.kind === 'error' && res.code === 'port')) {
      if (flags.has('v') || lo === hi) out.push(`nc: connect to ${host} port ${port} (tcp) failed: Connection refused`);
    } else if (res.kind === 'error' && (res.code === 'host' || res.code === 'net')) {
      out.push(`nc: connect to ${host} port ${port} (tcp) failed: No route to host`);
    } else {
      out.push(`nc: connect to ${host} port ${port} (tcp) timed out: Operation now in progress`);
    }
  }
  return { out: out.join('\n') };
}

// ---------- curl ----------

const STATUS_TEXT = { 200: 'OK', 301: 'Moved Permanently', 302: 'Found', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable' };
const DEFAULT_BODY = '<!DOCTYPE html>\n<html>\n<head><title>Welcome to nginx!</title></head>\n<body>\n<h1>Welcome to nginx!</h1>\n<p>If you see this page, the nginx web server is successfully installed.</p>\n</body>\n</html>';

export function curl(args) {
  let head = false;
  let url = null;
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    if (a === '-I' || a === '--head') head = true;
    else if (['-s', '-k', '-v', '-L', '-sI', '-Is', '--insecure', '--silent'].includes(a)) head = head || /I/.test(a);
    else if (a.startsWith('-')) return { out: `curl: option ${a}: is unknown\n${HINT}curl -I http://<адреса> показує заголовки відповіді` };
    else url = a;
  }
  if (!url) return { out: `curl: try 'curl --help' for more information\n${HINT}curl -I http://10.20.30.7` };
  const m = /^(?:(https?):\/\/)?([^/:]+)(?::(\d+))?(?:\/.*)?$/.exec(url);
  if (!m) return { out: `curl: (3) URL using bad/illegal format or missing URL` };
  const scheme = m[1] ?? 'http';
  const host = m[2];
  const port = Number(m[3] ?? (scheme === 'https' ? 443 : 80));
  const t = resolveName(this.net, host);
  if (!t) return { out: `curl: (6) Could not resolve host: ${host}` };
  const r = rng(this);
  let res = null;
  for (let k = 0; k < 3 && res?.kind !== 'reply'; k++) res = probe(this.net, r, this.nodeId, { dst: t.ip, size: 60, proto: 'tcp', dport: port });
  const fail = (code, msg) => ({ out: `curl: (${code}) ${msg}` });
  if (res.kind === 'local' && res.code === 'net') return fail(7, `Failed to connect to ${host} port ${port} after 0 ms: Couldn't connect to server`);
  if (res.kind === 'error' && (res.code === 'host' || res.code === 'net')) return fail(7, `Failed to connect to ${host} port ${port} after 3061 ms: Couldn't connect to server`);
  if ((res.kind === 'reply' && res.tcp === 'closed') || (res.kind === 'error' && res.code === 'port')) return fail(7, `Failed to connect to ${host} port ${port} after ${Math.max(1, Math.round(res.rtt ?? 1))} ms: Couldn't connect to server`);
  if (res.kind !== 'reply') return fail(28, `Failed to connect to ${host} port ${port} after 30000 ms: Timeout was reached`);
  this.seen.add(t.ip);
  const owner = this.net.ownerOf(t.ip) ?? (this.net.isLocal(this.nodeId, t.ip) ? this.nodeId : Object.values(this.net.nodes).find((x) => x.kind === 'cloud')?.id);
  const svc = listening(this.net, owner, t.ip, port);
  const http = svc?.http ?? {};
  if (!svc || !(svc.http || ['http', 'https', 'http-proxy', 'https-alt'].includes(svc.name))) {
    return fail(52, 'Empty reply from server');
  }
  const status = http.status ?? 200;
  const body = http.body ?? DEFAULT_BODY;
  const size = http.body_bytes ?? body.length;
  const headers = {
    Server: svc.banner ?? 'nginx',
    Date: this.clock().toUTCString(),
    'Content-Type': 'text/html',
    'Content-Length': String(size),
    Connection: 'keep-alive',
    ...(http.headers ?? {}),
  };
  const headText = [`HTTP/1.1 ${status} ${STATUS_TEXT[status] ?? ''}`.trimEnd(), ...Object.entries(headers).map(([k, v]) => `${k}: ${v}`)].join('\n');
  if (head) return { out: headText };
  // Тіло відповіді йде від сервера великими пакетами: тут проявляється «чорна діра» MTU.
  const srvNode = owner;
  const back = this.net.lookup(this.nodeId, t.ip);
  const mss = Math.min(this.node.ifaces[back.dev].mtu, 1500) - 40;
  const seg = Math.min(size + 300, mss) + 40;
  const clientIp = back.src;
  const tr = bulk(this.net, r, srvNode, { dst: clientIp, size: seg, proto: 'tcp', sport: port, dport: 50000 });
  if (!tr.ok) return fail(28, `Operation timed out after 30001 milliseconds with 0 bytes received`);
  return { out: body };
}
