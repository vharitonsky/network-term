// Псевдошел: розбір рядка і виконання команд над моделлю.
// exec(line) повертає {out, clear}; out: текст для термінала.

import { parseIPv4, parseDst, fmtIPv4, fmtPrefix } from './ip.js';
import { Net, ifaceBrd } from './model.js';
import { MAN, manName, renderMan, topCommands } from './man.js';
import { ping, traceroute, tracepath, ipNeigh } from './cmd_net.js';
import { ssh, exit, cat, ls } from './cmd_sys.js';
import { nmap, ss, nc, curl } from './cmd_svc.js';

const HINT = 'Підказка: ';

export function tokenize(line) {
  const out = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m;
  while ((m = re.exec(line))) out.push(m[1] ?? m[2] ?? m[3]);
  return out;
}

export class Shell {
  constructor(scenario, opts = {}) {
    this.net = scenario instanceof Net ? scenario : new Net(scenario);
    this.nodeId = opts.node ?? this.net.start;
    this.log = []; // {node, cmd}: для експорту і грейдера
    this.seen = new Set(); // адреси, що відповідали: для схеми в режимі discovered
    this.stack = []; // вузли, з яких зайшли через ssh
    this.visited = new Set([this.nodeId]); // вузли, де студент працював (знає всі їхні адреси)
    this.ports = new Map(); // вузол -> відомі відкриті порти (заповнює nmap)
    this.clock = opts.clock ?? (() => new Date());
  }

  get node() {
    return this.net.node(this.nodeId);
  }

  prompt() {
    const n = this.node;
    return `${n.user}@${n.hostname}:~${n.user === 'root' ? '#' : '$'} `;
  }

  allowed(cmd) {
    return !this.net.commands || this.net.commands.includes(cmd);
  }

  // meta (наприклад, {t: час}) додається до запису журналу.
  exec(line, meta = {}) {
    const text = line.trim();
    if (!text) return { out: '' };
    this.log.push({ ...meta, node: this.nodeId, cmd: text });
    if (/[|;&><`$]/.test(text)) {
      return { out: `${HINT}конвеєри, перенаправлення і кілька команд в одному рядку (| ; & > <) симулятор не підтримує. Введіть одну команду.` };
    }
    const [cmd, ...args] = tokenize(text);
    const h = COMMANDS[cmd];
    if (!h || !this.allowed(cmd)) {
      return { out: `${cmd}: command not found\n${HINT}такої команди в цьому занятті немає. Перелік: help` };
    }
    return h.call(this, args);
  }
}

// ---------- службові ----------

const COMMANDS = {
  help() {
    const names = topCommands(this.net.commands);
    const w = Math.max(...names.map((n) => n.length));
    const lines = names.map((n) => `${n.padEnd(w)}  ${MAN[n].summary}`);
    return { out: `Команди заняття:\n${lines.join('\n')}\n\nДокладно: man <команда>, наприклад man ip-route` };
  },

  man(args) {
    if (!args.length) return { out: `What manual page do you want?\n${HINT}вкажіть команду, наприклад man ip` };
    const name = manName(args);
    if (!name) return { out: `No manual entry for ${args.join(' ')}\n${HINT}сторінки є для команд із help, а також ip-address, ip-route, ip-link, ip-neighbour` };
    return { out: renderMan(name) };
  },

  hostname() {
    return { out: this.node.hostname };
  },

  history() {
    return { out: this.log.map((e, i) => `${String(i + 1).padStart(4)}  ${e.cmd}`).join('\n') };
  },

  clear() {
    return { out: '', clear: true };
  },

  ip(args) {
    return ipCommand.call(this, args);
  },

  ping,
  traceroute,
  tracepath,
  ssh,
  exit,
  logout: exit,
  cat,
  ls,
  nmap,
  ss,
  nc,
  curl,
};

// ---------- ip ----------

const OBJECTS = [
  ['address', 'a'],
  ['route', 'r'],
  ['link', 'l'],
  ['neighbour', 'n'],
];

function matchObject(word) {
  for (const [full, short] of OBJECTS) if (word === short || (word.length >= 1 && full.startsWith(word))) return full;
  if (word === 'addr') return 'address';
  if (word === 'neighbor' || word === 'neigh') return 'neighbour';
  return null;
}

function ipCommand(args) {
  const opts = { brief: false };
  while (args[0]?.startsWith('-')) {
    const o = args.shift();
    if (o === '-br' || o === '-brief') opts.brief = true;
    else if (o === '-4') continue;
    else if (o === '-6') return { out: `${HINT}IPv6 у цьому занятті не налаштовано, використовуйте IPv4.` };
    else return { out: `Option "${o}" is unknown, try "ip -help".\n${HINT}підтримується лише -br (стислий вивід). Див. man ip` };
  }
  if (!args.length) return { out: renderMan('ip').split('\nОПИС')[0] };
  const objWord = args.shift();
  if (objWord === 'help' || objWord === '-help') return { out: renderMan('ip') };
  const obj = matchObject(objWord);
  if (!obj) return { out: `Object "${objWord}" is unknown, try "ip help".\n${HINT}об'єкти: address (a), route (r), link (l), neigh (n)` };
  if (obj === 'address') return ipAddress.call(this, args, opts);
  if (obj === 'route') return ipRoute.call(this, args, opts);
  if (obj === 'neighbour') return ipNeigh.call(this, args, opts);
  return ipLink.call(this, args, opts);
}

function isShow(w) {
  return w === undefined || ['show', 'list', 'lst', 'sh', 's', 'ls'].includes(w);
}

function pickDev(args, n) {
  // show [dev] <if>
  const a = args.filter((x) => x !== 'dev');
  if (!a.length) return { list: Object.values(n.ifaces) };
  const i = n.ifaces[a[0]];
  if (!i) return { error: `Device "${a[0]}" does not exist.` };
  return { list: [i] };
}

function flags(net, nodeId, i) {
  const carrier = net.carrier(nodeId, i.name);
  if (i.type === 'loopback') return { f: i.up ? 'LOOPBACK,UP,LOWER_UP' : 'LOOPBACK', state: i.up ? 'UNKNOWN' : 'DOWN' };
  if (i.type === 'tunnel') return { f: i.up ? 'POINTOPOINT,NOARP,UP,LOWER_UP' : 'POINTOPOINT,NOARP', state: i.up ? 'UNKNOWN' : 'DOWN' };
  if (!i.up) return { f: 'BROADCAST,MULTICAST', state: 'DOWN' };
  if (!carrier) return { f: 'NO-CARRIER,BROADCAST,MULTICAST,UP', state: 'DOWN' };
  return { f: 'BROADCAST,MULTICAST,UP,LOWER_UP', state: 'UP' };
}

function linkLines(net, nodeId, i, idx) {
  const { f, state } = flags(net, nodeId, i);
  const l2 =
    i.type === 'loopback'
      ? '    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00'
      : i.type === 'tunnel'
        ? '    link/none'
        : `    link/ether ${i.mac} brd ff:ff:ff:ff:ff:ff`;
  return [`${idx}: ${i.name}: <${f}> mtu ${i.mtu} state ${state}`, l2];
}

function ifIndex(n, name) {
  return Object.keys(n.ifaces).indexOf(name) + 1;
}

function ipAddress(args, opts) {
  const n = this.node;
  const sub = args[0];
  if (['add', 'del', 'delete', 'change', 'replace', 'flush'].includes(sub)) {
    return { out: `RTNETLINK answers: Operation not permitted\n${HINT}змінювати адреси в цьому занятті не потрібно.` };
  }
  if (!isShow(sub) && sub !== 'dev' && !n.ifaces[sub]) return { out: `Command "${sub}" is unknown, try "ip address help".` };
  if (isShow(sub)) args = args.slice(1);
  const p = pickDev(args, n);
  if (p.error) return { out: p.error };
  const out = [];
  for (const i of p.list) {
    const addr = i.ip !== null ? `${fmtIPv4(i.ip)}/${i.len}` : '';
    if (opts.brief) {
      out.push(`${i.name.padEnd(16)} ${flags(this.net, this.nodeId, i).state.padEnd(14)} ${addr}`.trimEnd());
      continue;
    }
    out.push(...linkLines(this.net, this.nodeId, i, ifIndex(n, i.name)));
    if (i.ip !== null) {
      const brd = ifaceBrd(i);
      const scope = i.type === 'loopback' ? 'host' : 'global';
      const brdTxt = brd && i.type !== 'loopback' ? ` brd ${brd}` : '';
      out.push(`    inet ${addr}${brdTxt} scope ${scope} ${i.name}`);
    }
  }
  return { out: out.join('\n') };
}

function ipLink(args, opts) {
  const n = this.node;
  const sub = args[0];
  if (sub === 'set') return ipLinkSet.call(this, args.slice(1));
  if (!isShow(sub) && sub !== 'dev' && !n.ifaces[sub]) return { out: `Command "${sub}" is unknown, try "ip link help".` };
  if (isShow(sub)) args = args.slice(1);
  const p = pickDev(args, n);
  if (p.error) return { out: p.error };
  const out = [];
  for (const i of p.list) {
    if (opts.brief) {
      const { f, state } = flags(this.net, this.nodeId, i);
      out.push(`${i.name.padEnd(16)} ${state.padEnd(14)} ${i.type === 'tunnel' ? '' : i.mac} <${f}>`);
    } else out.push(...linkLines(this.net, this.nodeId, i, ifIndex(n, i.name)));
  }
  return { out: out.join('\n') };
}

function needRoot(sh, what) {
  if (sh.node.user === 'root') return null;
  return { out: `RTNETLINK answers: Operation not permitted\n${HINT}${what} може лише root, тобто адміністратор маршрутизатора. Тут ви працюєте як ${sh.node.user}.` };
}

function ipLinkSet(args) {
  const n = this.node;
  const a = args.filter((x) => x !== 'dev');
  const i = n.ifaces[a[0]];
  if (!a.length) return { out: `Not enough information: "dev" argument is required.\n${HINT}ip link set eth1 mtu 1400` };
  if (!i) return { out: `Cannot find device "${a[0]}"` };
  const deny = needRoot(this, 'Змінювати інтерфейси');
  if (deny) return deny;
  const rest = a.slice(1);
  if (!rest.length) return { out: `${HINT}вкажіть up, down або mtu <число>` };
  for (let k = 0; k < rest.length; k++) {
    const w = rest[k];
    if (w === 'up') i.up = true;
    else if (w === 'down') i.up = false;
    else if (w === 'mtu') {
      const v = Number(rest[++k]);
      if (!Number.isInteger(v)) return { out: `Error: argument "${rest[k]}" is wrong: Invalid "mtu" value` };
      if (v < 68 || v > 65535) return { out: `Error: mtu less than device minimum.\n${HINT}MTU від 68 до 65535, типово 1500` };
      i.mtu = v;
    } else return { out: `Error: either "dev" is duplicate, or "${w}" is a garbage.` };
  }
  return { out: '' };
}

// ---------- ip route ----------

function fmtRoute(r) {
  const dst = fmtPrefix(r.net, r.len);
  if (r.proto === 'kernel') return `${dst} dev ${r.dev} proto kernel scope link src ${fmtIPv4(r.src)}`;
  const parts = [dst];
  if (r.via !== null) parts.push(`via ${fmtIPv4(r.via)}`);
  parts.push(`dev ${r.dev}`);
  if (r.proto && r.proto !== 'static' && r.proto !== 'boot') parts.push(`proto ${r.proto}`);
  if (r.via === null) parts.push('scope link');
  if (r.metric) parts.push(`metric ${r.metric}`);
  return parts.join(' ');
}

function ipRoute(args) {
  const sub = args[0];
  if (isShow(sub)) return { out: this.net.routeTable(this.nodeId).map(fmtRoute).join('\n') };
  if (sub === 'get') return ipRouteGet.call(this, args.slice(1));
  if (sub === 'add' || sub === 'append') return ipRouteChange.call(this, 'add', args.slice(1));
  if (sub === 'del' || sub === 'delete') return ipRouteChange.call(this, 'del', args.slice(1));
  if (['change', 'replace', 'flush'].includes(sub)) return { out: `${HINT}у симуляторі є add і del; щоб замінити маршрут, видаліть його і додайте новий.` };
  return { out: `Command "${sub}" is unknown, try "ip route help".\n${HINT}ip route [show|get|add|del], див. man ip-route` };
}

function ipRouteGet(args) {
  const a = args.filter((x) => x !== 'to');
  if (!a.length) return { out: `Error: an inet prefix is expected rather than "".\n${HINT}ip route get 10.20.30.7` };
  const dst = parseIPv4(a[0]);
  if (dst === null) return { out: `Error: an inet prefix is expected rather than "${a[0]}".\n${HINT}вкажіть одну адресу, наприклад ip route get 10.20.30.7` };
  const r = this.net.lookup(this.nodeId, dst);
  if (!r) return { out: 'RTNETLINK answers: Network is unreachable' };
  if (r.type === 'local') return { out: `local ${a[0]} dev lo src ${fmtIPv4(r.src)}` };
  const via = r.via !== null ? ` via ${fmtIPv4(r.via)}` : '';
  return { out: `${fmtIPv4(dst)}${via} dev ${r.dev} src ${fmtIPv4(r.src)}` };
}

function ipRouteChange(op, args) {
  const deny = needRoot(this, 'Змінювати маршрути');
  if (deny) return deny;
  if (!args.length) return { out: `Error: an inet prefix is expected.\n${HINT}ip route ${op} 198.51.100.0/24 via 10.0.0.2` };
  const dstWord = args[0];
  const d = parseDst(dstWord);
  if (!d) return { out: `Error: any valid prefix is expected rather than "${dstWord}".\n${HINT}мережа з маскою, наприклад 198.51.100.0/24, або default` };
  if (d.error) {
    return { out: `Error: Invalid prefix for given prefix length.\n${HINT}у мережі вузлова частина нульова: ${fmtIPv4(d.net)}/${d.len}` };
  }
  const spec = { dst: dstWord, via: null, dev: null, metric: 0 };
  for (let k = 1; k < args.length; k++) {
    const w = args[k];
    const v = args[k + 1];
    if (w === 'via') {
      if (parseIPv4(v ?? '') === null) return { out: `Error: inet address is expected rather than "${v ?? ''}".` };
      spec.via = v;
      k++;
    } else if (w === 'dev') {
      if (!v) return { out: 'Error: argument is required after "dev".' };
      spec.dev = v;
      k++;
    } else if (w === 'metric' || w === 'preference') {
      if (!/^\d+$/.test(v ?? '')) return { out: `Error: argument "${v ?? ''}" is wrong: "metric" value is invalid` };
      spec.metric = Number(v);
      k++;
    } else if (w === 'proto' || w === 'scope') {
      k++;
    } else return { out: `Error: either "to" is duplicate, or "${w}" is a garbage.\n${HINT}ip route ${op} <мережа> via <шлюз> [dev <інтерфейс>]` };
  }
  if (op === 'add') {
    const e = this.net.addRoute(this.nodeId, spec);
    if (e === 'exists') return { out: `RTNETLINK answers: File exists\n${HINT}маршрут до цієї мережі вже є; спершу ip route del ${dstWord}` };
    if (e === 'bad-gw') return { out: `Error: Nexthop has invalid gateway.\n${HINT}шлюз має бути сусідом: лежати в мережі одного з інтерфейсів (ip a)` };
    if (e === 'no-dev') return { out: `Cannot find device "${spec.dev}"` };
    if (e === 'no-gw') return { out: `Error: Nexthop has invalid gateway.\n${HINT}вкажіть via <шлюз> або dev <інтерфейс>` };
    return { out: '' };
  }
  const e = this.net.delRoute(this.nodeId, spec);
  if (e) return { out: 'RTNETLINK answers: No such process' };
  return { out: '' };
}
