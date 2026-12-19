// Команди перевірки зв'язку: ping, traceroute, tracepath, ip neigh.

import { parseIPv4, fmtIPv4 } from './ip.js';
import { Rng, probe, fmtMs } from './packet.js';

const HINT = 'Підказка: ';
const ICMP_TEXT = {
  net: 'Destination Net Unreachable',
  host: 'Destination Host Unreachable',
  ttl: 'Time to live exceeded',
  port: 'Destination Port Unreachable',
};
const SILENT_STOP = 5; // скільки «німих» кроків підряд, після яких traceroute зупиняється сам

// Адреса за IPv4 або ім'ям з DNS заняття.
export function resolveName(net, word) {
  const ip = parseIPv4(word);
  if (ip !== null) return { ip, name: null };
  const key = Object.keys(net.dns).find((k) => k.toLowerCase() === word.toLowerCase().replace(/\.$/, ''));
  return key ? { ip: parseIPv4(net.dns[key]), name: key } : null;
}

export function reverseName(net, ip) {
  const s = fmtIPv4(ip);
  return Object.keys(net.dns).find((k) => net.dns[k] === s) ?? null;
}

// Розбір параметрів: значення окремо (-c 4) або разом (-c4).
function parseOpts(args, withValue, flags) {
  const o = {};
  const rest = [];
  for (let k = 0; k < args.length; k++) {
    const a = args[k];
    const m = /^-([A-Za-z])(.*)$/.exec(a);
    if (!m) {
      rest.push(a);
      continue;
    }
    const [, f, tail] = m;
    if (withValue.includes(f)) {
      const v = tail || args[++k];
      if (v === undefined) return { error: `option requires an argument -- '${f}'` };
      o[f] = v;
    } else if (flags.includes(f) && !tail) o[f] = true;
    else return { error: `invalid option -- '${f}'` };
  }
  return { o, rest };
}

function intOpt(v, min, max) {
  if (v === undefined) return undefined;
  const n = Number(v);
  return Number.isInteger(n) && n >= min && n <= max ? n : NaN;
}

export function rng(sh) {
  return new Rng(sh.net.seed, sh.log.length, sh.clock());
}

function see(sh, ip) {
  if (ip !== null && ip !== undefined) sh.seen.add(ip);
}

// ---------- ping ----------

export function ping(args) {
  const p = parseOpts(args, ['c', 's', 'M', 't', 'W', 'i'], ['n', 'q', '4']);
  if (p.error) return { out: `ping: ${p.error}\n${HINT}ping [-c кількість] [-s розмір] [-M do] <адреса>, див. man ping` };
  const { o, rest } = p;
  if (!rest.length) return { out: `ping: usage error: Destination address required\n${HINT}ping 10.20.30.7` };
  const count = intOpt(o.c ?? '4', 1, 20);
  const size = intOpt(o.s ?? '56', 0, 65507);
  const ttl = intOpt(o.t ?? '64', 1, 255);
  if (Number.isNaN(count)) return { out: `ping: invalid argument: '${o.c}'\n${HINT}-c від 1 до 20` };
  if (Number.isNaN(size)) return { out: `ping: invalid argument: '${o.s}': out of range: 0 <= value <= 65507` };
  if (Number.isNaN(ttl)) return { out: `ping: invalid argument: '${o.t}': out of range: 1 <= value <= 255` };
  if (o.M && !['do', 'dont', 'want'].includes(o.M)) return { out: `ping: invalid -M argument: ${o.M}\n${HINT}-M do (не дробити пакет) або -M dont` };
  const target = rest[0];
  const t = resolveName(this.net, target);
  if (!t) return { out: `ping: ${target}: Name or service not known\n${HINT}такого імені немає в DNS заняття; спробуйте IP-адресу` };
  const ipS = fmtIPv4(t.ip);
  const label = t.name ? `${t.name} (${ipS})` : ipS;
  const df = o.M === 'do';
  const r = rng(this);

  const lines = [`PING ${t.name ?? ipS} (${ipS}) ${size}(${size + 28}) bytes of data.`];
  let recv = 0;
  let errors = 0;
  const rtts = [];
  for (let seq = 1; seq <= count; seq++) {
    const res = probe(this.net, r, this.nodeId, { dst: t.ip, ttl, size: size + 28, df });
    if (res.kind === 'local' && res.code === 'net') return { out: 'ping: connect: Network is unreachable' };
    if (res.kind === 'local' && res.code === 'eperm') {
      lines.push(`ping: sendmsg: Operation not permitted`);
      errors++;
      continue;
    }
    if (res.kind === 'local' && res.code === 'mtu') {
      lines.push(`ping: local error: message too long, mtu=${res.mtu}`);
      errors++;
    } else if (res.kind === 'reply') {
      recv++;
      rtts.push(res.rtt);
      see(this, res.from);
      if (!o.q) lines.push(`${size + 8} bytes from ${label}: icmp_seq=${seq} ttl=${res.ttl} time=${fmtMs(res.rtt)} ms`);
    } else if (res.kind === 'error') {
      errors++;
      see(this, res.from);
      const msg = res.code === 'frag' ? `Frag needed and DF set (mtu = ${res.mtu})` : ICMP_TEXT[res.code];
      if (!o.q) lines.push(`From ${fmtIPv4(res.from)} icmp_seq=${seq} ${msg}`);
    }
  }
  const loss = Number((((count - recv) / count) * 100).toPrecision(6));
  const time = (count - 1) * 1000 + Math.round(r.next() * 8) + (count > 1 ? 1 : 0);
  lines.push('', `--- ${t.name ?? ipS} ping statistics ---`);
  lines.push(`${count} packets transmitted, ${recv} received,${errors ? ` +${errors} errors,` : ''} ${loss}% packet loss, time ${time}ms`);
  if (rtts.length) {
    const min = Math.min(...rtts);
    const max = Math.max(...rtts);
    const avg = rtts.reduce((a, b) => a + b, 0) / rtts.length;
    const mdev = Math.sqrt(rtts.reduce((a, b) => a + (b - avg) ** 2, 0) / rtts.length);
    lines.push(`rtt min/avg/max/mdev = ${[min, avg, max, mdev].map((x) => x.toFixed(3)).join('/')} ms`);
  }
  return { out: lines.join('\n') };
}

// ---------- traceroute ----------

export function traceroute(args) {
  const p = parseOpts(args, ['m', 'q', 'w'], ['n', 'I', '4']);
  if (p.error) return { out: `traceroute: ${p.error}\n${HINT}traceroute [-n] [-I] [-m кроків] <адреса>, див. man traceroute` };
  const { o, rest } = p;
  if (!rest.length) return { out: `Specify "host" missing argument.\n${HINT}traceroute 10.20.30.7` };
  const maxHops = intOpt(o.m ?? '30', 1, 64);
  const nq = intOpt(o.q ?? '3', 1, 3);
  if (Number.isNaN(maxHops)) return { out: `Cannot handle "-m" option with arg "${o.m}"\n${HINT}-m від 1 до 64` };
  if (Number.isNaN(nq)) return { out: `Cannot handle "-q" option with arg "${o.q}"\n${HINT}-q від 1 до 3` };
  const t = resolveName(this.net, rest[0]);
  if (!t) return { out: `${rest[0]}: Name or service not known\nCannot handle "host" cmdline arg \`${rest[0]}' on position 1 (argc 1)` };
  if (!this.net.lookup(this.nodeId, t.ip)) return { out: 'connect: Network is unreachable' };
  const ipS = fmtIPv4(t.ip);
  const r = rng(this);
  const name = (ip) => {
    const s = fmtIPv4(ip);
    return o.n ? s : `${reverseName(this.net, ip) ?? s} (${s})`;
  };
  const lines = [`traceroute to ${t.name ?? ipS} (${ipS}), ${maxHops} hops max, 60 byte packets`];
  let silent = 0;
  for (let ttl = 1; ttl <= maxHops; ttl++) {
    let line = `${String(ttl).padStart(2)} `;
    let last = null;
    let stop = false;
    let any = false;
    for (let q = 0; q < nq; q++) {
      // Як справжній traceroute: UDP на закриті порти 33434+ (з -I: ICMP echo).
      const res = probe(this.net, r, this.nodeId, o.I
        ? { dst: t.ip, ttl, size: 60 }
        : { dst: t.ip, ttl, size: 60, proto: 'udp', dport: 33434 + (ttl - 1) * nq + q });
      if (res.kind === 'timeout' || res.kind === 'local') {
        line += ' *';
        continue;
      }
      any = true;
      see(this, res.from);
      if (res.from !== last) {
        line += ` ${name(res.from)}`;
        last = res.from;
      }
      line += `  ${res.rtt.toFixed(3)} ms`;
      if (res.kind === 'reply' || res.final) stop = true;
      if (res.kind === 'error' && res.code === 'port' && !res.final) { line += ' !X'; stop = true; }
      if (res.kind === 'error' && res.code === 'net') { line += ' !N'; stop = true; }
      if (res.kind === 'error' && res.code === 'host') { line += ' !H'; stop = true; }
    }
    lines.push(line);
    if (stop) break;
    silent = any ? 0 : silent + 1;
    if (silent >= SILENT_STOP && o.m === undefined && ttl < maxHops) {
      lines.push(`${HINT}${SILENT_STOP} кроків поспіль без відповіді, трасування зупинено. Повний вивід: traceroute -m 30 ${rest[0]}`);
      break;
    }
  }
  return { out: lines.join('\n') };
}

// ---------- tracepath ----------

export function tracepath(args) {
  const p = parseOpts(args, ['m', 'l'], ['n', '4', 'b']);
  if (p.error) return { out: `tracepath: ${p.error}\n${HINT}tracepath [-n] <адреса>, див. man tracepath` };
  const { o, rest } = p;
  if (!rest.length) return { out: `Usage: tracepath [-n] <destination>\n${HINT}tracepath 10.20.30.7` };
  const maxHops = intOpt(o.m ?? '30', 1, 64);
  if (Number.isNaN(maxHops)) return { out: `tracepath: invalid argument: '${o.m}'` };
  const t = resolveName(this.net, rest[0]);
  if (!t) return { out: `tracepath: ${rest[0]}: Name or service not known` };
  const route = this.net.lookup(this.nodeId, t.ip);
  if (!route) return { out: 'tracepath: connect: Network is unreachable' };
  const r = rng(this);
  let pmtu = this.node.ifaces[route.dev].mtu;
  const pad = (s) => s.padEnd(22);
  const lines = [` 1?: ${pad('[LOCALHOST]')} pmtu ${pmtu}`];
  let silent = 0;
  for (let ttl = 1, tries = 0; ttl <= maxHops && tries < 100; tries++) {
    const res = probe(this.net, r, this.nodeId, { dst: t.ip, ttl, size: pmtu, df: true, proto: 'udp', dport: 44444 });
    const n = `${String(ttl).padStart(2)}:`;
    if (res.kind === 'local' && res.code === 'mtu') {
      pmtu = res.mtu;
      lines.push(`${n}  ${pad('[LOCALHOST]')} pmtu ${pmtu}`);
      continue;
    }
    if (res.kind === 'timeout' || res.kind === 'local') {
      lines.push(`${n}  no reply`);
      silent++;
      if (silent >= SILENT_STOP) {
        lines.push(`     Too many hops: pmtu ${pmtu}`, `     Resume: pmtu ${pmtu}`);
        break;
      }
      ttl++;
      continue;
    }
    silent = 0;
    see(this, res.from);
    const addr = pad(fmtIPv4(res.from));
    if (res.kind === 'error' && res.code === 'frag') {
      pmtu = res.mtu;
      lines.push(`${n}  ${addr} ${fmtMs(res.rtt)}ms pmtu ${pmtu}`);
      continue; // той самий крок з меншим пакетом
    }
    if (res.kind === 'reply' || res.final) {
      const init = res.ttl <= 64 ? 64 : res.ttl <= 128 ? 128 : 255;
      lines.push(`${n}  ${addr} ${fmtMs(res.rtt)}ms reached`, `     Resume: pmtu ${pmtu} hops ${ttl} back ${init - res.ttl + 1}`);
      break;
    }
    const mark = res.code === 'net' ? ' !N' : res.code === 'host' ? ' !H' : '';
    lines.push(`${n}  ${addr} ${fmtMs(res.rtt)}ms${mark}`);
    if (mark) break;
    ttl++;
  }
  return { out: lines.join('\n') };
}

// ---------- ip neigh ----------

export function ipNeigh(args) {
  const sub = args[0];
  const n = this.node;
  if (sub === 'flush') {
    if (n.user !== 'root') return { out: `RTNETLINK answers: Operation not permitted\n${HINT}очищати таблицю сусідів може лише root.` };
    n.neigh.clear();
    return { out: '' };
  }
  if (sub !== undefined && !['show', 'list', 'ls', 'sh'].includes(sub)) {
    return { out: `Command "${sub}" is unknown, try "ip neigh help".\n${HINT}ip neigh [show|flush all]` };
  }
  const out = [];
  for (const [ip, e] of n.neigh) {
    see(this, e.mac ? ip : null);
    out.push(e.mac ? `${fmtIPv4(ip)} dev ${e.dev} lladdr ${e.mac} ${e.state}` : `${fmtIPv4(ip)} dev ${e.dev} ${e.state}`);
  }
  return { out: out.join('\n') };
}
