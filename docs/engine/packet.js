// Шлях пакета мережею: покрокове пересилання, TTL, MTU, ARP, фільтри, втрати, затримка.
// Усе детерміноване: випадковість береться з Rng (seed варіанта + номер команди).

import { fnv1a, fmtIPv4 } from './ip.js';
import { check } from './filter.js';
import { listening } from './services.js';

const PROCESS_MS = 0.03; // обробка пакета на кожному вузлі

export class Rng {
  // now: час для записів журналів (правила з log); без нього журнал не пишеться.
  constructor(seed, cmdIndex, now = null) {
    this.base = `${seed}|${cmdIndex}`;
    this.k = 0;
    this.now = now;
  }
  next() {
    return fnv1a(`${this.base}|${this.k++}`) / 0x100000000;
  }
  chance(p) {
    return p > 0 && this.next() < p;
  }
  jitter(j) {
    return j > 0 ? (this.next() * 2 - 1) * j : 0;
  }
}

function learn(net, nodeId, ip, entry) {
  const t = net.node(nodeId).neigh;
  const old = t.get(ip);
  if (entry.state === 'STALE' && old && old.state === 'REACHABLE') return;
  t.set(ip, entry);
}

// Пересилає пакет від вузла from до pkt.dst.
// pkt: {src, dst, ttl, size, df, proto: icmp|tcp|udp, sport, dport, icmp, ct: new|established|related}.
// Підсумок status:
//   delivered  дійшов до вузла node (ttl: залишок)
//   ttl        TTL вичерпався на node
//   net        node не має маршруту (ICMP «мережа недосяжна»)
//   host       node не знайшов сусіда через ARP (ICMP «вузол недосяжний»)
//   frag       пакет більший за MTU, DF встановлено (mtu)
//   filtered   правило на node мовчки відкинуло пакет
//   reject     правило на node відхилило пакет з відповіддю
//   eperm      власне правило відправника не випустило пакет
//   dropped    вузол не пересилає чужі пакети (мовчки)
//   lost       втрачено на каналі (мовчки)
// local: true, якщо подія сталася на самому відправнику.
export function forward(net, rng, from, pkt) {
  let cur = from;
  let inIf = null;
  let ttl = pkt.ttl;
  let delay = 0;
  let pmtu = Infinity;
  const hops = [];
  const now = rng.now;
  for (let guard = 0; guard < 512; guard++) {
    const local = cur === from;
    const base = { node: cur, local, delay, hops, pmtu, inIf };
    if (net.isLocal(cur, pkt.dst)) {
      if (!local) {
        // Віддалений вузол інтернету: «хмара» спершу сама є кроком шляху.
        if (net.isForeign(cur, pkt.dst)) {
          if (ttl <= 1) return { ...base, status: 'ttl' };
          const extra = net.node(cur).extra_ms;
          return { ...base, status: 'delivered', ttl: ttl - 1, delay: delay + extra + rng.jitter(extra * 0.1) };
        }
        const act = check(net, cur, 'input', pkt, inIf, null, now);
        if (act === 'drop') return { ...base, status: 'filtered' };
        if (act === 'reject') return { ...base, status: 'reject' };
      }
      return { ...base, status: 'delivered', ttl };
    }
    if (!local && !net.node(cur).forward) return { ...base, status: 'dropped' };
    const r = net.lookup(cur, pkt.dst);
    if (!r) return { ...base, status: 'net' };
    if (!local) {
      if (ttl <= 1) return { ...base, status: 'ttl' };
      ttl--;
    }
    const egress = net.node(cur).ifaces[r.dev];
    if (pkt.size > egress.mtu && pkt.df) return { ...base, status: 'frag', mtu: egress.mtu };
    const act = check(net, cur, local ? 'output' : 'forward', pkt, local ? null : inIf, r.dev, now);
    if (act !== 'accept') return { ...base, status: local ? 'eperm' : act === 'drop' ? 'filtered' : 'reject' };
    pmtu = Math.min(pmtu, egress.mtu);
    const nh = r.via ?? pkt.dst;
    const peer = net.resolve(cur, r.dev, nh);
    if (!peer) {
      learn(net, cur, nh, { dev: r.dev, mac: null, state: 'FAILED' });
      return { ...base, status: 'host', pmtu };
    }
    learn(net, cur, nh, { dev: r.dev, mac: peer.mac, state: 'REACHABLE' });
    if (egress.ip !== null) learn(net, peer.node, egress.ip, { dev: peer.iface, mac: egress.mac, state: 'STALE' });
    for (const link of peer.links) {
      if (rng.chance(link.loss)) return { ...base, status: 'lost', pmtu };
      delay += Math.max(0.01, link.delay_ms + rng.jitter(link.jitter_ms));
    }
    delay += PROCESS_MS;
    cur = peer.node;
    inIf = peer.iface;
    hops.push(cur);
  }
  return { node: cur, local: false, delay, hops, pmtu, status: 'ttl' };
}

// Адреса, з якої вузол відповідає відправникові (src маршруту назад), або null.
function replySrc(net, nodeId, to) {
  const r = net.lookup(nodeId, to);
  return r ? r.src : null;
}

const ERR_ICMP = { ttl: 'time-exceeded', net: 'dest-unreachable', host: 'dest-unreachable', frag: 'frag-needed', port: 'port-unreachable' };

// Один зонд «туди й назад».
//   proto icmp: echo-запит (ping);
//   proto udp:  зонд traceroute на закритий порт, одержувач відповідає «порт недосяжний»;
//   proto tcp:  SYN на порт dport, відповідь SYN-ACK (порт відкритий) або RST (закритий).
// Повертає для відправника:
//   {kind:'reply', from, ttl, rtt, tcp?: 'open'|'closed'}   відповідь від одержувача
//   {kind:'error', code, from, rtt, mtu?}                    ICMP-помилка (ttl|net|host|frag|port)
//   {kind:'local', code, mtu?}                               помилка на відправнику (net|mtu|eperm)
//   {kind:'timeout'}                                         нічого не повернулося
export function probe(net, rng, from, opts) {
  const { dst, ttl = 64, size = 84, df = false, proto = 'icmp', dport, ct = 'new' } = opts;
  const sport = opts.sport ?? 40000 + Math.floor(rng.next() * 20000);
  const origin = net.node(from);
  const srcRoute = net.lookup(from, dst);
  if (!srcRoute) return { kind: 'local', code: 'net' };
  const src = srcRoute.src;
  const pkt = { src, dst, ttl, size, df, proto, sport, dport, icmp: proto === 'icmp' ? 'echo-request' : undefined, ct };
  const out = forward(net, rng, from, pkt);

  if (out.local) {
    if (out.status === 'delivered') {
      const rtt = 0.02 + rng.next() * 0.02;
      if (proto === 'tcp') return { kind: 'reply', from: dst, ttl: origin.ttl0, rtt, tcp: listening(net, from, dst, dport) ? 'open' : 'closed' };
      if (proto === 'udp') return { kind: 'error', code: 'port', from: dst, rtt, final: true };
      return { kind: 'reply', from: dst, ttl: origin.ttl0, rtt, pmtu: out.pmtu };
    }
    if (out.status === 'frag') return { kind: 'local', code: 'mtu', mtu: out.mtu };
    if (out.status === 'eperm') return { kind: 'local', code: 'eperm' };
    if (out.status === 'host') return { kind: 'error', code: 'host', from: src, rtt: 3000, local: true };
    if (out.status === 'lost') return { kind: 'timeout' };
    return { kind: 'local', code: out.status };
  }
  if (['lost', 'dropped', 'filtered'].includes(out.status)) return { kind: 'timeout', pmtu: out.pmtu };

  // Хто відповідає, з якої адреси і яким пакетом.
  const responder = out.node;
  let back;
  let result;
  if (out.status === 'delivered' || (out.status === 'reject' && proto === 'tcp')) {
    if (proto === 'icmp') {
      back = { src: dst, proto: 'icmp', icmp: 'echo-reply', ct: 'established' };
      result = { kind: 'reply', from: dst };
    } else if (proto === 'tcp') {
      // RST на відхилений SYN надсилають від імені одержувача.
      const open = out.status === 'delivered' && listening(net, responder, dst, dport);
      back = { src: dst, proto: 'tcp', sport: dport, dport: sport, ct: 'established' };
      result = { kind: 'reply', from: dst, tcp: open ? 'open' : 'closed' };
    } else {
      back = { src: dst, proto: 'icmp', icmp: 'port-unreachable', ct: 'related' };
      result = { kind: 'error', code: 'port', from: dst, final: true };
    }
  } else {
    const code = out.status === 'reject' ? 'port' : out.status;
    const from2 = replySrc(net, responder, src);
    if (from2 === null) return { kind: 'timeout', pmtu: out.pmtu };
    back = { src: from2, proto: 'icmp', icmp: ERR_ICMP[code], ct: 'related' };
    result = { kind: 'error', code, from: from2 };
    if (code === 'frag') result.mtu = out.mtu;
  }
  const ret = forward(net, rng, responder, { ...back, dst: src, ttl: net.node(responder).ttl0, size: 84, df: false });
  if (ret.status !== 'delivered' || ret.node !== from) return { kind: 'timeout', pmtu: out.pmtu };
  const rtt = out.delay + ret.delay + PROCESS_MS;
  return { ...result, ttl: ret.ttl, rtt: out.status === 'host' ? rtt + 3000 : rtt, pmtu: out.pmtu };
}

// Передавання великого пакета (наприклад, даних сторінки) від вузла from до dst з DF.
// Якщо по дорозі MTU менший і повідомлення «Frag needed» доходить назад, розмір зменшують
// (визначення MTU шляху) і пробують знову; якщо не доходить, передача зависає («чорна діра»).
export function bulk(net, rng, from, { dst, size, proto = 'tcp', sport, dport }) {
  let s = size;
  for (let k = 0; k < 6; k++) {
    const res = probe(net, rng, from, { dst, size: s, df: true, proto, sport, dport, ct: 'established', ttl: net.node(from).ttl0 });
    if (res.kind === 'reply') return { ok: true, size: s, rtt: res.rtt };
    if (res.kind === 'error' && res.code === 'frag' && res.mtu < s) {
      s = res.mtu;
      continue;
    }
    if (res.kind === 'local' && res.code === 'mtu' && res.mtu < s) {
      s = res.mtu;
      continue;
    }
    return { ok: false, res };
  }
  return { ok: false };
}

export function fmtMs(ms) {
  if (ms < 1) return ms.toFixed(3);
  if (ms < 10) return ms.toFixed(2);
  if (ms < 100) return ms.toFixed(1);
  return String(Math.round(ms));
}

export { fmtIPv4 };
