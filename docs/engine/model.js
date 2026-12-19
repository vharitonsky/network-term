// Модель мережі: нормалізація сценарію і вибір маршруту.
// Сценарій (JSON) може використовувати скорочені форми; тут вони
// перетворюються на повні об'єкти. Перевірку робить validate.js.

import { parseCIDR, parseIPv4, parseDst, network, broadcast, inPrefix, fnv1a, fmtIPv4, isPrivate } from './ip.js';
import { normFilter } from './filter.js';
import { SSH_SERVICE, INTERNET_SERVICES } from './services.js';

export const NODE_KINDS = ['host', 'router', 'server', 'switch', 'cloud'];
export const DEFAULT_MTU = 1500;
export const INITIAL_TTL = { linux: 64, windows: 128, ios: 255 };

// Інтерфейс: "a.b.c.d/len" | null | {addr, mtu, up, mac, type}
export function normIface(name, v) {
  const o = typeof v === 'string' ? { addr: v } : v == null ? {} : { ...v };
  const c = o.addr ? parseCIDR(o.addr) : null;
  const type = o.type ?? (name === 'lo' ? 'loopback' : /^(tun|wg|gre)/.test(name) ? 'tunnel' : 'ether');
  return {
    name,
    type,
    ip: c ? c.ip : null,
    len: c ? c.len : null,
    mtu: o.mtu ?? (type === 'loopback' ? 65536 : DEFAULT_MTU),
    up: o.up ?? true,
    mac: o.mac ?? null,
  };
}

// Маршрут: [dst, via] | [dst, via, dev] | {dst, via, dev, metric, proto}
export function normRoute(v) {
  const o = Array.isArray(v) ? { dst: v[0], via: v[1] ?? null, dev: v[2] ?? null } : { ...v };
  const d = parseDst(String(o.dst));
  return {
    dst: o.dst,
    net: d && !d.error ? d.net : null,
    len: d && !d.error ? d.len : null,
    via: o.via != null ? parseIPv4(String(o.via)) : null,
    dev: o.dev ?? null,
    metric: o.metric ?? 0,
    proto: o.proto ?? null,
  };
}

// Канал: [a, b] | {a, b, delay_ms, jitter_ms, loss}
export function normLink(v) {
  const o = Array.isArray(v) ? { a: v[0], b: v[1] } : { ...v };
  const delay = o.delay_ms ?? 0.2;
  // Без явного розкиду час усе одно трохи «гуляє»: 10 % від затримки.
  return { a: o.a, b: o.b, delay_ms: delay, jitter_ms: o.jitter_ms ?? delay * 0.1, loss: o.loss ?? 0 };
}

function macFor(seed, node, iface) {
  const h = fnv1a(`${seed}|${node}|${iface}`);
  const b = [0x52, 0x54, 0x00, (h >>> 16) & 255, (h >>> 8) & 255, h & 255];
  return b.map((x) => x.toString(16).padStart(2, '0')).join(':');
}

function withSsh(n) {
  const list = (n.services ?? []).map((s) => ({ proto: 'tcp', ...s }));
  if (n.login && !list.some((s) => s.port === 22 && s.proto === 'tcp')) list.unshift({ ...SSH_SERVICE });
  return list;
}

export class Net {
  constructor(raw) {
    this.raw = structuredClone(raw);
    this.seed = String(raw.seed ?? raw.student ?? 'demo');
    this.start = raw.start;
    this.nodes = {};
    for (const [id, n] of Object.entries(raw.nodes)) {
      const kind = n.kind ?? 'host';
      const ifaces = { lo: normIface('lo', '127.0.0.1/8') };
      for (const [name, v] of Object.entries(n.ifaces ?? {})) ifaces[name] = normIface(name, v);
      for (const i of Object.values(ifaces)) {
        if (!i.mac) i.mac = i.type === 'loopback' ? '00:00:00:00:00:00' : macFor(this.seed, id, i.name);
      }
      this.nodes[id] = {
        id,
        kind,
        hostname: n.hostname ?? id,
        icon: n.icon ?? null,
        os: n.os ?? 'linux',
        login: n.login ?? false,
        // Хто працює в шелі цього вузла: на маршрутизаторі й сервері root, на робочій станції user.
        user: n.user ?? (kind === 'router' || kind === 'server' ? 'root' : 'user'),
        ifaces,
        routes: (n.routes ?? []).map(normRoute),
        // Вхід через ssh (login: true) означає службу ssh на порту 22, якщо її не описано окремо.
        services: withSsh(n),
        // Для «хмари»: служби віддалених вузлів інтернету.
        internetServices: kind === 'cloud' ? n.internet_services ?? INTERNET_SERVICES : [],
        files: { ...(n.files ?? {}) },
        // Чи пересилає вузол чужі пакети (ip_forward). Маршрутизатор і «хмара» так, решта ні.
        forward: n.forward ?? (kind === 'router' || kind === 'cloud'),
        // Початковий TTL відповідей залежить від ОС.
        ttl0: n.ttl ?? INITIAL_TTL[n.os ?? 'linux'] ?? 64,
        neigh: new Map(), // ip -> {dev, mac, state}
        // Для «хмари»: додаткова затримка інтернету до віддаленого вузла.
        extra_ms: n.extra_ms ?? (kind === 'cloud' ? 15 : 0),
      };
    }
    this.links = (raw.links ?? []).map(normLink);
    this.linkIndex = new Map();
    for (const l of this.links) {
      this.linkIndex.set(l.a, l);
      this.linkIndex.set(l.b, l);
    }
    this.filters = Object.fromEntries(Object.entries(raw.filters ?? {}).map(([k, v]) => [k, normFilter(v)]));
    this.dns = raw.dns ?? {};
    this.tasks = raw.tasks ?? [];
    this.map = raw.map ?? { mode: 'discovered' };
    this.commands = raw.commands ?? null;
    // Статичні маршрути без dev прив'язуємо до інтерфейсу, у мережі якого лежить via.
    for (const n of Object.values(this.nodes)) for (const r of n.routes) this.bindDev(n, r);
  }

  node(id) {
    const n = this.nodes[id];
    if (!n) throw new Error(`немає вузла ${id}`);
    return n;
  }

  // Інтерфейс має несучу, якщо до нього під'єднано канал і обидва кінці ввімкнено.
  carrier(nodeId, ifname) {
    const i = this.nodes[nodeId].ifaces[ifname];
    if (i.type === 'loopback') return i.up;
    if (i.type === 'tunnel') return i.up;
    const l = this.linkIndex.get(`${nodeId}.${ifname}`);
    if (!l || !i.up) return false;
    const other = l.a === `${nodeId}.${ifname}` ? l.b : l.a;
    const [on, oi] = other.split('.');
    return Boolean(this.nodes[on]?.ifaces[oi]?.up);
  }

  ifaceUsable(nodeId, ifname) {
    const i = this.nodes[nodeId].ifaces[ifname];
    return Boolean(i && i.up && i.ip !== null && this.carrier(nodeId, ifname));
  }

  // Інтерфейс, через мережу якого досяжна адреса gw.
  connectedIface(n, gw) {
    for (const i of Object.values(n.ifaces)) {
      if (i.type === 'loopback' || i.ip === null) continue;
      if (inPrefix(gw, network(i.ip, i.len), i.len)) return i.name;
    }
    return null;
  }

  bindDev(n, r) {
    if (!r.dev && r.via !== null) r.dev = this.connectedIface(n, r.via);
  }

  // Маршрути ядра для під'єднаних мереж.
  kernelRoutes(nodeId) {
    const n = this.nodes[nodeId];
    const out = [];
    for (const i of Object.values(n.ifaces)) {
      if (i.type === 'loopback' || i.ip === null || !this.ifaceUsable(nodeId, i.name)) continue;
      if (i.len === 32) continue;
      out.push({ net: network(i.ip, i.len), len: i.len, via: null, dev: i.name, metric: 0, proto: 'kernel', src: i.ip });
    }
    return out;
  }

  // Повна таблиця main у порядку виводу `ip route`.
  routeTable(nodeId) {
    const n = this.nodes[nodeId];
    const statics = n.routes
      .filter((r) => r.net !== null && r.dev && this.ifaceUsable(nodeId, r.dev))
      .map((r) => ({ ...r }));
    const all = [...statics, ...this.kernelRoutes(nodeId)];
    return all.sort((x, y) => {
      if ((x.len === 0) !== (y.len === 0)) return x.len === 0 ? -1 : 1;
      return x.net - y.net || x.len - y.len || x.metric - y.metric;
    });
  }

  // Вузол, якому належить адреса (без lo), або null.
  // «Хмара» приймає пакет для чужої адреси інтернету (а не для власного інтерфейсу).
  isForeign(nodeId, ip) {
    const n = this.nodes[nodeId];
    return n.kind === 'cloud' && !Object.values(n.ifaces).some((i) => i.ip === ip);
  }

  ownerOf(ip) {
    for (const n of Object.values(this.nodes)) {
      for (const i of Object.values(n.ifaces)) if (i.type !== 'loopback' && i.ip === ip) return n.id;
    }
    return null;
  }

  isLocal(nodeId, ip) {
    const n = this.nodes[nodeId];
    // «Хмара» відповідає за весь інтернет: усі адреси, яких немає в мережі заняття.
    if (n.kind === 'cloud' && !isPrivate(ip) && this.ownerOf(ip) === null) return true;
    if ((ip >>> 24) === 127) return n.ifaces.lo.up;
    return Object.values(n.ifaces).some((i) => i.ip === ip && i.up);
  }

  // Вибір маршруту: найдовша маска, потім менша метрика.
  // Повертає {type:'local'|'unicast', route, dev, via, src} або null.
  lookup(nodeId, dst) {
    const n = this.nodes[nodeId];
    if (this.isLocal(nodeId, dst)) return { type: 'local', dev: 'lo', via: null, src: dst };
    let best = null;
    for (const r of this.routeTable(nodeId)) {
      if (!inPrefix(dst, r.net, r.len)) continue;
      if (!best || r.len > best.len || (r.len === best.len && r.metric < best.metric)) best = r;
    }
    if (!best && n.kind === 'cloud' && !(isPrivate(dst) && this.ownerOf(dst) === null)) {
      // Інтернет знає шлях назад: усе, чого немає в таблиці, повертаємо сусідові.
      for (const i of Object.values(n.ifaces)) {
        if (i.type === 'loopback' || !this.ifaceUsable(nodeId, i.name)) continue;
        const peer = this.l2Peers(nodeId, i.name).find((p) => p.ip !== null);
        if (peer) return { type: 'unicast', route: null, dev: i.name, via: peer.ip, src: i.ip };
      }
    }
    if (!best) return null;
    const src = n.ifaces[best.dev].ip;
    return { type: 'unicast', route: best, dev: best.dev, via: best.via, src };
  }

  // Кінець каналу з боку іншого вузла.
  peerEnd(end) {
    const l = this.linkIndex.get(end);
    if (!l) return null;
    return { end: l.a === end ? l.b : l.a, link: l };
  }

  // Усі адресовані інтерфейси в тому самому сегменті L2, що й (nodeId, ifname):
  // через канали і комутатори. Для кожного: {node, iface, ip, mac, links}.
  l2Peers(nodeId, ifname) {
    const start = `${nodeId}.${ifname}`;
    const out = [];
    const seen = new Set([start]);
    const queue = [{ end: start, links: [] }];
    while (queue.length) {
      const { end, links } = queue.shift();
      const p = this.peerEnd(end);
      if (!p || seen.has(p.end)) continue;
      seen.add(p.end);
      const [pn, pi] = p.end.split('.');
      const node = this.nodes[pn];
      const iface = node?.ifaces[pi];
      if (!iface || !iface.up) continue;
      const path = [...links, p.link];
      if (node.kind === 'switch') {
        for (const other of Object.values(node.ifaces)) {
          const e = `${pn}.${other.name}`;
          if (other.type === 'loopback' || !other.up || seen.has(e)) continue;
          seen.add(e);
          queue.push({ end: e, links: path });
        }
      } else {
        out.push({ node: pn, iface: pi, ip: iface.ip, mac: iface.mac, links: path });
      }
    }
    return out;
  }

  // ARP: хто в сегменті інтерфейсу dev має адресу ip.
  resolve(nodeId, dev, ip) {
    if (!this.ifaceUsable(nodeId, dev)) return null;
    return this.l2Peers(nodeId, dev).find((p) => p.ip === ip) ?? null;
  }

  // Зміна таблиці. Повертає null або код помилки.
  addRoute(nodeId, spec) {
    const n = this.nodes[nodeId];
    const r = normRoute(spec);
    if (r.dev && !n.ifaces[r.dev]) return 'no-dev';
    if (r.via !== null) {
      if (this.isLocal(nodeId, r.via)) return 'bad-gw';
      const dev = this.connectedIface(n, r.via);
      if (!dev || (r.dev && r.dev !== dev) || !this.ifaceUsable(nodeId, dev)) return 'bad-gw';
      r.dev = dev;
    } else if (!r.dev) return 'no-gw';
    const dup = n.routes.find((x) => x.net === r.net && x.len === r.len && x.metric === r.metric);
    if (dup) return 'exists';
    n.routes.push(r);
    return null;
  }

  delRoute(nodeId, spec) {
    const n = this.nodes[nodeId];
    const r = normRoute(spec);
    const idx = n.routes.findIndex(
      (x) => x.net === r.net && x.len === r.len && (r.via === null || x.via === r.via) && (!r.dev || x.dev === r.dev),
    );
    if (idx < 0) return 'no-such';
    n.routes.splice(idx, 1);
    return null;
  }
}

export function ifaceBrd(i) {
  return i.len < 31 ? fmtIPv4(broadcast(i.ip, i.len)) : null;
}
