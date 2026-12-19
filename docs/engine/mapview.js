// Дані для вкладки «Схема»: які вузли й зв'язки показати і де їх розмістити.
// Чиста функція від стану шелу, без DOM.
//
// Режими (scenario.map.mode):
//   full        усе одразу, з комутаторами і фізичними каналами;
//   discovered  лише вузли, про які студент дізнався (відповіли на ping, traceroute,
//               з'явилися в ip neigh, на них заходили через ssh), і зв'язки між ними
//               на рівні мереж (комутатори не показуються, вони не мають адрес);
//   none        схеми немає.

import { fmtIPv4, network } from './ip.js';

export const KIND_LABEL = {
  host: 'комп\'ютер',
  router: 'маршрутизатор',
  switch: 'комутатор',
  server: 'сервер',
  cloud: 'інтернет (провайдер)',
};

// Значок вузла (поле icon) уточнює тип: принтер є вузлом host, але з іншим значком.
export const ICONS = ['host', 'router', 'switch', 'server', 'cloud', 'printer', 'laptop', 'phone', 'ap', 'camera'];
export const ICON_LABEL = {
  printer: 'принтер',
  laptop: 'ноутбук',
  phone: 'телефон',
  ap: 'точка доступу Wi-Fi',
  camera: 'камера',
};

export const STEP_X = 120;
export const STEP_Y = 150;

function addrsOf(net, id, { full, seen }) {
  const n = net.node(id);
  const out = [];
  for (const i of Object.values(n.ifaces)) {
    if (i.type === 'loopback' || i.ip === null) continue;
    if (full) out.push({ iface: i.name, addr: `${fmtIPv4(i.ip)}/${i.len}`, ip: i.ip });
    else if (seen.has(i.ip)) out.push({ iface: null, addr: fmtIPv4(i.ip), ip: i.ip });
  }
  return out;
}

// Вузли, про які студент знає.
export function discoveredNodes(shell) {
  const net = shell.net;
  const ids = new Set(net.map.known ?? []);
  ids.add(net.start);
  ids.add(shell.nodeId);
  for (const id of shell.visited ?? []) ids.add(id);
  for (const ip of shell.seen) {
    const owner = net.ownerOf(ip);
    if (owner) ids.add(owner);
    else {
      // Чужа адреса інтернету: її «представляє» вузол-хмара.
      const cloud = Object.values(net.nodes).find((n) => n.kind === 'cloud');
      if (cloud) ids.add(cloud.id);
    }
  }
  return [...ids].filter((id) => net.nodes[id] && net.nodes[id].kind !== 'switch');
}

// Мережі (сегменти L2) між відомими вузлами. Два вузли з'єднуються лінією напряму,
// три й більше через точку мережі (як шина), щоб не малювати лінію між кожною парою.
function l3Segments(net, ids) {
  const want = new Set(ids);
  const segs = new Map();
  for (const id of ids) {
    for (const i of Object.values(net.node(id).ifaces)) {
      if (i.type === 'loopback' || i.ip === null || !i.up) continue;
      const members = [{ node: id, ip: i.ip }];
      for (const p of net.l2Peers(id, i.name)) if (want.has(p.node) && p.node !== id) members.push({ node: p.node, ip: p.ip });
      if (members.length < 2) continue;
      members.sort((x, y) => x.node.localeCompare(y.node) || x.ip - y.ip);
      const prefix = `${fmtIPv4(network(i.ip, i.len))}/${i.len}`;
      const key = `${prefix}|${members.map((m) => m.node).join(',')}`;
      if (!segs.has(key)) segs.set(key, { prefix, members });
    }
  }
  return [...segs.values()];
}

function physicalEdges(net) {
  return net.links.map((l) => {
    const [an, ai] = l.a.split('.');
    const [bn, bi] = l.b.split('.');
    const A = net.node(an).ifaces[ai];
    const B = net.node(bn).ifaces[bi];
    const prefix = A.ip !== null ? `${fmtIPv4(network(A.ip, A.len))}/${A.len}` : B.ip !== null ? `${fmtIPv4(network(B.ip, B.len))}/${B.len}` : null;
    return { a: an, b: bn, aIf: ai, bIf: bi, aIp: A.ip, bIp: B.ip, prefix, delay_ms: l.delay_ms, loss: l.loss };
  });
}

// Розкладка шарами від стартового вузла: шар = відстань у переходах,
// порядок у шарі за середнім положенням сусідів з попереднього шару.
export function layout(ids, edges, root, pos) {
  const P = {};
  if (pos && ids.every((id) => pos[id])) {
    for (const id of ids) P[id] = { x: pos[id][0] * STEP_X, y: pos[id][1] * STEP_Y };
    return P;
  }
  const adj = new Map(ids.map((id) => [id, []]));
  for (const e of edges) {
    adj.get(e.a)?.push(e.b);
    adj.get(e.b)?.push(e.a);
  }
  const depth = new Map([[root, 0]]);
  const queue = [root];
  while (queue.length) {
    const v = queue.shift();
    for (const w of adj.get(v) ?? []) if (!depth.has(w)) { depth.set(w, depth.get(v) + 1); queue.push(w); }
  }
  const maxD = Math.max(0, ...depth.values());
  for (const id of ids) if (!depth.has(id)) depth.set(id, maxD + 1); // не з'єднані з відомою частиною
  const layers = [];
  for (const id of ids) (layers[depth.get(id)] ??= []).push(id);
  const order = new Map();
  layers.forEach((layer, d) => {
    if (d > 0) {
      const bary = (id) => {
        const ps = (adj.get(id) ?? []).filter((w) => depth.get(w) === d - 1).map((w) => order.get(w));
        return ps.length ? ps.reduce((a, b) => a + b, 0) / ps.length : Infinity;
      };
      layer.sort((x, y) => bary(x) - bary(y) || x.localeCompare(y));
    }
    layer.forEach((id, k) => order.set(id, k - (layer.length - 1) / 2));
  });
  for (const id of ids) P[id] = { x: order.get(id) * STEP_X, y: depth.get(id) * STEP_Y };
  return P;
}

export function mapView(shell) {
  const net = shell.net;
  const mode = net.map.mode ?? 'discovered';
  if (mode === 'none') return { mode, nodes: [], edges: [] };
  const full = mode === 'full';
  const visited = new Set([net.start, ...(shell.visited ?? [])]);
  const ids = full ? Object.keys(net.nodes) : discoveredNodes(shell);
  // Підпис кінця зв'язку: адреса, якщо студент її знає.
  const known = (id, ip) => ip !== null && ip !== undefined && (full || visited.has(id) || shell.seen.has(ip));
  const short = (ip) => `.${fmtIPv4(ip).split('.')[3]}`;

  let rawEdges;
  const hubs = [];
  if (full) {
    rawEdges = physicalEdges(net).map((e) => ({ ...e, showPrefix: true }));
  } else {
    rawEdges = [];
    for (const sg of l3Segments(net, ids)) {
      const showPrefix = sg.members.some((m) => visited.has(m.node));
      if (sg.members.length === 2) {
        const [m1, m2] = sg.members;
        rawEdges.push({ a: m1.node, b: m2.node, aIp: m1.ip, bIp: m2.ip, prefix: sg.prefix, showPrefix });
      } else {
        const hub = `seg:${sg.prefix}`;
        hubs.push({ id: hub, prefix: showPrefix ? sg.prefix : null });
        for (const m of sg.members) rawEdges.push({ a: m.node, b: hub, aIp: m.ip, bIp: null, prefix: null, showPrefix: false });
      }
    }
  }
  const allIds = [...ids, ...hubs.map((h) => h.id)];
  const P = layout(allIds, rawEdges, net.start, full ? net.map.pos : null);
  const nodes = ids.map((id) => {
    const n = net.node(id);
    return {
      id,
      kind: n.kind,
      icon: n.icon ?? n.kind,
      kindLabel: ICON_LABEL[n.icon] ?? KIND_LABEL[n.kind] ?? n.kind,
      name: n.hostname,
      addrs: addrsOf(net, id, { full: full || visited.has(id), seen: shell.seen }),
      current: id === shell.nodeId,
      visited: visited.has(id),
      services: full ? n.services.map((s) => ({ port: s.port, proto: s.proto ?? 'tcp', name: s.name ?? '' })) : [...(shell.ports?.get(id) ?? [])],
      ...P[id],
    };
  });
  for (const h of hubs) nodes.push({ id: h.id, kind: 'segment', icon: 'segment', name: h.prefix ?? '', addrs: [], hub: true, services: [], ...P[h.id] });
  const edges = rawEdges.map((e) => ({
    a: e.a,
    b: e.b,
    aLabel: known(e.a, e.aIp) ? short(e.aIp) : '',
    bLabel: known(e.b, e.bIp) ? short(e.bIp) : '',
    prefix: e.showPrefix ? e.prefix : null,
  }));
  return { mode, nodes, edges };
}
