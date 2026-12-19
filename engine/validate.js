// Перевірка сценарію: структура і логіка мережі.
// Використання: node engine/validate.js <scenario.json> [...]

import { parseCIDR, parseIPv4, parseDst, network, broadcast, inPrefix, fmtIPv4 } from './ip.js';
import { NODE_KINDS, normIface, normRoute, normLink } from './model.js';
import { ICONS } from './mapview.js';
import { ACTIONS, CHAINS, PROTOS, ICMP_TYPES, STATES } from './filter.js';

// Поля, які видали б відповідь через DevTools (розділ 5.5 специфікації).
const FORBIDDEN_KEYS = ['fault', 'faults', 'rogue', 'expected', 'answer', 'answers', 'correct', 'solution', 'key', 'keys', 'hint_answer'];
const TOP_KEYS = ['schema', 'title', 'student', 'seed', 'start', 'brief', 'nodes', 'links', 'filters', 'dns', 'map', 'tasks', 'commands'];
const NODE_KEYS = ['kind', 'icon', 'hostname', 'os', 'user', 'login', 'forward', 'ttl', 'extra_ms', 'internet_services', 'ifaces', 'routes', 'services', 'files'];
const SERVICE_KEYS = ['port', 'proto', 'name', 'banner', 'listen', 'http', 'process'];
const RULE_KEYS = ['action', 'chain', 'proto', 'src', 'dst', 'src_port', 'dst_port', 'in', 'out', 'icmp_type', 'state', 'log', 'comment'];
const MAP_MODES = ['full', 'discovered', 'none'];

export function validate(raw) {
  const errors = [];
  const warnings = [];
  const err = (where, msg) => errors.push(`${where}: ${msg}`);
  const warn = (where, msg) => warnings.push(`${where}: ${msg}`);

  const scanForbidden = (v, path) => {
    if (Array.isArray(v)) v.forEach((x, i) => scanForbidden(x, `${path}[${i}]`));
    else if (v && typeof v === 'object') {
      for (const [k, x] of Object.entries(v)) {
        if (FORBIDDEN_KEYS.includes(k.toLowerCase())) err(`${path}.${k}`, 'заборонене поле: воно видасть відповідь через DevTools');
        scanForbidden(x, `${path}.${k}`);
      }
    }
  };

  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return { errors: ['сценарій має бути об\'єктом'], warnings };
  scanForbidden(raw, '$');
  if (raw.schema !== 1) err('schema', 'очікується 1');
  if (raw.brief != null && typeof raw.brief !== 'string') err('brief', 'опис ситуації має бути текстом');
  if (typeof raw.brief === 'string' && raw.brief.includes('\u2014')) warn('brief', 'довге тире в тексті для студентів');
  for (const k of Object.keys(raw)) if (!TOP_KEYS.includes(k)) warn(k, 'невідоме поле верхнього рівня');
  if (!raw.nodes || typeof raw.nodes !== 'object' || !Object.keys(raw.nodes).length) {
    err('nodes', 'немає жодного вузла');
    return { errors, warnings };
  }
  if (!raw.start || !raw.nodes[raw.start]) err('start', `вузол «${raw.start}» не існує`);

  const owners = new Map(); // ip -> "node.iface"
  const ifaceSet = new Set();
  const nodesN = {};

  for (const [id, n] of Object.entries(raw.nodes)) {
    const w = `nodes.${id}`;
    if (!/^[a-z][a-z0-9-]*$/.test(id)) err(w, 'ідентифікатор вузла: малі латинські літери, цифри, дефіс');
    if (!n || typeof n !== 'object') { err(w, 'вузол має бути об\'єктом'); continue; }
    for (const k of Object.keys(n)) if (!NODE_KEYS.includes(k)) warn(`${w}.${k}`, 'невідоме поле вузла');
    const kind = n.kind ?? 'host';
    if (!NODE_KINDS.includes(kind)) err(`${w}.kind`, `невідомий тип «${kind}», можливі: ${NODE_KINDS.join(', ')}`);
    if (n.icon != null && !ICONS.includes(n.icon)) err(`${w}.icon`, `невідомий значок «${n.icon}», можливі: ${ICONS.join(', ')}`);

    const ifs = {};
    for (const [name, v] of Object.entries(n.ifaces ?? {})) {
      const wi = `${w}.ifaces.${name}`;
      if (name === 'lo') { err(wi, 'lo додається автоматично'); continue; }
      if (!/^[a-z][a-z0-9.\-]*$/.test(name)) err(wi, 'недопустима назва інтерфейсу');
      if (v != null && typeof v !== 'string' && typeof v !== 'object') { err(wi, 'очікується рядок адреси або об\'єкт'); continue; }
      const addr = typeof v === 'string' ? v : v?.addr;
      if (addr != null) {
        const c = parseCIDR(addr);
        if (!c || !String(addr).includes('/')) { err(wi, `адреса «${addr}» не у форматі a.b.c.d/маска`); continue; }
        if (c.len < 31 && (c.ip === network(c.ip, c.len) || c.ip === broadcast(c.ip, c.len))) {
          err(wi, `${addr}: це адреса мережі або широкомовна адреса, а не вузла`);
        }
        if (owners.has(c.ip)) err(wi, `адреса ${fmtIPv4(c.ip)} вже є на ${owners.get(c.ip)}`);
        owners.set(c.ip, `${id}.${name}`);
      }
      const i = normIface(name, v);
      if (typeof i.mtu !== 'number' || i.mtu < 68 || i.mtu > 65535) err(`${wi}.mtu`, 'MTU має бути числом від 68 до 65535');
      if (i.mac && !/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(i.mac)) err(`${wi}.mac`, 'MAC у форматі aa:bb:cc:dd:ee:ff');
      ifs[name] = i;
      ifaceSet.add(`${id}.${name}`);
    }
    if (kind !== 'switch' && kind !== 'cloud' && !Object.values(ifs).some((i) => i.ip !== null)) {
      warn(w, 'вузол без жодної IP-адреси');
    }
    nodesN[id] = ifs;

    const seen = new Set();
    (n.routes ?? []).forEach((rv, k) => {
      const wr = `${w}.routes[${k}]`;
      const dstRaw = Array.isArray(rv) ? rv[0] : rv?.dst;
      const d = parseDst(String(dstRaw));
      if (!d) { err(wr, `«${dstRaw}» не є мережею (очікується a.b.c.d/маска або default)`); return; }
      if (d.error) { err(wr, `«${dstRaw}»: вузлова частина не нульова, мабуть ${fmtIPv4(d.net)}/${d.len}`); return; }
      const r = normRoute(rv);
      const viaRaw = Array.isArray(rv) ? rv[1] : rv?.via;
      if (viaRaw != null && r.via === null) { err(wr, `via «${viaRaw}» не є адресою IPv4`); return; }
      if (r.dev && !ifs[r.dev]) err(wr, `інтерфейсу ${r.dev} немає`);
      if (r.via === null && !r.dev) err(wr, 'потрібен via або dev');
      if (r.via !== null) {
        const dev = Object.values(ifs).find((i) => i.ip !== null && inPrefix(r.via, network(i.ip, i.len), i.len));
        if (!dev) err(wr, `наступний вузол ${fmtIPv4(r.via)} не лежить у жодній під'єднаній мережі вузла`);
        else if (dev.ip === r.via) err(wr, `наступний вузол ${fmtIPv4(r.via)} є власною адресою`);
        else if (r.dev && r.dev !== dev.name) err(wr, `${fmtIPv4(r.via)} лежить у мережі ${dev.name}, а не ${r.dev}`);
      }
      const sig = `${r.net}/${r.len}/${r.metric}`;
      if (seen.has(sig)) err(wr, `маршрут ${dstRaw} з такою метрикою вже є`);
      seen.add(sig);
    });

    (n.services ?? []).forEach((s, k) => {
      const ws = `${w}.services[${k}]`;
      for (const key of Object.keys(s ?? {})) if (!SERVICE_KEYS.includes(key)) warn(`${ws}.${key}`, 'невідоме поле служби');
      if (s?.http?.status != null && !Number.isInteger(s.http.status)) err(`${ws}.http.status`, 'код відповіді: ціле число, наприклад 200');
      if (!Number.isInteger(s?.port) || s.port < 1 || s.port > 65535) err(ws, 'port: ціле від 1 до 65535');
      if (!['tcp', 'udp'].includes(s?.proto ?? 'tcp')) err(ws, 'proto: tcp або udp');
      if (s?.listen != null) {
        const l = parseIPv4(String(s.listen));
        const own = Object.values(ifs).some((i) => i.ip === l);
        if (l === null || !(own || s.listen === '0.0.0.0' || s.listen.startsWith('127.'))) {
          err(ws, `listen ${s.listen}: має бути власна адреса, 127.0.0.1 або 0.0.0.0`);
        }
      }
    });

    for (const [p, f] of Object.entries(n.files ?? {})) {
      if (!p.startsWith('/')) err(`${w}.files`, `шлях «${p}» має починатися з /`);
      if (typeof f !== 'string') err(`${w}.files.${p}`, 'вміст файлу має бути рядком (генератор підставляє файли заздалегідь)');
    }
  }

  const used = new Map();
  (raw.links ?? []).forEach((lv, k) => {
    const wl = `links[${k}]`;
    const l = normLink(lv);
    for (const end of [l.a, l.b]) {
      if (typeof end !== 'string' || !ifaceSet.has(end)) { err(wl, `кінця «${end}» немає (формат вузол.інтерфейс)`); continue; }
      if (used.has(end)) err(wl, `${end} вже під'єднано в ${used.get(end)}`);
      used.set(end, wl);
    }
    if (l.a === l.b) err(wl, 'канал з інтерфейсу на самого себе');
    if (typeof l.loss !== 'number' || l.loss < 0 || l.loss > 1) err(`${wl}.loss`, 'частка втрат від 0 до 1, наприклад 0.1');
    if (typeof l.delay_ms !== 'number' || l.delay_ms < 0) err(`${wl}.delay_ms`, 'затримка в мс, не від\'ємна');
    if (typeof l.jitter_ms !== 'number' || l.jitter_ms < 0) err(`${wl}.jitter_ms`, 'розкид у мс, не від\'ємний');
    // Обидва кінці з адресами мають бути в одній мережі (комутатор без адрес пропускаємо).
    const [an, ai] = String(l.a).split('.');
    const [bn, bi] = String(l.b).split('.');
    const A = nodesN[an]?.[ai];
    const B = nodesN[bn]?.[bi];
    if (A?.ip != null && B?.ip != null && !inPrefix(B.ip, network(A.ip, A.len), A.len)) {
      warn(wl, `${l.a} і ${l.b} у різних мережах`);
    }
  });
  for (const id of ifaceSet) {
    const [n, i] = id.split('.');
    const kind = raw.nodes[n].kind ?? 'host';
    if (!used.has(id) && nodesN[n][i].type === 'ether' && kind !== 'switch') warn(id, 'інтерфейс ні до чого не під\'єднано (стан NO-CARRIER)');
  }

  for (const [name, v] of Object.entries(raw.dns ?? {})) {
    if (parseIPv4(String(v)) === null) err(`dns.${name}`, `«${v}» не є адресою IPv4`);
  }
  for (const [n, f] of Object.entries(raw.filters ?? {})) {
    const wf = `filters.${n}`;
    if (!raw.nodes[n]) err(wf, 'вузла немає');
    const rules = Array.isArray(f) ? f : f?.rules ?? [];
    if (!Array.isArray(f)) {
      if (f?.policy && !['accept', 'drop'].includes(f.policy)) err(`${wf}.policy`, 'accept або drop');
      if (f?.output_policy && !['accept', 'drop'].includes(f.output_policy)) err(`${wf}.output_policy`, 'accept або drop');
      if (!Array.isArray(rules)) { err(`${wf}.rules`, 'має бути списком'); continue; }
    }
    const ifs = nodesN[n] ?? {};
    rules.forEach((r, k) => {
      const wr = `${wf}[${k}]`;
      if (!r || typeof r !== 'object') { err(wr, 'правило має бути об\'єктом'); return; }
      for (const key of Object.keys(r)) if (!RULE_KEYS.includes(key)) err(`${wr}.${key}`, `невідоме поле правила; можливі: ${RULE_KEYS.join(', ')}`);
      if (!ACTIONS.includes(r.action ?? 'accept')) err(`${wr}.action`, ACTIONS.join(' | '));
      for (const c of [].concat(r.chain ?? [])) if (!CHAINS.includes(c)) err(`${wr}.chain`, CHAINS.join(' | '));
      if (r.proto && !PROTOS.includes(r.proto)) err(`${wr}.proto`, PROTOS.join(' | '));
      for (const key of ['src', 'dst']) if (r[key] != null && !parseCIDR(String(r[key]))) err(`${wr}.${key}`, 'мережа a.b.c.d/маска або адреса');
      for (const key of ['src_port', 'dst_port']) {
        for (const p of [].concat(r[key] ?? [])) {
          const m = /^(\d+)(?:\s*-\s*(\d+))?$/.exec(String(p));
          if (!m || Number(m[1]) < 1 || Number(m[2] ?? m[1]) > 65535) err(`${wr}.${key}`, `«${p}»: порт 1-65535 або діапазон "a-b"`);
        }
        if (r[key] != null && !['tcp', 'udp'].includes(r.proto)) err(`${wr}.${key}`, 'порти мають сенс лише з proto: tcp або udp');
      }
      for (const key of ['in', 'out']) if (r[key] && !ifs[r[key]]) err(`${wr}.${key}`, `інтерфейсу ${r[key]} на вузлі немає`);
      if (r.icmp_type && !ICMP_TYPES.includes(r.icmp_type)) err(`${wr}.icmp_type`, ICMP_TYPES.join(' | '));
      if (r.icmp_type && r.proto && r.proto !== 'icmp') err(`${wr}.icmp_type`, 'лише з proto: icmp');
      for (const st of [].concat(r.state ?? [])) if (!STATES.includes(st)) err(`${wr}.state`, STATES.join(' | '));
    });
  }

  if (raw.map) {
    if (raw.map.mode && !MAP_MODES.includes(raw.map.mode)) err('map.mode', `можливі: ${MAP_MODES.join(', ')}`);
    for (const n of raw.map.known ?? []) if (!raw.nodes[n]) err('map.known', `вузла ${n} немає`);
    for (const n of Object.keys(raw.map.pos ?? {})) if (!raw.nodes[n]) err('map.pos', `вузла ${n} немає`);
  }
  const tids = new Set();
  (raw.tasks ?? []).forEach((t, k) => {
    if (!t?.id || !t?.text) err(`tasks[${k}]`, 'потрібні id і text');
    if (t?.steps != null && !(Array.isArray(t.steps) && t.steps.every((x) => typeof x === 'string'))) err(`tasks[${k}].steps`, 'список рядків');
    if (/\u2014/.test(JSON.stringify(t ?? {}))) warn(`tasks[${k}]`, 'довге тире в тексті для студентів');
    for (const key of Object.keys(t ?? {})) if (!['id', 'title', 'text', 'steps', 'report', 'hint'].includes(key)) warn(`tasks[${k}].${key}`, 'невідоме поле завдання');
    else if (tids.has(t.id)) err(`tasks[${k}]`, `id ${t.id} повторюється`);
    tids.add(t?.id);
  });

  return { errors, warnings };
}

// CLI
const isCli = typeof process !== 'undefined' && process.argv?.[1] && /validate\.js$/.test(process.argv[1]);
if (isCli) {
  const { readFileSync } = await import('node:fs');
  const files = process.argv.slice(2);
  if (!files.length) {
    console.error('використання: node engine/validate.js <scenario.json> [...]');
    process.exit(2);
  }
  let bad = 0;
  for (const f of files) {
    let raw;
    try { raw = JSON.parse(readFileSync(f, 'utf8')); } catch (e) { console.log(`${f}: не JSON: ${e.message}`); bad++; continue; }
    const { errors, warnings } = validate(raw);
    for (const e of errors) console.log(`${f}: ПОМИЛКА ${e}`);
    for (const w of warnings) console.log(`${f}: увага ${w}`);
    if (!errors.length) console.log(`${f}: ок${warnings.length ? `, попереджень ${warnings.length}` : ''}`);
    bad += errors.length ? 1 : 0;
  }
  process.exit(bad ? 1 : 0);
}
