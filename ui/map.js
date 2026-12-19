// Вкладка «Схема»: SVG зі зведення mapView, масштаб і зсув пальцями або мишею.

const NS = 'http://www.w3.org/2000/svg';

const svg = (tag, attrs = {}, ...kids) => {
  const e = document.createElementNS(NS, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const k of kids) e.append(k);
  return e;
};
const html = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids) e.append(k);
  return e;
};

// Значки вузлів, центр у (0, 0), розмір близько 40.
function icon(kind) {
  const g = svg('g', { class: `ic ic-${kind}` });
  if (kind === 'router') {
    g.append(svg('circle', { r: 17 }));
    g.append(svg('path', { d: 'M-9 -4 H7 M3 -8 L7 -4 L3 0 M9 4 H-7 M-3 0 L-7 4 L-3 8', class: 'ln' }));
  } else if (kind === 'switch') {
    g.append(svg('rect', { x: -20, y: -11, width: 40, height: 22, rx: 3 }));
    g.append(svg('path', { d: 'M-12 -4 H10 M6 -7 L10 -4 L6 -1 M12 4 H-10 M-6 1 L-10 4 L-6 7', class: 'ln' }));
  } else if (kind === 'server') {
    g.append(svg('rect', { x: -12, y: -18, width: 24, height: 36, rx: 3 }));
    g.append(svg('path', { d: 'M-7 -8 H7 M-7 0 H7 M-7 8 H7', class: 'ln' }));
  } else if (kind === 'printer') {
    g.append(svg('rect', { x: -10, y: -16, width: 20, height: 10, rx: 1 }));
    g.append(svg('rect', { x: -17, y: -7, width: 34, height: 15, rx: 3 }));
    g.append(svg('rect', { x: -10, y: 3, width: 20, height: 12, rx: 1 }));
    g.append(svg('path', { d: 'M-6 8 H6 M-6 11.5 H3 M11 -2 h2', class: 'ln' }));
  } else if (kind === 'laptop') {
    g.append(svg('rect', { x: -14, y: -14, width: 28, height: 19, rx: 2 }));
    g.append(svg('path', { d: 'M-19 9 H19 L16 13 H-16 Z' }));
  } else if (kind === 'phone') {
    g.append(svg('rect', { x: -9, y: -17, width: 18, height: 34, rx: 4 }));
    g.append(svg('path', { d: 'M-3 12 H3', class: 'ln' }));
  } else if (kind === 'ap') {
    g.append(svg('rect', { x: -16, y: 2, width: 32, height: 11, rx: 3 }));
    g.append(svg('path', { d: 'M-11 -5 A13 13 0 0 1 11 -5 M-6 -1 A7 7 0 0 1 6 -1 M0 2 V-1', class: 'ln' }));
  } else if (kind === 'camera') {
    g.append(svg('rect', { x: -16, y: -9, width: 24, height: 16, rx: 3 }));
    g.append(svg('path', { d: 'M8 -4 L17 -9 V7 L8 2 Z' }));
    g.append(svg('path', { d: 'M-8 7 V15 H0', class: 'ln' }));
  } else if (kind === 'cloud') {
    g.append(svg('path', { d: 'M-14 10 H14 A9 9 0 0 0 13 -7 A11 11 0 0 0 -6 -11 A9 9 0 0 0 -15 -2 A6 6 0 0 0 -14 10 Z' }));
  } else {
    g.append(svg('rect', { x: -17, y: -15, width: 34, height: 23, rx: 3 }));
    g.append(svg('path', { d: 'M-6 13 H6 M0 8 V13', class: 'ln' }));
  }
  return g;
}

export class MapView {
  constructor(root, { onSelect } = {}) {
    this.root = root;
    this.onSelect = onSelect;
    this.vb = null;
    this.selected = null;
    this.svg = svg('svg', { class: 'nt-svg', role: 'img', 'aria-label': 'Схема мережі' });
    this.layer = svg('g');
    this.svg.append(this.layer);
    const zoomBtn = (t, label, f) => {
      const b = html('button', { class: 'nt-zoom', type: 'button', 'aria-label': label, text: t });
      b.addEventListener('click', f);
      return b;
    };
    this.tools = html('div', { class: 'nt-map-tools' },
      zoomBtn('+', 'Збільшити', () => this.zoom(0.75)),
      zoomBtn('−', 'Зменшити', () => this.zoom(1.33)),
      zoomBtn('⤢', 'Вмістити все', () => this.fit()));
    this.note = html('p', { class: 'nt-map-note' });
    this.card = html('div', { class: 'nt-card', hidden: '' });
    this.wrap = html('div', { class: 'nt-map' }, this.svg, this.tools);
    root.replaceChildren(this.note, this.wrap, this.card);
    this.gestures();
  }

  render(view) {
    this.view = view;
    this.layer.replaceChildren();
    if (view.mode === 'discovered') {
      this.note.textContent = 'Тут з\'являються вузли, які ви знайшли: відповіли на ping чи traceroute, є в ip neigh, або ви заходили на них через ssh. Торкніться вузла, щоб побачити подробиці.';
    } else this.note.textContent = 'Схема мережі заняття. Торкніться вузла, щоб побачити подробиці.';

    // Зайняті прямокутники: значки, підписи вузлів і вже розміщені підписи ліній.
    const taken = [];
    const W = { name: 6.3, addr: 5.8, end: 5.5, pfx: 5.6 }; // приблизна ширина символу
    const hit = (r) => taken.some((t) => r.x < t.x + t.w && t.x < r.x + r.w && r.y < t.y + t.h && t.y < r.y + r.h);
    const box = new Map(); // вузол -> межі значка з підписом відносно центру
    for (const n of view.nodes) {
      if (n.hub) {
        const w = n.name.length * W.pfx + 8;
        box.set(n.id, { l: -6, r: 10 + w, t: -8, b: 8 });
        taken.push({ x: n.x - 6, y: n.y - 8, w: w + 16, h: 16 });
        continue;
      }
      const lines = Math.min(n.addrs.length, 2) + (n.addrs.length > 2 ? 1 : 0);
      const half = Math.max(27, (n.name.length * W.name) / 2, ...n.addrs.slice(0, 2).map((a) => (a.addr.length * W.addr) / 2)) + 3;
      const bottom = 36 + lines * 11;
      box.set(n.id, { l: -half, r: half, t: -28, b: bottom });
      taken.push({ x: n.x - 28, y: n.y - 28, w: 56, h: 56 }, { x: n.x - half, y: n.y + 22, w: half * 2, h: bottom - 22 });
    }
    // Відстань від центру вузла вздовж напрямку (ux, uy), на якій лінія виходить за межі його підпису.
    const exitDist = (id, ux, uy) => {
      const b = box.get(id);
      let d = Infinity;
      if (ux > 1e-6) d = Math.min(d, b.r / ux);
      if (ux < -1e-6) d = Math.min(d, b.l / ux);
      if (uy > 1e-6) d = Math.min(d, b.b / uy);
      if (uy < -1e-6) d = Math.min(d, b.t / uy);
      return d + 6;
    };
    const place = (cands, w, h) => {
      for (const c of cands) {
        const r = { x: c.x, y: c.y, w, h };
        if (!hit(r)) { taken.push(r); return c; }
      }
      const c = cands[0];
      taken.push({ x: c.x, y: c.y, w, h });
      return c;
    };

    const pos = Object.fromEntries(view.nodes.map((n) => [n.id, n]));
    const eg = svg('g', { class: 'edges' });
    const lt = svg('g', { class: 'labels' });
    for (const e of view.edges) {
      const A = pos[e.a];
      const B = pos[e.b];
      if (!A || !B) continue;
      eg.append(svg('line', { x1: A.x, y1: A.y, x2: B.x, y2: B.y, class: B.hub || A.hub ? 'edge seg' : 'edge' }));
      const len = Math.hypot(B.x - A.x, B.y - A.y) || 1;
      const ux = (B.x - A.x) / len;
      const uy = (B.y - A.y) / len;
      const dA = Math.min(exitDist(e.a, ux, uy), len / 2);
      const dB = Math.min(exitDist(e.b, -ux, -uy), len / 2);
      // Підпис кінця: одразу за межею підпису вузла, праворуч або ліворуч від лінії.
      const endLabel = (P, sx, sy, d, t) => {
        if (!t) return;
        const w = t.length * W.end + 2;
        const x = P.x + sx * d;
        const y = P.y + sy * d;
        const c = place([{ x: x + 4, y: y - 5 }, { x: x - 4 - w, y: y - 5 }, { x: x + 4, y: y + 2 }, { x: x - 4 - w, y: y + 2 }], w, 10);
        lt.append(svg('text', { x: c.x, y: c.y + 8, class: 'end' }, t));
      };
      endLabel(A, ux, uy, dA, e.aLabel);
      endLabel(B, -ux, -uy, dB, e.bLabel);
      if (e.prefix) {
        const w = e.prefix.length * W.pfx + 6;
        const cands = [];
        for (const f of [0.5, 0.38, 0.62, 0.27, 0.73]) {
          const d = dA + (len - dA - dB) * f;
          cands.push({ x: A.x + ux * d - w / 2, y: A.y + uy * d - 6.5 });
        }
        const c = place(cands, w, 13);
        lt.append(svg('rect', { x: c.x, y: c.y, width: w, height: 13, rx: 3, class: 'pfx-bg' }), svg('text', { x: c.x + w / 2, y: c.y + 10, class: 'pfx', 'text-anchor': 'middle' }, e.prefix));
      }
    }
    const ng = svg('g', { class: 'nodes' });
    for (const n of view.nodes) {
      if (n.hub) {
        const g = svg('g', { class: 'hub', transform: `translate(${n.x} ${n.y})` });
        g.append(svg('circle', { r: 5 }));
        if (n.name) g.append(svg('text', { x: 10, y: 3.5, class: 'pfx' }, n.name));
        ng.append(g);
        continue;
      }
      const cls = ['node', n.current ? 'current' : '', n.visited ? 'visited' : '', this.selected === n.id ? 'sel' : ''].join(' ');
      const g = svg('g', { class: cls, transform: `translate(${n.x} ${n.y})`, 'data-node': n.id, tabindex: 0, role: 'button', 'aria-label': `${n.name}, ${n.kindLabel}` });
      g.append(svg('circle', { r: 27, class: 'halo' }), icon(n.icon));
      g.append(svg('text', { y: 32, class: 'name', 'text-anchor': 'middle' }, n.name));
      n.addrs.slice(0, 2).forEach((a, k) => g.append(svg('text', { y: 44 + k * 11, class: 'addr', 'text-anchor': 'middle' }, a.addr)));
      if (n.addrs.length > 2) g.append(svg('text', { y: 66, class: 'addr', 'text-anchor': 'middle' }, `+${n.addrs.length - 2}`));
      ng.append(g);
    }
    this.layer.append(eg, lt, ng);
    if (!this.vb) this.fit();
    else this.apply();
    if (this.selected) this.showCard(this.selected);
  }

  bounds() {
    const xs = this.view.nodes.map((n) => n.x);
    const ys = this.view.nodes.map((n) => n.y);
    if (!xs.length) return { x: -100, y: -100, w: 200, h: 200 };
    const pad = 70;
    const x = Math.min(...xs) - pad;
    const y = Math.min(...ys) - 45;
    let w = Math.max(...xs) + pad - x;
    let h = Math.max(...ys) + 85 - y;
    // Під час «вмістити» не збільшувати схему понад натуральний розмір (1 одиниця = 1 px),
    // інакше на великому екрані шрифти стають завеликими.
    const cx = x + w / 2;
    const cy = y + h / 2;
    const r = this.svg.getBoundingClientRect();
    w = Math.max(w, r.width || 320);
    h = Math.max(h, r.height || 300);
    return { x: cx - w / 2, y: cy - h / 2, w, h };
  }

  fit() {
    this.vb = this.bounds();
    this.apply();
  }

  apply() {
    const { x, y, w, h } = this.vb;
    this.svg.setAttribute('viewBox', `${x} ${y} ${w} ${h}`);
  }

  // k < 1 збільшує. Центр масштабу в точці (cx, cy) координат схеми.
  zoom(k, cx, cy) {
    const v = this.vb;
    const b = this.bounds();
    const w = Math.min(Math.max(v.w * k, 120), b.w * 4);
    const kk = w / v.w;
    const px = cx ?? v.x + v.w / 2;
    const py = cy ?? v.y + v.h / 2;
    this.vb = { x: px - (px - v.x) * kk, y: py - (py - v.y) * kk, w, h: v.h * kk };
    this.apply();
  }

  // Екранна точка -> координати схеми.
  toMap(clientX, clientY) {
    const pt = new DOMPoint(clientX, clientY).matrixTransform(this.svg.getScreenCTM().inverse());
    return { x: pt.x, y: pt.y };
  }

  gestures() {
    const ptrs = new Map();
    let start = null;
    let moved = 0;
    this.svg.addEventListener('pointerdown', (ev) => {
      this.svg.setPointerCapture(ev.pointerId);
      ptrs.set(ev.pointerId, { x: ev.clientX, y: ev.clientY });
      start = { x: ev.clientX, y: ev.clientY, target: ev.target };
      moved = 0;
    });
    this.svg.addEventListener('pointermove', (ev) => {
      if (!ptrs.has(ev.pointerId)) return;
      const prev = ptrs.get(ev.pointerId);
      const cur = { x: ev.clientX, y: ev.clientY };
      if (ptrs.size === 1) {
        const a = this.toMap(prev.x, prev.y);
        const b = this.toMap(cur.x, cur.y);
        this.vb.x -= b.x - a.x;
        this.vb.y -= b.y - a.y;
        this.apply();
      } else if (ptrs.size === 2) {
        const [o] = [...ptrs.entries()].filter(([id]) => id !== ev.pointerId).map(([, p]) => p);
        const d0 = Math.hypot(prev.x - o.x, prev.y - o.y);
        const d1 = Math.hypot(cur.x - o.x, cur.y - o.y);
        if (d0 > 0 && d1 > 0) {
          const m = this.toMap((cur.x + o.x) / 2, (cur.y + o.y) / 2);
          this.zoom(d0 / d1, m.x, m.y);
        }
      }
      moved += Math.hypot(cur.x - prev.x, cur.y - prev.y);
      ptrs.set(ev.pointerId, cur);
    });
    const end = (ev) => {
      const wasTap = ptrs.size === 1 && moved < 8 && start;
      ptrs.delete(ev.pointerId);
      if (!wasTap || ev.type === 'pointercancel') return;
      const g = start.target.closest?.('[data-node]');
      this.select(g ? g.dataset.node : null);
    };
    this.svg.addEventListener('pointerup', end);
    this.svg.addEventListener('pointercancel', end);
    this.svg.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const m = this.toMap(ev.clientX, ev.clientY);
      this.zoom(ev.deltaY > 0 ? 1.15 : 0.87, m.x, m.y);
    }, { passive: false });
    this.svg.addEventListener('keydown', (ev) => {
      const g = ev.target.closest?.('[data-node]');
      if (g && (ev.key === 'Enter' || ev.key === ' ')) {
        ev.preventDefault();
        this.select(g.dataset.node);
      }
    });
  }

  select(id) {
    this.selected = id;
    for (const g of this.svg.querySelectorAll('[data-node]')) g.classList.toggle('sel', g.dataset.node === id);
    if (id) this.showCard(id);
    else this.card.hidden = true;
  }

  showCard(id) {
    const n = this.view.nodes.find((x) => x.id === id);
    if (!n) {
      this.card.hidden = true;
      return;
    }
    const rows = [html('h3', {}, n.name, html('span', { text: ` ${n.kindLabel}` }))];
    if (n.current) rows.push(html('p', { class: 'muted', text: 'Ви зараз працюєте на цьому вузлі.' }));
    else if (n.visited) rows.push(html('p', { class: 'muted', text: 'Ви заходили на цей вузол.' }));
    if (n.addrs.length) {
      const ul = html('ul');
      for (const a of n.addrs) ul.append(html('li', {}, html('code', { text: a.addr }), a.iface ? ` ${a.iface}` : ''));
      rows.push(html('p', { text: n.visited || this.view.mode === 'full' ? 'Адреси:' : 'Відомі адреси (маски не знаєте, доки не зайдете на вузол):' }), ul);
    } else rows.push(html('p', { class: 'muted', text: 'Адреси невідомі.' }));
    if (n.services.length) {
      const ul = html('ul');
      for (const s of n.services) ul.append(html('li', {}, html('code', { text: `${s.port}/${s.proto}` }), ` ${s.name}`));
      rows.push(html('p', { text: 'Відкриті порти:' }), ul);
    }
    this.card.replaceChildren(...rows);
    this.card.hidden = false;
  }
}
