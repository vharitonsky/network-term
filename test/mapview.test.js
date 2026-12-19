import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Shell } from '../engine/shell.js';
import { mapView, layout, STEP_Y } from '../engine/mapview.js';
import { scenario } from './fixture.js';

const ids = (v) => v.nodes.map((n) => n.id).sort();

test('discovered: спочатку лише свій вузол і map.known', () => {
  const sc = scenario();
  sc.map = { mode: 'discovered', known: ['r1'] };
  const v = mapView(new Shell(sc));
  assert.deepEqual(ids(v), ['pc1', 'r1']);
  assert.equal(v.edges.length, 1); // через комутатор, сам комутатор не показано
  const pc1 = v.nodes.find((n) => n.id === 'pc1');
  assert.ok(pc1.current && pc1.visited);
  assert.deepEqual(pc1.addrs.map((a) => a.addr), ['192.168.10.27/24']);
  const r1 = v.nodes.find((n) => n.id === 'r1');
  assert.deepEqual(r1.addrs, []); // адресу шлюзу ще ніхто не бачив
  assert.equal(v.edges[0].prefix, '192.168.10.0/24');
});

test('discovered: вузли з\'являються після ping, traceroute і ssh', () => {
  const s = new Shell(scenario());
  s.exec('ping -c 1 192.168.10.107');
  s.exec('traceroute -n 198.51.100.7');
  let v = mapView(s);
  assert.deepEqual(ids(v), ['isp', 'pc1', 'pc2', 'r1', 'seg:192.168.10.0/24']);
  // Три вузли в одній мережі з'єднані через точку мережі, а не кожен з кожним.
  assert.equal(v.edges.filter((e) => e.b === 'seg:192.168.10.0/24').length, 3);
  assert.ok(!v.edges.some((e) => [e.a, e.b].sort().join() === 'pc1,pc2'));
  const r1 = v.nodes.find((n) => n.id === 'r1');
  assert.deepEqual(r1.addrs.map((a) => a.addr), ['192.168.10.1']); // без маски
  s.exec('ssh 192.168.10.1');
  s.exec('ping -c 1 10.0.7.6');
  v = mapView(s);
  assert.ok(ids(v).includes('r3'));
  const r1b = v.nodes.find((n) => n.id === 'r1');
  assert.ok(r1b.current && r1b.visited);
  assert.ok(r1b.addrs.some((a) => a.addr === '10.0.7.1/30' && a.iface === 'eth1'));
  assert.ok(!ids(v).includes('sw1'));
  assert.equal(v.nodes.find((n) => n.id === 'seg:192.168.10.0/24').name, '192.168.10.0/24');
});

test('full: усі вузли з комутаторами і фізичні канали', () => {
  const sc = scenario();
  sc.map = { mode: 'full' };
  const v = mapView(new Shell(sc));
  assert.equal(v.nodes.length, Object.keys(sc.nodes).length);
  assert.equal(v.edges.length, sc.links.length);
  assert.ok(v.nodes.find((n) => n.id === 'sw1'));
});

test('none: схеми немає', () => {
  const sc = scenario();
  sc.map = { mode: 'none' };
  assert.deepEqual(mapView(new Shell(sc)).nodes, []);
});

test('розкладка шарами від старту і задані позиції', () => {
  const edges = [{ a: 'a', b: 'b' }, { a: 'b', b: 'c' }, { a: 'b', b: 'd' }];
  const P = layout(['a', 'b', 'c', 'd', 'z'], edges, 'a');
  assert.equal(P.a.y, 0);
  assert.equal(P.b.y, P.a.y + STEP_Y);
  assert.equal(P.c.y, P.d.y);
  assert.notEqual(P.c.x, P.d.x);
  assert.ok(P.z.y > P.c.y); // не з'єднаний вузол нижче за всіх
  const Q = layout(['a', 'b'], edges, 'a', { a: [0, 0], b: [2, 1] });
  assert.deepEqual(Q.b, { x: 240, y: STEP_Y });
});

test('значок і підпис принтера', () => {
  const sc = scenario();
  sc.map = { mode: 'full' };
  sc.nodes.pc2.icon = 'printer';
  const n = mapView(new Shell(sc)).nodes.find((x) => x.id === 'pc2');
  assert.equal(n.icon, 'printer');
  assert.equal(n.kindLabel, 'принтер');
  assert.equal(mapView(new Shell(sc)).nodes.find((x) => x.id === 'r1').icon, 'router');
});
