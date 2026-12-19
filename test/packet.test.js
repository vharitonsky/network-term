import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Shell } from '../engine/shell.js';
import { scenario } from './fixture.js';

// Мережа фікстури + філія за r2 і «хмара»: r2 без зворотного маршруту.
function net() {
  const sc = scenario();
  sc.nodes.prn = { kind: 'host', ifaces: { eth0: '172.16.7.70/25' }, routes: [['default', '172.16.7.1']] };
  sc.links.push(['r2.eth1', 'prn.eth0']);
  sc.dns = { 'printer.branch.example': '172.16.7.70' };
  return sc;
}
const out = (s, c) => s.exec(c).out;

test('ping у своїй мережі', () => {
  const o = out(new Shell(net()), 'ping -c 3 192.168.10.1');
  assert.match(o, /^PING 192\.168\.10\.1 \(192\.168\.10\.1\) 56\(84\) bytes of data\.$/m);
  assert.equal(o.match(/^64 bytes from 192\.168\.10\.1: icmp_seq=\d ttl=64 time=0\.\d{3} ms$/gm).length, 3);
  assert.match(o, /3 packets transmitted, 3 received, 0% packet loss/);
});

test('немає зворотного маршруту: запит іде, відповіді немає', () => {
  const s = new Shell(net());
  assert.match(out(s, 'ping -c 2 172.16.7.70'), /2 packets transmitted, 0 received, 100% packet loss/);
  const t = out(s, 'traceroute -n 172.16.7.70');
  assert.match(t, /^ 1 {2}192\.168\.10\.1 {2}/m);
  assert.match(t, /^ 2  \* \* \*$/m);
  assert.match(t, /Підказка: 5 кроків поспіль без відповіді/);
  // Виправлення на r2: ping проходить, TTL відповіді 62 (два маршрутизатори).
  new Shell(s.net, { node: 'r2' }).exec('ip route add 192.168.10.0/24 via 10.0.7.1');
  assert.match(out(s, 'ping -c 2 printer.branch.example'), /from printer\.branch\.example \(172\.16\.7\.70\): icmp_seq=1 ttl=62/);
  assert.match(out(s, 'traceroute 172.16.7.70'), /^ 3  printer\.branch\.example \(172\.16\.7\.70\)/m);
});

test('ARP без відповіді і таблиця сусідів', () => {
  const s = new Shell(net());
  assert.match(out(s, 'ping -c 2 192.168.10.200'), /From 192\.168\.10\.27 icmp_seq=1 Destination Host Unreachable/);
  out(s, 'ping -c 1 192.168.10.1');
  const n = out(s, 'ip neigh');
  assert.match(n, /^192\.168\.10\.200 dev eth0 FAILED$/m);
  assert.match(n, /^192\.168\.10\.1 dev eth0 lladdr 52:54:00(:[0-9a-f]{2}){3} REACHABLE$/m);
  // r1 дізнався про pc1 з його пакета.
  assert.match(out(new Shell(s.net, { node: 'r1' }), 'ip n'), /^192\.168\.10\.27 dev vlan10 lladdr \S+ (STALE|REACHABLE)$/m);
});

test('немає маршруту: локально і на маршрутизаторі', () => {
  const sc = net();
  sc.nodes.pc1.routes = [];
  assert.equal(out(new Shell(sc), 'ping 172.16.7.70'), 'ping: connect: Network is unreachable');
  assert.match(out(new Shell(net(), { node: 'r2' }), 'ping -c 1 8.8.8.8'), /^ping: connect: Network is unreachable$/);
  assert.match(out(new Shell(net()), 'ping -c 1 10.9.9.9'), /From 203\.0\.113\.1 icmp_seq=1 Destination Net Unreachable/);
});

test('інтернет через «хмару»: окремий крок і затримка', () => {
  const s = new Shell(net());
  const t = out(s, 'traceroute -n 198.51.100.7');
  assert.match(t, /^ 2 {2}203\.0\.113\.1 /m);
  assert.match(t, /^ 3 .*198\.51\.100\.7 /m); // на каналі до провайдера є втрати: можлива *
  assert.match(out(s, 'ping -c 4 198.51.100.7'), /ttl=63 time=\d\d\.\d ms/);
});

test('петля маршрутизації: TTL вичерпано, адреси чергуються', () => {
  const sc = net();
  sc.nodes.r3.routes = [['default', '10.0.7.5']];
  sc.nodes.r1.routes.push(['10.77.0.0/16', '10.0.7.6']);
  const s = new Shell(sc);
  assert.match(out(s, 'ping -c 1 10.77.1.1'), /From 10\.0\.7\.\d icmp_seq=1 Time to live exceeded/);
  const t = out(s, 'traceroute -n -q 1 -m 6 10.77.1.1');
  // r1 відповідає з адреси, через яку повертається до відправника (vlan10).
  assert.match(t, / 2 {2}10\.0\.7\.6 .*\n 3 {2}192\.168\.10\.1 .*\n 4 {2}10\.0\.7\.6 /);
});

test('MTU: Frag needed з -M do, без DF пакет проходить, tracepath бачить pmtu', () => {
  const s = new Shell(net());
  new Shell(s.net, { node: 'r2' }).exec('ip route add 192.168.10.0/24 via 10.0.7.1');
  new Shell(s.net, { node: 'r1' }).exec('ip link set eth1 mtu 1400');
  assert.match(out(s, 'ping -c 1 -s 1472 -M do 172.16.7.70'), /From 192\.168\.10\.1 icmp_seq=1 Frag needed and DF set \(mtu = 1400\)/);
  assert.match(out(s, 'ping -c 1 -s 1372 -M do 172.16.7.70'), /1380 bytes from 172\.16\.7\.70/);
  assert.match(out(s, 'ping -c 1 -s 1472 172.16.7.70'), /1480 bytes from/);
  assert.match(out(s, 'ping -c 1 -s 1500 -M do 192.168.10.1'), /ping: local error: message too long, mtu=1500/);
  const tp = out(s, 'tracepath 172.16.7.70');
  assert.match(tp, /pmtu 1400/);
  assert.match(tp, /Resume: pmtu 1400 hops 3 back 3/);
});

test('втрати на каналі детерміновані й відтворювані', () => {
  const sc = net();
  sc.links.find((l) => l.a === 'r1.wan0').loss = 0.3;
  const a = new Shell(sc);
  const b = new Shell(sc);
  const pa = out(a, 'ping -c 20 198.51.100.7');
  assert.equal(pa, out(b, 'ping -c 20 198.51.100.7'));
  const loss = Number(/(\d+(\.\d+)?)% packet loss/.exec(pa)[1]);
  assert.ok(loss > 10 && loss < 90, `втрати ${loss}%`);
  assert.notEqual(out(a, 'ping -c 20 198.51.100.7'), pa); // наступна команда: інші випадкові числа
});

test('вузол без пересилання мовчки відкидає чужі пакети', () => {
  const s = new Shell(net());
  assert.match(out(s, 'ping -c 2 172.16.7.20'), /0 received, 100% packet loss/);
  const sc = net();
  sc.nodes.pc2.forward = true;
  // pc2 пересилає назад на r1, а r1 знову на pc2: петля.
  assert.match(out(new Shell(sc), 'ping -c 1 172.16.7.20'), /Time to live exceeded/);
});

test('помилки параметрів і невідомі імена', () => {
  const s = new Shell(net());
  assert.match(out(s, 'ping'), /^ping: usage error: Destination address required/);
  assert.match(out(s, 'ping -c 0 1.1.1.1'), /^ping: invalid argument: '0'/);
  assert.match(out(s, 'ping -x 1.1.1.1'), /^ping: invalid option -- 'x'/);
  assert.match(out(s, 'ping nosuch.example'), /^ping: nosuch\.example: Name or service not known/);
  assert.match(out(s, 'traceroute'), /^Specify "host" missing argument\./);
  assert.match(out(s, 'man ip neigh'), /^IP-NEIGHBOUR\(8\)/);
});

test('адреси, що відповідали, потрапляють у seen', () => {
  const s = new Shell(net());
  out(s, 'traceroute -n 198.51.100.7');
  assert.ok(s.seen.size >= 3);
});
