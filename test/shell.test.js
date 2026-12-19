import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Shell, tokenize } from '../engine/shell.js';
import { MAN, topCommands } from '../engine/man.js';
import { scenario } from './fixture.js';

const sh = (node) => new Shell(scenario(), node ? { node } : {});
const out = (s, c) => s.exec(c).out;

test('запрошення залежить від користувача', () => {
  assert.equal(sh().prompt(), 'user@pc-office:~$ ');
  assert.equal(sh('r1').prompt(), 'root@r1:~# ');
});

test('ip a: адреса, brd, mtu, без brd на lo', () => {
  const o = out(sh(), 'ip a');
  assert.match(o, /^1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN$/m);
  assert.match(o, /^ {4}inet 127\.0\.0\.1\/8 scope host lo$/m);
  assert.match(o, /^2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP$/m);
  assert.match(o, /^ {4}inet 192\.168\.10\.27\/24 brd 192\.168\.10\.255 scope global eth0$/m);
});

test('скорочення об\'єктів і стислий вивід', () => {
  const s = sh();
  assert.equal(out(s, 'ip addr show'), out(s, 'ip a'));
  assert.equal(out(s, 'ip address list'), out(s, 'ip a'));
  assert.equal(out(s, 'ip -br a'), 'lo               UNKNOWN        127.0.0.1/8\neth0             UP             192.168.10.27/24');
  assert.match(out(s, 'ip a show dev eth0'), /^2: eth0/);
  assert.equal(out(s, 'ip a show dev eth9'), 'Device "eth9" does not exist.');
});

test('NO-CARRIER для інтерфейсу без каналу', () => {
  assert.match(out(sh('r1'), 'ip a show spare'), /<NO-CARRIER,BROADCAST,MULTICAST,UP> mtu 1500 state DOWN/);
});

test('ip route: порядок і формат', () => {
  assert.equal(
    out(sh('r1'), 'ip r'),
    [
      'default via 203.0.113.1 dev wan0',
      '10.0.7.0/30 dev eth1 proto kernel scope link src 10.0.7.1',
      '10.0.7.4/30 dev eth2 proto kernel scope link src 10.0.7.5',
      '172.16.7.0/24 via 10.0.7.2 dev eth1',
      '172.16.7.0/26 via 192.168.10.107 dev vlan10',
      '172.16.7.128/26 via 10.0.7.6 dev eth2',
      '192.168.10.0/24 dev vlan10 proto kernel scope link src 192.168.10.1',
      '203.0.113.0/30 dev wan0 proto kernel scope link src 203.0.113.2',
    ].join('\n'),
  );
});

test('ip route get', () => {
  const s = sh('r1');
  assert.equal(out(s, 'ip route get 172.16.7.20'), '172.16.7.20 via 192.168.10.107 dev vlan10 src 192.168.10.1');
  assert.equal(out(s, 'ip route get 10.0.7.2'), '10.0.7.2 dev eth1 src 10.0.7.1');
  assert.equal(out(s, 'ip route get 10.0.7.1'), 'local 10.0.7.1 dev lo src 10.0.7.1');
  assert.equal(out(sh('r2'), 'ip route get 192.168.10.27'), 'RTNETLINK answers: Network is unreachable');
  assert.match(out(s, 'ip route get 172.16.7.0/24'), /^Error: an inet prefix is expected rather than "172\.16\.7\.0\/24"\./);
});

test('ip route add/del і помилки', () => {
  const s = sh('r2');
  assert.equal(out(s, 'ip route add 192.168.10.0/24 via 10.0.7.1'), '');
  assert.equal(out(s, 'ip route get 192.168.10.27'), '192.168.10.27 via 10.0.7.1 dev eth0 src 10.0.7.2');
  assert.match(out(s, 'ip route add 192.168.10.0/24 via 10.0.7.1'), /^RTNETLINK answers: File exists/);
  assert.match(out(s, 'ip route add 10.9.0.0/24 via 10.0.8.1'), /^Error: Nexthop has invalid gateway\./);
  assert.match(out(s, 'ip route add 10.9.0.1/24 via 10.0.7.1'), /^Error: Invalid prefix for given prefix length\./);
  assert.match(out(s, 'ip route add banana via 10.0.7.1'), /^Error: any valid prefix is expected rather than "banana"\./);
  assert.match(out(s, 'ip route add 10.9.0.0/24 gw 10.0.7.1'), /is a garbage/);
  assert.equal(out(s, 'ip route add default via 10.0.7.1'), '');
  assert.equal(out(s, 'ip route del default'), '');
  assert.equal(out(s, 'ip route del default'), 'RTNETLINK answers: No such process');
  assert.equal(out(s, 'ip route add 10.50.0.0/16 via 10.0.7.1 metric 5'), '');
  assert.match(out(s, 'ip r'), /^10\.50\.0\.0\/16 via 10\.0\.7\.1 dev eth0 metric 5$/m);
});

test('студент не може змінювати маршрути на робочій станції', () => {
  const o = out(sh(), 'ip route add 10.9.0.0/24 via 192.168.10.1');
  assert.match(o, /^RTNETLINK answers: Operation not permitted\nПідказка: /);
});

test('ip link set: mtu, down прибирає маршрути', () => {
  const s = sh('r1');
  assert.equal(out(s, 'ip link set eth1 mtu 1400'), '');
  assert.match(out(s, 'ip link show eth1'), /mtu 1400 state UP/);
  assert.match(out(s, 'ip link set eth1 mtu 20'), /^Error: mtu less than device minimum\./);
  assert.equal(out(s, 'ip link set eth1 down'), '');
  assert.match(out(s, 'ip l show eth1'), /<BROADCAST,MULTICAST> mtu 1400 state DOWN/);
  assert.doesNotMatch(out(s, 'ip r'), /eth1/);
  assert.equal(out(s, 'ip route get 172.16.7.70'), '172.16.7.70 via 203.0.113.1 dev wan0 src 203.0.113.2');
});

test('help, man і невідомі команди', () => {
  const s = sh();
  for (const c of topCommands()) assert.match(out(s, 'help'), new RegExp(`^${c} `, 'm'));
  assert.match(out(s, 'man ip-route'), /^IP-ROUTE\(8\)\n\nНАЗВА\n {4}ip-route - таблиця маршрутизації/);
  assert.equal(out(s, 'man ip route'), out(s, 'man ip-route'));
  assert.match(out(s, 'man telnet'), /^No manual entry for telnet/);
  assert.match(out(s, 'man'), /^What manual page do you want\?/);
  assert.match(out(s, 'telnet 10.0.0.1'), /^telnet: command not found\nПідказка: /);
  assert.match(out(s, 'ip r | grep 10'), /^Підказка: конвеєри/);
  assert.match(out(s, 'ip -6 a'), /IPv6/);
});

test('кожна сторінка man повна і без довгого тире', () => {
  for (const [name, p] of Object.entries(MAN)) {
    assert.ok(p.summary && p.synopsis?.length && p.description, name);
    assert.doesNotMatch(JSON.stringify(p), /—/, name);
  }
});

test('журнал команд і history', () => {
  const s = sh();
  s.exec('ip a');
  s.exec('   ');
  s.exec('ip r');
  assert.deepEqual(s.log.map((e) => e.cmd), ['ip a', 'ip r']);
  assert.equal(out(s, 'history'), '   1  ip a\n   2  ip r\n   3  history');
  assert.equal(s.exec('clear').clear, true);
});

test('обмеження команд заняття', () => {
  const sc = scenario();
  sc.commands = ['help', 'man', 'ip'];
  const s = new Shell(sc);
  assert.match(out(s, 'hostname'), /command not found/);
  assert.doesNotMatch(out(s, 'help'), /hostname/);
});

test('лапки в розборі рядка', () => {
  assert.deepEqual(tokenize(`man "ip route"  'a b' c`), ['man', 'ip route', 'a b', 'c']);
});
