import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Shell } from '../engine/shell.js';
import { mapView } from '../engine/mapview.js';
import { validate } from '../engine/validate.js';
import { scenario } from './fixture.js';

const fixed = () => new Date(2027, 2, 2, 10, 15, 0);
const out = (s, c) => s.exec(c).out;

// Філія за r2 з вебсервером; r2 повертає трафік до офісу.
function net() {
  const sc = scenario();
  sc.nodes.r2.routes = [['192.168.10.0/24', '10.0.7.1']];
  sc.nodes.srv = {
    kind: 'server',
    ifaces: { eth0: '172.16.7.70/25' },
    routes: [['default', '172.16.7.1']],
    services: [
      { port: 80, proto: 'tcp', name: 'http', banner: 'nginx/1.18.0', http: { body_bytes: 50000, headers: { 'X-Powered-By': 'PHP/7.4.3' } } },
      { port: 3306, proto: 'tcp', name: 'mysql', listen: '127.0.0.1' },
      { port: 53, proto: 'udp', name: 'domain' },
    ],
    login: true,
  };
  sc.links.push(['r2.eth1', 'srv.eth0']);
  return sc;
}

test('nmap: відкриті й закриті порти, служба лише на 127.0.0.1 не видна', () => {
  const s = new Shell(net(), { clock: fixed });
  const o = out(s, 'nmap -sV 172.16.7.70');
  assert.match(o, /^Starting Nmap 7\.94 .* at 2027-03-02 10:15$/m);
  assert.match(o, /^Host is up \(0\.0\d+s latency\)\.$/m);
  assert.match(o, /^Not shown: \d+ closed tcp ports \(reset\)$/m);
  assert.match(o, /^22\/tcp open +ssh +OpenSSH_8\.9p1$/m);
  assert.match(o, /^80\/tcp open +http +nginx\/1\.18\.0$/m);
  assert.doesNotMatch(o, /3306/);
  assert.match(o, /1 IP address \(1 host up\)/);
  // Порти потрапили в картку вузла на схемі.
  const node = mapView(s).nodes.find((n) => n.id === 'srv');
  assert.deepEqual(node.services.map((x) => x.port), [22, 80]);
});

test('nmap -sn у своїй мережі знаходить вузли за ARP, MAC виводиться', () => {
  const o = out(new Shell(net()), 'nmap -sn 192.168.10.0/24');
  assert.match(o, /Nmap scan report for 192\.168\.10\.1\nHost is up .*\nMAC Address: 52:54:00(:[0-9A-F]{2}){3} \(QEMU virtual NIC\)/);
  assert.match(o, /Nmap done: 254 IP addresses \(3 hosts up\)/);
});

test('фільтр drop: filtered, вузол «не відповідає», журнал екрана', () => {
  const sc = net();
  sc.filters = { srv: { policy: 'drop', rules: [{ action: 'accept', state: ['established', 'related'] }, { action: 'accept', proto: 'tcp', dst_port: 80 }, { action: 'drop', log: true }] } };
  const s = new Shell(sc, { clock: fixed });
  assert.match(out(s, 'ping -c 2 172.16.7.70'), /0 received, 100% packet loss/);
  const o = out(s, 'nmap -p 22,80,443 172.16.7.70');
  assert.match(o, /^80\/tcp open +http$/m);
  assert.match(o, /^Not shown: 2 filtered tcp ports \(no-response\)$/m);
  assert.match(out(s, 'nmap 172.16.7.70'), /Host is up/); // знайдено через TCP 80
  assert.match(out(s, 'nc -zv 172.16.7.70 22'), /timed out/);
  // Журнал на самому сервері.
  const r = new Shell(s.net, { node: 'srv' });
  const log = out(r, 'cat /var/log/firewall.log');
  assert.match(log, /^Mar {2}2 10:15:00 srv kernel: \[FW-DROP\] IN=eth0 OUT= SRC=192\.168\.10\.27 DST=172\.16\.7\.70 PROTO=TCP SPT=\d+ DPT=22 SYN$/m);
  assert.match(log, /PROTO=ICMP TYPE=8/);
});

test('фільтр reject: закритий порт для TCP, «Port Unreachable» для ping', () => {
  const sc = net();
  sc.filters = { r2: [{ action: 'reject', proto: 'tcp', dst_port: 22, dst: '172.16.7.0/25' }, { action: 'reject', proto: 'icmp', icmp_type: 'echo-request', dst: '172.16.7.70' }] };
  const s = new Shell(sc);
  assert.match(out(s, 'nc -zv 172.16.7.70 22'), /Connection refused/);
  assert.match(out(s, 'ping -c 1 172.16.7.70'), /From 10\.0\.7\.2 icmp_seq=1 Destination Port Unreachable/);
  assert.match(out(s, 'nc -zv 172.16.7.70 80'), /succeeded/);
});

test('ssh через порт 22: заборонено правилом, немає служби', () => {
  const sc = net();
  sc.filters = { srv: [{ action: 'drop', proto: 'tcp', dst_port: 22, src: '192.168.10.0/24' }] };
  const s = new Shell(sc);
  assert.match(out(s, 'ssh 172.16.7.70'), /Connection timed out/);
  out(s, 'ssh 192.168.10.1');
  out(s, 'ssh 10.0.7.2');
  assert.match(out(s, 'ssh 172.16.7.70'), /^Підключено до srv/); // з r2 запит іде з 172.16.7.1, правило не спрацьовує
});

test('traceroute UDP і -I: екран, що відкидає UDP', () => {
  const sc = net();
  sc.filters = { srv: [{ action: 'drop', proto: 'udp' }] };
  const s = new Shell(sc);
  const t = out(s, 'traceroute -n -m 4 172.16.7.70');
  assert.match(t, /^ 3  \* \* \*$/m);
  assert.match(out(s, 'traceroute -n -I 172.16.7.70'), /^ 3 {2}172\.16\.7\.70 /m);
});

test('curl: заголовки, сторінка, відмова, тайм-аут', () => {
  const s = new Shell(net(), { clock: fixed });
  const h = out(s, 'curl -I http://172.16.7.70');
  assert.match(h, /^HTTP\/1\.1 200 OK\nServer: nginx\/1\.18\.0\n/);
  assert.match(h, /^Content-Length: 50000$/m);
  assert.match(h, /^X-Powered-By: PHP\/7\.4\.3$/m);
  assert.match(out(s, 'curl http://172.16.7.70'), /Welcome to nginx/);
  assert.match(out(s, 'curl http://172.16.7.70:8080'), /^curl: \(7\) Failed to connect .* Couldn't connect to server$/);
  assert.match(out(s, 'curl http://nosuch'), /^curl: \(6\) Could not resolve host: nosuch$/);
  assert.match(out(s, 'curl http://172.16.7.70:22'), /^curl: \(52\) Empty reply from server$/);
});

test('«чорна діра» MTU: заголовки є, сторінка зависає; без фільтра ICMP усе працює', () => {
  const sc = net();
  sc.nodes.r1.ifaces.eth1 = { addr: '10.0.7.1/30', mtu: 1400 };
  sc.nodes.r2.ifaces.eth0 = { addr: '10.0.7.2/30', mtu: 1400 };
  const ok = new Shell(structuredClone(sc));
  assert.match(out(ok, 'curl http://172.16.7.70'), /Welcome to nginx/); // MTU шляху визначено, пакети зменшено
  sc.filters = { srv: [{ action: 'drop', proto: 'icmp' }] };
  const s = new Shell(sc);
  assert.match(out(s, 'curl -I http://172.16.7.70'), /^HTTP\/1\.1 200 OK/);
  assert.match(out(s, 'curl http://172.16.7.70'), /^curl: \(28\) Operation timed out after 30001 milliseconds with 0 bytes received$/);
});

test('ss: служби вузла, зокрема на 127.0.0.1 і UDP', () => {
  const s = new Shell(net(), { node: 'srv' });
  const o = out(s, 'ss -tuln');
  assert.match(o, /^Netid +State +Recv-Q +Send-Q +Local Address:Port +Peer Address:Port$/m);
  assert.match(o, /^tcp +LISTEN +0 +128 +0\.0\.0\.0:22 +0\.0\.0\.0:\*$/m);
  assert.match(o, /^tcp +LISTEN +0 +128 +127\.0\.0\.1:3306 /m);
  assert.match(o, /^udp +UNCONN +0 +0 +0\.0\.0\.0:53 /m);
  assert.match(out(s, 'ss -tlnp'), /users:\(\("sshd",pid=\d+,fd=3\)\)/);
  assert.doesNotMatch(out(s, 'ss -tln'), /udp/);
  assert.match(out(s, 'nc -zv 127.0.0.1 3306'), /succeeded/);
});

test('валідатор правил', () => {
  const sc = net();
  sc.filters = { srv: { policy: 'reject', rules: [{ action: 'block', proto: 'tcp', dst_port: 99999, in: 'eth9', foo: 1 }, { proto: 'icmp', dst_port: 22 }, { proto: 'tcp', icmp_type: 'echo-request' }] }, nope: [] };
  const e = validate(sc).errors.join('\n');
  for (const re of [/policy: accept або drop/, /action: accept \| drop \| reject/, /«99999»: порт/, /інтерфейсу eth9/, /foo: невідоме поле правила/, /порти мають сенс лише/, /icmp_type: лише з proto: icmp/, /filters\.nope: вузла немає/]) assert.match(e, re);
});
