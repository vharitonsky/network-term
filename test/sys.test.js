import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Shell } from '../engine/shell.js';
import { scenario } from './fixture.js';

const fixed = () => new Date(2027, 2, 2, 10, 15, 0);
const out = (s, c) => s.exec(c).out;

function net() {
  const sc = scenario();
  sc.nodes.r1.files = { '/var/log/auth.log': 'Mar  2 03:17:41 r1 sshd[1]: Accepted password for admin from 192.168.10.107', '/etc/backup/routes': 'default via 203.0.113.1\n' };
  sc.nodes.r2.login = true;
  return sc;
}

test('ssh на маршрутизатор, журнал входу, exit', () => {
  const s = new Shell(net(), { clock: fixed });
  assert.match(out(s, 'exit'), /^Підказка: ви на своєму комп'ютері/);
  assert.equal(out(s, 'ssh admin@192.168.10.1'), 'Підключено до r1 (192.168.10.1). Повернутися: exit');
  assert.equal(s.prompt(), 'root@r1:~# ');
  assert.match(out(s, 'cat /var/log/auth.log'), /\nMar {2}2 10:15:00 r1 sshd\[\d+\]: Accepted publickey for admin from 192\.168\.10\.27 port \d+ ssh2$/);
  assert.equal(out(s, 'exit'), 'logout\nConnection to r1 closed.');
  assert.equal(s.prompt(), 'user@pc-office:~$ ');
});

test('ssh: немає зворотного маршруту, вхід заборонено, невідоме ім\'я', () => {
  const s = new Shell(net());
  assert.match(out(s, 'ssh 10.0.7.2'), /^ssh: connect to host 10\.0\.7\.2 port 22: Connection timed out\nПідказка: /);
  assert.equal(out(s, 'ssh 192.168.10.107'), 'ssh: connect to host 192.168.10.107 port 22: Connection refused');
  assert.match(out(s, 'ssh nosuch'), /^ssh: Could not resolve hostname nosuch/);
  assert.match(out(s, 'ssh 192.168.10.200'), /No route to host/);
  // Через r1 до r2 можна: r2 знає мережу 10.0.7.0/30.
  out(s, 'ssh 192.168.10.1');
  assert.match(out(s, 'ssh 10.0.7.2'), /^Підключено до r2/);
  out(s, 'exit');
  assert.equal(s.prompt(), 'root@r1:~# ');
});

test('cat і ls', () => {
  const s = new Shell(net(), { node: 'r1' });
  assert.equal(out(s, 'cat /etc/backup/routes'), 'default via 203.0.113.1');
  assert.equal(out(s, 'cat /nope'), 'cat: /nope: No such file or directory');
  assert.equal(out(s, 'cat /etc'), 'cat: /etc: Is a directory');
  assert.equal(out(s, 'ls /var/log'), 'auth.log');
  assert.equal(out(s, 'ls /'), 'etc  var');
  assert.match(out(s, 'ls'), /^Підказка: у домашній теці порожньо\. Файли вузла: ls \/var\/log, ls \/etc\/backup$/);
  assert.match(out(s, 'ls /tmp'), /^ls: cannot access '\/tmp'/);
});

test('журнал зберігає мітку часу з UI', () => {
  const s = new Shell(net());
  s.exec('ip a', { t: '2027-03-02T10:00:00Z' });
  assert.deepEqual(s.log[0], { t: '2027-03-02T10:00:00Z', node: 'pc1', cmd: 'ip a' });
});
