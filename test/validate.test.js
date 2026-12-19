import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { validate } from '../engine/validate.js';
import { scenario } from './fixture.js';

const errs = (sc) => validate(sc).errors.join('\n');

test('правильний сценарій без помилок', () => {
  assert.equal(errs(scenario()), '');
});

test('логічні помилки', () => {
  const sc = scenario();
  sc.nodes.r2.routes = [['192.168.10.0/24', '10.0.8.1'], ['10.1.1.1/24', '10.0.7.1']];
  sc.nodes.pc2.ifaces.eth0 = '192.168.10.27/24';
  sc.nodes.r3.ifaces.eth1 = '10.5.5.0/24';
  sc.links.push(['pc1.eth0', 'r1.spare'], ['r9.eth0', 'r1.spare']);
  sc.start = 'nope';
  const e = errs(sc);
  assert.match(e, /не лежить у жодній під'єднаній мережі/);
  assert.match(e, /вузлова частина не нульова/);
  assert.match(e, /адреса 192\.168\.10\.27 вже є на pc1\.eth0/);
  assert.match(e, /адреса мережі або широкомовна/);
  assert.match(e, /pc1\.eth0 вже під'єднано/);
  assert.match(e, /кінця «r9\.eth0» немає/);
  assert.match(e, /^start:/m);
});

test('поля-підказки заборонені', () => {
  const sc = scenario();
  sc.nodes.r1.routes[1] = { dst: '172.16.7.0/26', via: '192.168.10.107', rogue: true };
  sc.nodes.r2.fault = 'no-return-route';
  const e = errs(sc);
  assert.match(e, /routes\[1\]\.rogue: заборонене поле/);
  assert.match(e, /r2\.fault: заборонене поле/);
});

test('канали і служби', () => {
  const sc = scenario();
  sc.links[3].loss = 5;
  sc.nodes.r1.services = [{ port: 70000 }, { port: 22, listen: '8.8.8.8' }];
  sc.nodes.r1.ifaces.eth1 = { addr: '10.0.7.1/30', mtu: 10 };
  const e = errs(sc);
  assert.match(e, /loss: частка втрат/);
  assert.match(e, /port: ціле від 1 до 65535/);
  assert.match(e, /listen 8\.8\.8\.8/);
  assert.match(e, /MTU має бути/);
});

test('згенерований сценарій тестового заняття проходить перевірку', { skip: !existsSync('lesson/site/t/demo/scenario.json') }, () => {
  const sc = JSON.parse(readFileSync('lesson/site/t/demo/scenario.json', 'utf8'));
  assert.equal(errs(sc), '');
  assert.ok(!('key' in sc));
});

test('невідомий значок', () => {
  const sc = scenario();
  sc.nodes.pc2.icon = 'toaster';
  assert.match(errs(sc), /невідомий значок «toaster»/);
});
