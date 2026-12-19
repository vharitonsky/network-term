import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Net } from '../engine/model.js';
import { parseIPv4 as ip, fmtIPv4 } from '../engine/ip.js';
import { scenario } from './fixture.js';

const via = (r) => (r && r.via !== null ? fmtIPv4(r.via) : null);

test('найдовша маска перемагає', () => {
  const net = new Net(scenario());
  assert.equal(via(net.lookup('r1', ip('172.16.7.20'))), '192.168.10.107'); // /26
  assert.equal(via(net.lookup('r1', ip('172.16.7.70'))), '10.0.7.2'); // /24
  assert.equal(via(net.lookup('r1', ip('172.16.7.130'))), '10.0.7.6'); // /26 складу
  assert.equal(via(net.lookup('r1', ip('198.51.100.7'))), '203.0.113.1'); // default
});

test('під\'єднана мережа і власна адреса', () => {
  const net = new Net(scenario());
  const r = net.lookup('r1', ip('10.0.7.2'));
  assert.equal(r.via, null);
  assert.equal(r.dev, 'eth1');
  assert.equal(net.lookup('r1', ip('10.0.7.1')).type, 'local');
  assert.equal(net.lookup('pc1', ip('127.0.0.5')).type, 'local');
});

test('без маршруту за замовчуванням адреса недосяжна', () => {
  const net = new Net(scenario());
  assert.equal(net.lookup('r2', ip('192.168.10.27')), null);
});

test('інтерфейс без каналу не дає маршрутів', () => {
  const net = new Net(scenario());
  assert.equal(net.carrier('r1', 'spare'), false);
  assert.ok(!net.routeTable('r1').some((r) => r.dev === 'spare'));
});

test('вимкнений інтерфейс прибирає свої маршрути', () => {
  const net = new Net(scenario());
  net.node('r1').ifaces.eth1.up = false;
  assert.equal(via(net.lookup('r1', ip('172.16.7.70'))), '203.0.113.1');
  assert.equal(net.carrier('r2', 'eth0'), false);
});

test('додавання і видалення маршруту', () => {
  const net = new Net(scenario());
  assert.equal(net.addRoute('r2', { dst: '192.168.10.0/24', via: '10.0.7.1' }), null);
  assert.equal(via(net.lookup('r2', ip('192.168.10.27'))), '10.0.7.1');
  assert.equal(net.addRoute('r2', { dst: '192.168.10.0/24', via: '10.0.7.1' }), 'exists');
  assert.equal(net.addRoute('r2', { dst: '10.9.0.0/16', via: '10.0.8.1' }), 'bad-gw');
  assert.equal(net.addRoute('r2', { dst: '10.9.0.0/16', via: '10.0.7.2' }), 'bad-gw'); // власна адреса
  assert.equal(net.delRoute('r1', { dst: '172.16.7.0/26' }), null);
  assert.equal(via(net.lookup('r1', ip('172.16.7.20'))), '10.0.7.2');
  assert.equal(net.delRoute('r1', { dst: '172.16.7.0/26' }), 'no-such');
});

test('MAC детерміновані й різні', () => {
  const a = new Net(scenario());
  const b = new Net(scenario());
  assert.equal(a.node('pc1').ifaces.eth0.mac, b.node('pc1').ifaces.eth0.mac);
  assert.notEqual(a.node('pc1').ifaces.eth0.mac, a.node('pc2').ifaces.eth0.mac);
  assert.match(a.node('pc1').ifaces.eth0.mac, /^52:54:00(:[0-9a-f]{2}){3}$/);
});
