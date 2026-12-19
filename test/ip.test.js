import { test } from 'node:test';
import assert from 'node:assert/strict';
import { parseIPv4, fmtIPv4, parseCIDR, parseDst, network, broadcast, inPrefix, maskOf, fnv1a } from '../engine/ip.js';

test('розбір і формат IPv4', () => {
  assert.equal(fmtIPv4(parseIPv4('192.168.10.27')), '192.168.10.27');
  assert.equal(parseIPv4('255.255.255.255'), 0xffffffff);
  assert.equal(parseIPv4('256.1.1.1'), null);
  assert.equal(parseIPv4('1.2.3'), null);
  assert.equal(parseIPv4('a.b.c.d'), null);
});

test('маски, мережа, широкомовна адреса', () => {
  assert.equal(maskOf(0), 0);
  assert.equal(fmtIPv4(maskOf(26)), '255.255.255.192');
  const ip = parseIPv4('172.16.7.70');
  assert.equal(fmtIPv4(network(ip, 26)), '172.16.7.64');
  assert.equal(fmtIPv4(broadcast(ip, 26)), '172.16.7.127');
  assert.ok(inPrefix(parseIPv4('172.16.7.20'), parseIPv4('172.16.7.0'), 26));
  assert.ok(!inPrefix(ip, parseIPv4('172.16.7.0'), 26));
});

test('префікси маршрутів', () => {
  assert.deepEqual(parseDst('default'), { net: 0, len: 0 });
  assert.equal(parseDst('10.0.0.1/24').error, 'host-bits');
  assert.equal(parseDst('10.0.0.0/33'), null);
  assert.deepEqual(parseCIDR('10.0.0.1'), { ip: parseIPv4('10.0.0.1'), len: 32 });
});

test('хеш детермінований', () => {
  assert.equal(fnv1a('abc'), fnv1a('abc'));
  assert.notEqual(fnv1a('abc'), fnv1a('abd'));
});
