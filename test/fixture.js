// Невелика мережа, як у тестовому занятті, N = 7.
export const scenario = () => ({
  schema: 1,
  title: 'тест',
  student: 'test',
  start: 'pc1',
  nodes: {
    pc1: { kind: 'host', hostname: 'pc-office', ifaces: { eth0: '192.168.10.27/24' }, routes: [['default', '192.168.10.1']] },
    pc2: { kind: 'host', ifaces: { eth0: '192.168.10.107/24' }, routes: [['default', '192.168.10.1']] },
    sw1: { kind: 'switch', ifaces: { p1: null, p2: null, p24: null } },
    r1: {
      kind: 'router',
      ifaces: { vlan10: '192.168.10.1/24', eth1: '10.0.7.1/30', eth2: '10.0.7.5/30', wan0: '203.0.113.2/30', spare: { addr: '10.99.0.1/24' } },
      routes: [
        ['172.16.7.0/24', '10.0.7.2'],
        ['172.16.7.0/26', '192.168.10.107'],
        ['172.16.7.128/26', '10.0.7.6'],
        ['default', '203.0.113.1'],
      ],
      login: true,
    },
    r2: { kind: 'router', ifaces: { eth0: '10.0.7.2/30', eth1: '172.16.7.1/25' } },
    r3: { kind: 'router', ifaces: { eth0: '10.0.7.6/30' }, routes: [['default', '10.0.7.5']] },
    isp: { kind: 'cloud', ifaces: { eth0: '203.0.113.1/30' } },
  },
  links: [
    ['pc1.eth0', 'sw1.p1'],
    ['pc2.eth0', 'sw1.p2'],
    ['sw1.p24', 'r1.vlan10'],
    { a: 'r1.eth1', b: 'r2.eth0', delay_ms: 8 },
    ['r1.eth2', 'r3.eth0'],
    { a: 'r1.wan0', b: 'isp.eth0', delay_ms: 25, loss: 0.05 },
  ],
});
