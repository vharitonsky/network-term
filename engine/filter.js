// Правила фільтрації пакетів на вузлах (спрощений iptables зі станами).
//
// У сценарії:
//   filters:
//     r2: [ {action: drop, proto: tcp, dst_port: 23, log: true}, ... ]       # політика accept
//     srv1: { policy: drop, rules: [ {action: accept, state: established}, ... ] }
//   policy діє на input і forward; для власних пакетів вузла є output_policy (типово accept).
//
// Ланцюги: input (пакет для самого вузла), forward (транзит), output (вузол надсилає сам).
// Правило без chain діє на input і forward. Спрацьовує перше правило, що підійшло.
//
// Поля правила: action (accept|drop|reject), chain, proto (tcp|udp|icmp|any), src, dst (мережа),
// src_port, dst_port (число, "a-b" або список), in, out (інтерфейси), icmp_type
// (echo-request|echo-reply|dest-unreachable|frag-needed|time-exceeded), state
// (new|established|related або список), log (true або префікс рядка журналу), comment.

import { parseCIDR, network, inPrefix, fmtIPv4 } from './ip.js';

export const ACTIONS = ['accept', 'drop', 'reject'];
export const CHAINS = ['input', 'forward', 'output'];
export const PROTOS = ['tcp', 'udp', 'icmp', 'any'];
export const ICMP_TYPES = ['echo-request', 'echo-reply', 'dest-unreachable', 'frag-needed', 'time-exceeded', 'port-unreachable'];
export const STATES = ['new', 'established', 'related'];
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

export function normFilter(v) {
  if (!v) return { policy: 'accept', rules: [] };
  if (Array.isArray(v)) return { policy: 'accept', output_policy: 'accept', rules: v };
  return { policy: v.policy ?? 'accept', output_policy: v.output_policy ?? 'accept', rules: v.rules ?? [] };
}

function portMatch(spec, port) {
  if (spec === undefined || spec === null) return true;
  if (port === undefined) return false;
  const one = (x) => {
    if (typeof x === 'number') return x === port;
    const m = /^(\d+)\s*-\s*(\d+)$/.exec(String(x));
    if (m) return port >= Number(m[1]) && port <= Number(m[2]);
    return Number(x) === port;
  };
  return Array.isArray(spec) ? spec.some(one) : one(spec);
}

function netMatch(spec, ip) {
  if (!spec) return true;
  const c = parseCIDR(String(spec));
  return Boolean(c) && inPrefix(ip, network(c.ip, c.len), c.len);
}

function icmpMatch(spec, pkt) {
  if (!spec) return true;
  if (pkt.proto !== 'icmp') return false;
  if (spec === pkt.icmp) return true;
  // frag-needed і port-unreachable є різновидами dest-unreachable.
  return spec === 'dest-unreachable' && ['dest-unreachable', 'frag-needed', 'port-unreachable'].includes(pkt.icmp);
}

export function ruleMatches(rule, chain, pkt, inIf, outIf) {
  const chains = rule.chain ? [].concat(rule.chain) : ['input', 'forward'];
  if (!chains.includes(chain)) return false;
  if (rule.proto && rule.proto !== 'any' && rule.proto !== pkt.proto) return false;
  if (!netMatch(rule.src, pkt.src) || !netMatch(rule.dst, pkt.dst)) return false;
  if ((rule.dst_port != null || rule.src_port != null) && pkt.proto !== 'tcp' && pkt.proto !== 'udp') return false;
  if (!portMatch(rule.dst_port, pkt.dport) || !portMatch(rule.src_port, pkt.sport)) return false;
  if (rule.in && rule.in !== inIf) return false;
  if (rule.out && rule.out !== outIf) return false;
  if (!icmpMatch(rule.icmp_type, pkt)) return false;
  if (rule.state && ![].concat(rule.state).includes(pkt.ct ?? 'new')) return false;
  return true;
}

function syslogTime(d) {
  const p = (x) => String(x).padStart(2, '0');
  return `${MONTHS[d.getMonth()]} ${String(d.getDate()).padStart(2)} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

const ICMP_NUM = { 'echo-request': '8', 'echo-reply': '0', 'dest-unreachable': '3', 'frag-needed': '3 CODE=4', 'port-unreachable': '3 CODE=3', 'time-exceeded': '11' };

function logLine(node, chain, pkt, inIf, outIf, action, rule, now) {
  const prefix = typeof rule.log === 'string' ? rule.log : `FW-${action.toUpperCase()}`;
  const parts = [`[${prefix}]`, `IN=${chain === 'output' ? '' : inIf ?? ''}`, `OUT=${chain === 'input' ? '' : outIf ?? ''}`, `SRC=${fmtIPv4(pkt.src)}`, `DST=${fmtIPv4(pkt.dst)}`, `PROTO=${pkt.proto.toUpperCase()}`];
  if (pkt.proto === 'icmp') parts.push(`TYPE=${ICMP_NUM[pkt.icmp] ?? '?'}`);
  else parts.push(`SPT=${pkt.sport ?? 0}`, `DPT=${pkt.dport ?? 0}`);
  if (pkt.proto === 'tcp') parts.push(pkt.ct === 'new' ? 'SYN' : 'ACK');
  return `${syslogTime(now)} ${node.hostname} kernel: ${parts.join(' ')}`;
}

const LOG_PATH = '/var/log/firewall.log';
const LOG_MAX = 300;

// Перевіряє пакет у ланцюгу вузла. Повертає 'accept' | 'drop' | 'reject'.
export function check(net, nodeId, chain, pkt, inIf, outIf, now) {
  const f = net.filters[nodeId];
  if (!f) return 'accept';
  for (const rule of f.rules) {
    if (!ruleMatches(rule, chain, pkt, inIf, outIf)) continue;
    const action = rule.action ?? 'accept';
    if (rule.log && now) appendLog(net.node(nodeId), logLine(net.node(nodeId), chain, pkt, inIf, outIf, action, rule, now));
    return action;
  }
  // policy діє на вхідні й транзитні пакети; власні пакети вузла типово дозволені (output_policy).
  return chain === 'output' ? f.output_policy : f.policy;
}

function appendLog(node, line) {
  const old = node.files[LOG_PATH];
  const lines = old ? old.replace(/\n$/, '').split('\n') : [];
  lines.push(line);
  node.files[LOG_PATH] = lines.slice(-LOG_MAX).join('\n');
}
