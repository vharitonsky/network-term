// Робота з вузлами: ssh, exit, cat, ls.

import { fmtIPv4 } from './ip.js';
import { Rng, probe } from './packet.js';
import { resolveName } from './cmd_net.js';

const HINT = 'Підказка: ';
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];

function syslogTime(d) {
  const p = (x) => String(x).padStart(2, '0');
  return `${MONTHS[d.getMonth()]} ${String(d.getDate()).padStart(2)} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

// ssh [користувач@]<адреса|ім'я>
export function ssh(args) {
  const target = args.filter((a) => !a.startsWith('-')).pop();
  if (!target) return { out: `usage: ssh [user@]host\n${HINT}ssh 10.20.30.1` };
  const host = target.includes('@') ? target.split('@').pop() : target;
  const t = resolveName(this.net, host);
  if (!t) return { out: `ssh: Could not resolve hostname ${host}: Name or service not known` };
  const ipS = fmtIPv4(t.ip);
  if (this.net.isLocal(this.nodeId, t.ip)) return { out: `${HINT}це адреса вузла, на якому ви вже працюєте.` };
  if (!this.net.lookup(this.nodeId, t.ip)) return { out: `ssh: connect to host ${host} port 22: Network is unreachable` };
  // TCP повторює спроби, тому одна втрата ще не обриває з'єднання.
  const rng = new Rng(this.net.seed, this.log.length, this.clock());
  let res = null;
  for (let k = 0; k < 3 && res?.kind !== 'reply'; k++) res = probe(this.net, rng, this.nodeId, { dst: t.ip, size: 60, proto: 'tcp', dport: 22 });
  if (res.kind === 'error' && (res.code === 'host' || res.code === 'net')) return { out: `ssh: connect to host ${host} port 22: No route to host` };
  if (res.kind === 'local' && res.code === 'eperm') return { out: `ssh: connect to host ${host} port 22: Operation not permitted` };
  if (res.kind === 'reply' && res.tcp === 'closed') return { out: `ssh: connect to host ${host} port 22: Connection refused` };
  if (res.kind === 'error' && res.code === 'port') return { out: `ssh: connect to host ${host} port 22: Connection refused` };
  if (res.kind !== 'reply') {
    return { out: `ssh: connect to host ${host} port 22: Connection timed out\n${HINT}вузол не відповідає; перевірте шлях: ping ${host}, traceroute ${host}` };
  }
  const id = this.net.ownerOf(t.ip);
  const node = id ? this.net.node(id) : null;
  if (!node || !node.login) return { out: `admin@${host}: Permission denied (publickey,password).\n${HINT}служба ssh на вузлі працює, але облікового запису для заняття тут немає.` };
  const src = this.net.lookup(this.nodeId, t.ip).src;
  const now = this.clock();
  const logPath = '/var/log/auth.log';
  const line = `${syslogTime(now)} ${node.hostname} sshd[${2000 + this.log.length}]: Accepted publickey for admin from ${fmtIPv4(src)} port ${40000 + (this.log.length % 20000)} ssh2`;
  node.files[logPath] = node.files[logPath] ? `${node.files[logPath].replace(/\n?$/, '\n')}${line}` : line;
  this.stack.push(this.nodeId);
  this.nodeId = id;
  this.visited.add(id);
  this.seen.add(t.ip);
  return { out: `Підключено до ${node.hostname} (${ipS}). Повернутися: exit` };
}

export function exit() {
  if (!this.stack.length) return { out: `${HINT}ви на своєму комп'ютері, виходити нікуди. Щоб зайти на інший вузол: ssh <адреса>` };
  const host = this.node.hostname;
  this.nodeId = this.stack.pop();
  return { out: `logout\nConnection to ${host} closed.` };
}

export function cat(args) {
  if (!args.length) return { out: `${HINT}вкажіть файл, наприклад cat /var/log/auth.log` };
  const out = [];
  for (const a of args) {
    const f = this.node.files[a];
    if (f === undefined) {
      const isDir = Object.keys(this.node.files).some((p) => p.startsWith(a.replace(/\/?$/, '/')));
      out.push(isDir ? `cat: ${a}: Is a directory` : `cat: ${a}: No such file or directory`);
    } else out.push(f.replace(/\n$/, ''));
  }
  return { out: out.join('\n') };
}

export function ls(args) {
  const paths = Object.keys(this.node.files);
  const dir = (args.find((a) => !a.startsWith('-')) ?? '~').replace(/\/+$/, '') || '/';
  if (dir === '~' || dir === '.') {
    return { out: paths.length ? `${HINT}у домашній теці порожньо. Файли вузла: ${[...new Set(paths.map((p) => p.slice(0, p.lastIndexOf('/')) || '/'))].map((d) => `ls ${d}`).join(', ')}` : '' };
  }
  if (this.node.files[dir] !== undefined) return { out: dir };
  const prefix = dir === '/' ? '/' : `${dir}/`;
  const names = new Set();
  for (const p of paths) if (p.startsWith(prefix)) names.add(p.slice(prefix.length).split('/')[0]);
  if (!names.size) return { out: `ls: cannot access '${dir}': No such file or directory` };
  return { out: [...names].sort().join('  ') };
}
