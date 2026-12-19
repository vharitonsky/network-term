// network-term: сторінка заняття (завдання, термінал, схема, звіт, довідка).
// Стан відновлюється повторним виконанням журналу команд: ядро детерміноване.

import { Shell } from '../engine/shell.js';
import { MAN, topCommands } from '../engine/man.js';
import { fnv1a } from '../engine/ip.js';
import { mapView } from '../engine/mapview.js';
import { MapView } from './map.js';

const ERR_RE = /^(Error|RTNETLINK|Cannot|Device|Object|Command|Option|No manual|What manual|ssh: |cat: |ls: |ping: |tracepath: |connect: |usage|Specify|Not enough)|: command not found$|Name or service not known/;
const HEAD_RE = /^([А-ЯҐЄІЇ][А-ЯҐЄІЇ .]+|[A-Z][A-Z-]+\(\d\))$/;
const HINT = 'Підказка: ';

const el = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids) e.append(k);
  return e;
};

// Текст із `кодом` у зворотних лапках.
function inline(text) {
  const frag = document.createDocumentFragment();
  String(text).split(/(`[^`]+`)/).forEach((part) => {
    if (/^`[^`]+`$/.test(part)) frag.append(el('code', { text: part.slice(1, -1) }));
    else if (part) frag.append(part);
  });
  return frag;
}

// Кілька абзаців: порожній рядок між ними; абзац з рядків «- » стає списком.
function blocks(text) {
  const frag = document.createDocumentFragment();
  for (const para of String(text ?? '').trim().split(/\n\s*\n/)) {
    if (!para.trim()) continue;
    const lines = para.split('\n').map((x) => x.trim()).filter(Boolean);
    const items = lines.filter((x) => x.startsWith('- '));
    if (items.length && items.length === lines.length - (lines[0].startsWith('- ') ? 0 : 1)) {
      if (!lines[0].startsWith('- ')) frag.append(el('p', {}, inline(lines[0])));
      frag.append(el('ul', {}, ...items.map((x) => el('li', {}, inline(x.slice(2))))));
    } else frag.append(el('p', {}, inline(lines.join(' '))));
  }
  return frag;
}

function promptNodes(sh) {
  const n = sh.node;
  const frag = document.createDocumentFragment();
  frag.append(el('span', { class: 'p-user', text: `${n.user}@` }), el('span', { class: 'p-host', text: n.hostname }), `:~${n.user === 'root' ? '#' : '$'} `);
  return frag;
}

function outputLines(text) {
  const frag = document.createDocumentFragment();
  for (const line of text.split('\n')) {
    let cls = '';
    if (line.startsWith(HINT)) cls = 'hint';
    else if (ERR_RE.test(line)) cls = 'err';
    else if (HEAD_RE.test(line)) cls = 'head';
    frag.append(cls ? el('span', { class: cls, text: line }) : document.createTextNode(line), '\n');
  }
  return frag;
}

function helpPanel(commands) {
  const box = el('aside', { class: 'nt-help', id: 'nt-help', 'aria-label': 'Довідка по командах' });
  box.append(el('h2', { text: 'Довідка по командах' }), el('p', { class: 'lead', text: 'Торкніться команди, щоб розгорнути. Повна сторінка в терміналі: man <команда>.' }));
  const names = topCommands(commands);
  const pages = [];
  for (const n of names) {
    pages.push(n);
    if (n === 'ip') pages.push(...Object.keys(MAN).filter((k) => k.startsWith('ip-')));
  }
  for (const name of pages) {
    const p = MAN[name];
    const d = el('details');
    d.append(el('summary', {}, el('code', { text: name.replace('ip-', 'ip ') }), el('span', { text: p.summary })));
    d.append(el('div', { class: 'syn', text: p.synopsis.join('\n') }));
    for (const para of [].concat(p.description)) d.append(el('p', { text: para }));
    for (const [o, t] of p.options ?? []) d.append(el('p', { class: 'opt' }, el('code', { text: o }), ` ${t}`));
    for (const [c, t] of p.examples ?? []) d.append(el('div', { class: 'ex' }, el('code', { text: c }), ...(t ? [el('span', { text: t })] : [])));
    box.append(d);
  }
  return box;
}

export function mount(root, scenario, opts = {}) {
  const storeKey = `nt:${scenario.student ?? 'demo'}:${fnv1a(JSON.stringify(scenario)).toString(16)}`;
  const saved = JSON.parse(localStorage.getItem(storeKey) ?? 'null') ?? { log: [], answers: {} };
  const taskList = scenario.tasks ?? [];
  let sh = new Shell(structuredClone(scenario));

  // ---------- розмітка ----------
  const tabs = [
    ['task', 'Завдання'],
    ['term', 'Термінал'],
    ['map', 'Схема'],
    ['report', 'Звіт'],
  ];
  const tabBtns = tabs.map(([id, t]) => el('button', { class: 'nt-tab', role: 'tab', 'data-tab': id, 'aria-selected': 'false', text: t }));
  const helpBtn = el('button', { class: 'nt-help-btn', 'aria-controls': 'nt-help', 'aria-expanded': 'false', title: 'Довідка по командах', text: '?' });
  const top = el('header', { class: 'nt-top' }, el('div', { class: 'nt-title', text: scenario.title ?? 'network-term' }), el('nav', { class: 'nt-tabs', role: 'tablist' }, ...tabBtns), helpBtn);

  const out = el('div', { class: 'nt-out', role: 'log', 'aria-live': 'polite' });
  const promptEl = el('span', { class: 'nt-prompt' });
  const input = el('input', {
    class: 'nt-input', type: 'text', 'aria-label': 'Команда', autocomplete: 'off', autocapitalize: 'off',
    autocorrect: 'off', spellcheck: 'false', enterkeyhint: 'send', inputmode: 'text',
  });
  const inBar = el('form', { class: 'nt-in' }, promptEl, input);
  // Смужка поточного завдання над терміналом.
  const stripHead = el('button', { class: 'nt-strip-title', type: 'button', 'aria-expanded': 'true' });
  const stripPrev = el('button', { class: 'nt-strip-nav', type: 'button', 'aria-label': 'Попереднє завдання', text: '‹' });
  const stripNext = el('button', { class: 'nt-strip-nav', type: 'button', 'aria-label': 'Наступне завдання', text: '›' });
  const stripBody = el('div', { class: 'nt-strip-body' });
  const strip = el('div', { class: 'nt-strip' }, el('div', { class: 'nt-strip-bar' }, stripPrev, stripHead, stripNext), stripBody);
  const termPane = el('section', { class: 'nt-pane', 'data-pane': 'term' }, strip, out, inBar);
  const taskDoc = el('div', { class: 'nt-doc' });
  const taskPane = el('section', { class: 'nt-pane', 'data-pane': 'task' }, taskDoc);

  const mapBox = el('div', { class: 'nt-mapbox' });
  const mapPane = el('section', { class: 'nt-pane', 'data-pane': 'map' }, mapBox);

  const reportDoc = el('div', { class: 'nt-doc' });
  const reportPane = el('section', { class: 'nt-pane', 'data-pane': 'report' }, reportDoc);
  const help = helpPanel(scenario.commands);
  const main = el('main', { class: 'nt-main' }, taskPane, termPane, mapPane, reportPane, help);
  const app = el('div', { class: 'nt' }, top, main);
  root.replaceChildren(app);
  const mapMode = scenario.map?.mode ?? 'discovered';
  if (mapMode === 'none') tabBtns.find((b) => b.dataset.tab === 'map').hidden = true;
  const map = new MapView(mapBox);

  // ---------- термінал ----------
  const renderPrompt = () => promptEl.replaceChildren(promptNodes(sh));
  const scrollDown = () => { out.scrollTop = out.scrollHeight; };

  function show(line) {
    const head = el('div', { class: 'cmd' });
    head.append(promptNodes(sh), line);
    return head;
  }

  function run(line, meta) {
    const head = show(line);
    const res = sh.exec(line, meta);
    if (res.clear) {
      out.replaceChildren();
      return;
    }
    out.append(head);
    if (res.out) out.append(el('div', {}, outputLines(res.out)));
  }

  const welcome = () =>
    out.append(el('div', { class: 'welcome', text: matchMedia('(min-width: 1200px)').matches
      ? `Ви працюєте на вузлі ${sh.node.hostname}. Завдання ліворуч, довідка по командах праворуч або man <команда>.`
      : `Ви працюєте на вузлі ${sh.node.hostname}. Що зробити: смужка вгорі і вкладка «Завдання». Команди: help, довідка: man <команда> або кнопка «?».` }));

  // Відновлення: повторюємо збережений журнал.
  welcome();
  for (const e of saved.log) run(e.cmd, { t: e.t });
  renderPrompt();
  scrollDown();

  const history = saved.log.map((e) => e.cmd);
  let hpos = history.length;
  const save = () => {
    saved.log = sh.log.map(({ t, node, cmd }) => ({ t, node, cmd }));
    localStorage.setItem(storeKey, JSON.stringify(saved));
  };

  inBar.addEventListener('submit', (ev) => {
    ev.preventDefault();
    const line = input.value;
    input.value = '';
    if (!line.trim()) {
      out.append(show(''));
      scrollDown();
      return;
    }
    run(line, { t: new Date().toISOString() });
    history.push(line.trim());
    hpos = history.length;
    save();
    renderPrompt();
    scrollDown();
  });
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'ArrowUp' && hpos > 0) {
      input.value = history[--hpos];
      ev.preventDefault();
    } else if (ev.key === 'ArrowDown') {
      hpos = Math.min(history.length, hpos + 1);
      input.value = history[hpos] ?? '';
      ev.preventDefault();
    } else if (ev.key === 'l' && ev.ctrlKey) {
      out.replaceChildren();
      ev.preventDefault();
    }
  });
  // Торкання виводу ставить курсор у рядок, якщо користувач не виділяє текст.
  out.addEventListener('click', () => {
    if (!String(window.getSelection())) input.focus({ preventScroll: true });
  });

  // ---------- вкладки і довідка ----------
  // Широкий екран (комп'ютер): завдання завжди ліворуч, вкладки «Завдання» і смужки немає.
  const wideMQ = matchMedia('(min-width: 1200px)');
  let curTab = 'term';
  function select(id) {
    if (id === 'task' && wideMQ.matches) id = 'term';
    curTab = id;
    for (const b of tabBtns) b.setAttribute('aria-selected', String(b.dataset.tab === id));
    for (const p of main.querySelectorAll('.nt-pane')) p.classList.toggle('on', p.dataset.pane === id);
    help.classList.toggle('hidden-wide', id !== 'term');
    helpBtn.hidden = id !== 'term';
    if (id !== 'term') setHelp(false);
    if (id === 'map') map.render(mapView(sh));
    if (id === 'term' && !matchMedia('(pointer: coarse)').matches) input.focus();
  }
  for (const b of tabBtns) b.addEventListener('click', () => select(b.dataset.tab));
  function setHelp(open) {
    help.classList.toggle('open', open);
    helpBtn.setAttribute('aria-expanded', String(open));
  }
  helpBtn.addEventListener('click', () => setHelp(!help.classList.contains('open')));
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') setHelp(false); });

  // ---------- смужка завдання ----------
  saved.cur = Math.min(Math.max(saved.cur ?? 0, 0), Math.max(taskList.length - 1, 0));
  saved.strip = saved.strip ?? true;
  function renderStrip() {
    strip.hidden = !taskList.length;
    if (!taskList.length) return;
    const k = saved.cur;
    const t = taskList[k];
    stripHead.replaceChildren(
      el('span', { class: 'nt-strip-n', text: `${k + 1}/${taskList.length}` }),
      el('span', { class: 'nt-strip-name', text: t.title ?? `Завдання ${k + 1}` }),
      el('span', { class: 'nt-strip-arrow', text: saved.strip ? '▾' : '▸' }),
    );
    stripHead.setAttribute('aria-expanded', String(saved.strip));
    stripPrev.disabled = k === 0;
    stripNext.disabled = k === taskList.length - 1;
    const body = [];
    if (t.steps?.length) body.push(el('ol', {}, ...t.steps.map((x) => el('li', {}, inline(x)))));
    else body.push(el('p', {}, inline(t.text)));
    if (t.report) body.push(el('p', { class: 'nt-report' }, el('b', { text: 'У звіт: ' }), inline(t.report)));
    stripBody.replaceChildren(...body);
    stripBody.hidden = !saved.strip;
    stripBody.scrollTop = 0;
  }
  function setTask(k) {
    saved.cur = k;
    save();
    renderStrip();
    markCards();
    if (wideMQ.matches) cards[k]?.scrollIntoView({ block: 'start', behavior: 'smooth' });
  }
  const cards = [];
  function markCards() {
    cards.forEach((c, i) => c.classList.toggle('cur', i === saved.cur));
  }
  stripHead.addEventListener('click', () => {
    saved.strip = !saved.strip;
    save();
    renderStrip();
  });
  stripPrev.addEventListener('click', () => setTask(saved.cur - 1));
  stripNext.addEventListener('click', () => {
    saved.strip = true;
    setTask(saved.cur + 1);
  });
  renderStrip();

  // ---------- завдання ----------
  function renderTask() {
    taskDoc.replaceChildren(el('h2', { text: scenario.title ?? 'Завдання' }));
    if (scenario.brief) {
      const box = el('details', { class: 'nt-brief-box' }, el('summary', { text: 'Ситуація і як працювати' }), el('div', { class: 'nt-brief' }, blocks(scenario.brief)));
      box.open = !saved.log.length || !wideMQ.matches;
      taskDoc.append(box);
    }
    cards.length = 0;
    (scenario.tasks ?? []).forEach((t, k) => {
      const h = el('h3', { text: `Завдання ${k + 1}${t.title ? `. ${t.title}` : ''}` });
      // На комп'ютері картки згорнуті, крім поточної; дотик до заголовка робить завдання поточним.
      h.addEventListener('click', () => { if (wideMQ.matches && saved.cur !== k) setTask(k); });
      const card = el('section', { class: 'nt-card-task' }, h, blocks(t.text));
      if (t.steps?.length) card.append(el('ol', { class: 'nt-steps' }, ...t.steps.map((x) => el('li', {}, inline(x)))));
      if (t.report) card.append(el('p', { class: 'nt-report' }, el('b', { text: 'У звіт: ' }), inline(t.report)));
      if (t.hint) card.append(el('details', {}, el('summary', { text: 'Підказка' }), el('div', { class: 'nt-hint' }, inline(t.hint))));
      const go = el('button', { class: 'nt-btn', type: 'button', text: 'Виконувати в терміналі' });
      go.addEventListener('click', () => {
        saved.strip = true;
        setTask(k);
        select('term');
      });
      const next = el('button', { class: 'nt-btn ghost nt-next', type: 'button', text: k + 1 < taskList.length ? `Далі: завдання ${k + 2}` : 'Усе виконано: заповніть «Звіт»' });
      next.addEventListener('click', () => {
        if (k + 1 < taskList.length) setTask(k + 1);
        else select('report');
      });
      card.append(go, next);
      cards.push(card);
      taskDoc.append(card);
    });
    markCards();
  }
  function applyWide() {
    app.classList.toggle('wide', wideMQ.matches);
    if (wideMQ.matches && curTab === 'task') select('term');
  }
  wideMQ.addEventListener('change', applyWide);
  renderTask();
  applyWide();
  select(saved.log.length ? 'term' : 'task');
  if (wideMQ.matches) cards[saved.cur]?.scrollIntoView({ block: 'start' });

  // ---------- звіт ----------
  function renderReport() {
    reportDoc.replaceChildren(el('h2', { text: 'Звіт' }), el('p', { class: 'muted', text: 'Відповіді зберігаються на цьому пристрої автоматично. Наприкінці завантажте файл і здайте його викладачеві. Журнал команд додається до файлу сам.' }));
    (scenario.tasks ?? []).forEach((t, k) => {
      const ta = el('textarea', { id: `ans-${t.id}` });
      ta.value = saved.answers[t.id] ?? '';
      ta.addEventListener('input', () => {
        saved.answers[t.id] = ta.value;
        save();
      });
      const label = t.title ? [el('b', { text: `${k + 1}. ${t.title}` }), el('br'), inline(t.report ?? '')] : [`${k + 1}. `, inline(t.text)];
      reportDoc.append(el('div', { class: 'nt-task' }, el('label', { for: `ans-${t.id}` }, ...label), ta));
    });
    const dl = el('button', { class: 'nt-btn', type: 'button', text: 'Завантажити звіт (JSON)' });
    dl.addEventListener('click', () => {
      const data = {
        schema: 1,
        student: scenario.student ?? 'demo',
        scenario_hash: fnv1a(JSON.stringify(scenario)).toString(16),
        exported: new Date().toISOString(),
        log: saved.log,
        answers: saved.answers,
      };
      const a = el('a', { href: URL.createObjectURL(new Blob([JSON.stringify(data, null, 1)], { type: 'application/json' })), download: `${opts.prefix ?? 'lesson'}_${data.student}.json` });
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    });
    const reset = el('button', { class: 'nt-btn ghost', type: 'button', text: 'Почати мережу спочатку' });
    reset.addEventListener('click', () => {
      // Мережа повертається до початкового стану; відповіді лишаються.
      if (!confirmReset()) return;
      saved.log = [];
      localStorage.setItem(storeKey, JSON.stringify(saved));
      sh = new Shell(structuredClone(scenario));
      history.length = 0;
      hpos = 0;
      out.replaceChildren();
      welcome();
      renderPrompt();
      select('term');
    });
    reportDoc.append(dl, reset);
  }
  // Підтвердження без модального вікна браузера: друге натискання протягом 4 с.
  let armed = 0;
  function confirmReset() {
    const now = Date.now();
    if (now - armed < 4000) return true;
    armed = now;
    const b = reportDoc.querySelector('.nt-btn.ghost');
    const old = b.textContent;
    b.textContent = 'Натисніть ще раз: журнал команд і зміни мережі буде скинуто';
    setTimeout(() => { b.textContent = old; }, 4000);
    return false;
  }
  renderReport();

  // Висувна довідка не закриває рядок введення.
  const setInbar = () => app.style.setProperty('--inbar', `${inBar.offsetHeight}px`);
  new ResizeObserver(setInbar).observe(inBar);
  setInbar();

  // ---------- висота під екранну клавіатуру (iOS) ----------
  const vv = window.visualViewport;
  if (vv) {
    const fit = () => {
      document.documentElement.style.setProperty('--vvh', `${vv.height}px`);
      window.scrollTo(0, 0);
      scrollDown();
    };
    vv.addEventListener('resize', fit);
    fit();
  }
  if (!matchMedia('(pointer: coarse)').matches) input.focus();
  return { get shell() { return sh; } };
}
