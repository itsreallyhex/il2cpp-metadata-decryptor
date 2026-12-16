'use strict';
const $ = (id) => document.getElementById(id);
const worker = new Worker('worker.js');
const utf8 = new TextEncoder();

let name = '';
let strings = [];          // original literals
let binary = new Set();    // not valid UTF-8: read-only
let edits = new Map();     // index -> new text
let onlyEdited = false;
let shown = 150;
let built = null;

const esc = (s) => s.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');
const unesc = (s) => s.replace(/\\(\\|n|r|t)/g, (_, c) => ({ '\\': '\\', n: '\n', r: '\r', t: '\t' })[c]);
const len = (s) => utf8.encode(s).length;
const size = (n) => n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + ' MB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B';
const show = (id, on) => { $(id).hidden = !on; };
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

function save(data, file) {
  const url = URL.createObjectURL(new Blob([data]));
  const a = Object.assign(document.createElement('a'), { href: url, download: file });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

// ---- log: timestamped lines + a live spinner line so you can tell it's still working
const SPIN = '|/-\\';
const t0ref = { t: 0 };
const clock = () => { const s = ((performance.now() - t0ref.t) / 1000); return s.toFixed(1).padStart(5) + 's'; };
let logLines = [];
let liveText = null, spin = 0, spinTimer = null;

function paint() {
  const log = $('log');
  const live = liveText != null ? `<span class="cur">${SPIN[spin % 4]}</span> <span class="t">[${clock()}]</span> ${liveText}` : '';
  log.innerHTML = logLines.join('\n') + (live ? (logLines.length ? '\n' : '') + live : '');
  log.scrollTop = log.scrollHeight;
}
function logLine(text, cls) {
  const t = liveText != null ? clock() : (' '.repeat(5) + '  ');
  logLines.push(`<span class="t">[${t}]</span> <span class="${cls || ''}">${text}</span>`);
  if (logLines.length > 200) logLines = logLines.slice(-200);
  paint();
}
function live(text) { liveText = text; paint(); }
function spinOn(on) {
  clearInterval(spinTimer);
  if (on) spinTimer = setInterval(() => { spin++; paint(); }, 110);
  else { liveText = null; paint(); }
}

// ---- open
function open(file) {
  if (!file) return;
  name = file.name;
  edits.clear(); built = null; onlyEdited = false;
  ['err', 'result', 'editor', 'build', 'build-out', 'drop'].forEach((id) => show(id, false));
  t0ref.t = performance.now();
  logLines = [];
  logLine(`open ${name} (${size(file.size)})`, 'a');
  live('reading the apk'); spinOn(true);
  worker.postMessage({ cmd: 'open', file });
}

$('drop').onclick = () => $('pick').click();
$('pick').onchange = (e) => open(e.target.files[0]);
$('again').onclick = () => {
  $('pick').value = '';
  ['result', 'editor', 'build', 'err'].forEach((id) => show(id, false));
  show('drop', true); spinOn(false); logLines = []; paint();
};
let dragDepth = 0;
document.addEventListener('dragenter', (e) => { e.preventDefault(); dragDepth++; $('drop').classList.add('over'); });
document.addEventListener('dragover', (e) => e.preventDefault());
document.addEventListener('dragleave', () => { if (--dragDepth <= 0) { dragDepth = 0; $('drop').classList.remove('over'); } });
document.addEventListener('drop', (e) => { e.preventDefault(); dragDepth = 0; $('drop').classList.remove('over'); open(e.dataTransfer.files[0]); });

// ---- worker
let lastStep = '';
worker.onmessage = (e) => {
  const m = e.data;
  if (m.type === 'ready') { logLines = ['<span class="g">&gt; engine ready</span>']; paint(); }
  else if (m.type === 'progress') {
    const txt = m.text.toLowerCase();
    if (txt !== lastStep) { if (lastStep) logLine(lastStep, 'done'); lastStep = txt; }
    live(txt);
  }
  else if (m.type === 'opened') opened(m.info);
  else if (m.type === 'strings') {
    strings = m.data.strings; binary = new Set(m.data.binary);
    logLine(`loaded ${strings.length.toLocaleString('en-US')} string literals`, 'g');
    show('editor', true);
    render();
  } else if (m.type === 'file') { logLine(`downloaded ${m.name}`, 'g'); save(m.bytes, m.name); }
  else if (m.type === 'built') {
    built = m;
    spinOn(false);
    $('do-build').disabled = false; $('do-build').textContent = '[ RE-ENCRYPT ]';
    const r = m.report, ch = r.sizeChange;
    $('build-report').textContent =
      `[ OK ] ${r.edited} string${r.edited === 1 ? '' : 's'} changed\n` +
      `[ OK ] ${r.how.toLowerCase()}` +
      (ch ? `\n[ OK ] file is ${size(Math.abs(ch))} ${ch > 0 ? 'bigger' : 'smaller'}` : '');
    logLine('re-encrypted and verified', 'g');
    show('build-out', true);
  } else if (m.type === 'error') {
    if (lastStep) { logLine(lastStep, 'done'); lastStep = ''; }
    spinOn(false);
    $('do-build').disabled = false; $('do-build').textContent = '[ RE-ENCRYPT ]';
    if (m.cmd === 'open') show('drop', true);
    logLine('FAIL: ' + m.message, 'r');
    $('err').textContent = `[ FAIL ] ${m.message}`;
    show('err', true);
  }
};

function leader(k, v) {
  const line = el('div');
  line.append(el('span', 'dim', (k + ' ').padEnd(18, '.') + ' '), el('b', null, v));
  return line;
}

function opened(info) {
  if (lastStep) { logLine(lastStep, 'done'); lastStep = ''; }
  spinOn(false); show('result', true);
  logLine(`decrypted ok (v${info.version}, ${size(info.size)})`, 'g');
  const r = $('res'); r.textContent = '';
  r.append(
    el('div', 'ok', `[ OK ] ${name}`),
    leader('unity', info.unity || 'unknown'),
    leader('metadata', 'v' + info.version),
    leader('size', size(info.size)),
    leader('strings', info.strings >= 0 ? info.strings.toLocaleString('en-US') : 'unreadable'),
    leader('method', info.scheme === 'native' ? 'game loader keys' : info.scheme),
    el('div', 'dim', info.how.toLowerCase()),
  );
  if (info.strings >= 0) worker.postMessage({ cmd: 'strings' });
  show('build', info.canReencrypt && info.strings >= 0);
}

$('dl-dec').onclick = () => worker.postMessage({ cmd: 'decrypted' });

// ---- strings
function matches() {
  const q = $('search').value.toLowerCase().replace(/^#/, '');
  const out = [];
  for (let i = 0; i < strings.length; i++) {
    if (onlyEdited && !edits.has(i)) continue;
    const cur = edits.has(i) ? edits.get(i) : strings[i];
    if (!q && !onlyEdited && !cur.trim()) continue; // skip blank ones
    if (q && !cur.toLowerCase().includes(q) && !strings[i].toLowerCase().includes(q) && String(i) !== q) continue;
    out.push(i);
  }
  return out;
}

function changed() {
  built = null;
  show('build-out', false);
  $('only').textContent = `[ EDITED: ${edits.size} ]`;
}

const fit = (ta) => { ta.style.height = 'auto'; ta.style.height = ta.scrollHeight + 'px'; };

function row(i) {
  const d = el('div', 'row');
  const mark = el('span', 'mark');
  const n = el('span', 'n', '#' + i);
  const ta = el('textarea');
  ta.rows = 1; ta.spellcheck = false;
  ta.value = esc(edits.has(i) ? edits.get(i) : strings[i]);
  ta.readOnly = binary.has(i);
  const side = el('div', 'side');
  const info = el('span');
  const undo = el('button', 'btn small', '[ UNDO ]');
  const upd = () => {
    const ed = edits.has(i);
    const a = len(strings[i]), b = len(ed ? edits.get(i) : strings[i]);
    info.textContent = binary.has(i) ? 'binary' : ed && a !== b ? `${a} -> ${b} B` : `${b} B`;
    info.className = ed && a !== b ? 'grow' : '';
    mark.textContent = ed ? '*' : '';
    undo.hidden = !ed;
    d.classList.toggle('edited', ed);
  };
  ta.oninput = () => {
    const v = unesc(ta.value);
    if (v === strings[i]) edits.delete(i); else edits.set(i, v);
    fit(ta); upd(); changed();
  };
  undo.onclick = () => {
    edits.delete(i); ta.value = esc(strings[i]);
    fit(ta); upd(); changed();
    if (onlyEdited) render();
  };
  side.append(info, undo);
  d.append(mark, n, ta, side);
  upd();
  requestAnimationFrame(() => fit(ta));
  return d;
}

function moreText(total) {
  $('more').textContent = !total ? '-- no matches --' : total > shown ? `-- ${shown} of ${total.toLocaleString('en-US')} shown, scroll for more --` : `-- ${total.toLocaleString('en-US')} shown --`;
}

function render() {
  const m = matches();
  $('list').textContent = '';
  const f = document.createDocumentFragment();
  for (const i of m.slice(0, shown)) f.append(row(i));
  $('list').append(f);
  moreText(m.length);
}

let timer;
$('search').oninput = () => { clearTimeout(timer); timer = setTimeout(() => { shown = 150; render(); }, 150); };
$('only').onclick = () => { onlyEdited = !onlyEdited; $('only').classList.toggle('ghost', false); shown = 150; render(); };
window.addEventListener('scroll', () => {
  if ($('editor').hidden || window.innerHeight + window.scrollY < document.body.offsetHeight - 700) return;
  const m = matches();
  if (shown >= m.length) return;
  const f = document.createDocumentFragment();
  for (const i of m.slice(shown, shown + 150)) f.append(row(i));
  $('list').append(f);
  shown += 150;
  moreText(m.length);
});

// ---- re-encrypt
$('do-build').onclick = () => {
  $('do-build').disabled = true; $('do-build').textContent = '[ WORKING... ]';
  show('err', false);
  logLine(`re-encrypting with ${edits.size} edit${edits.size === 1 ? '' : 's'}...`, 'a');
  live('re-encrypting and verifying'); spinOn(true);
  worker.postMessage({ cmd: 'build', edits: Object.fromEntries(edits) });
};
$('dl-enc').onclick = () => built && save(built.enc, 'global-metadata.dat');
$('dl-edec').onclick = () => built && save(built.dec, 'global-metadata.decrypted.dat');
