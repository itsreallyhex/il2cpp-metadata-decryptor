'use strict';
const $ = (id) => document.getElementById(id);
const worker = new Worker('worker.js');
const utf8 = new TextEncoder();

let name = '';
let strings = [];          // original literals
let binary = new Set();    // not valid UTF-8: read-only
let edits = new Map();     // index -> new text
let onlyEdited = false;
let shown = 200;
let built = null;

const esc = (s) => s.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');
const unesc = (s) => s.replace(/\\(\\|n|r|t)/g, (_, c) => ({ '\\': '\\', n: '\n', r: '\r', t: '\t' })[c]);
const len = (s) => utf8.encode(s).length;
const size = (n) => n >= 1 << 20 ? (n / (1 << 20)).toFixed(1) + ' MB' : n >= 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B';
const show = (id, on) => { $(id).hidden = !on; };

function save(data, file) {
  const url = URL.createObjectURL(new Blob([data]));
  const a = Object.assign(document.createElement('a'), { href: url, download: file });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function bar(frac, text) {
  const n = Math.round(frac * 30);
  $('work').textContent = `${name}\n[${'#'.repeat(n)}${'.'.repeat(30 - n)}] ${String(Math.round(frac * 100)).padStart(3)}%  ${text}`;
}

// ---- open
function open(file) {
  if (!file) return;
  name = file.name;
  edits.clear(); built = null; onlyEdited = false;
  ['err', 'result', 'editor', 'build', 'build-out', 'drop'].forEach((id) => show(id, false));
  show('work', true);
  bar(0, 'reading the APK');
  worker.postMessage({ cmd: 'open', file });
}

$('drop').onclick = () => $('pick').click();
$('drop').onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') $('pick').click(); };
$('pick').onchange = (e) => open(e.target.files[0]);
$('again').onclick = () => {
  $('pick').value = '';
  ['result', 'editor', 'build', 'err'].forEach((id) => show(id, false));
  show('drop', true);
};
document.addEventListener('dragover', (e) => { e.preventDefault(); $('drop').classList.add('over'); });
document.addEventListener('dragleave', () => $('drop').classList.remove('over'));
document.addEventListener('drop', (e) => { e.preventDefault(); $('drop').classList.remove('over'); open(e.dataTransfer.files[0]); });

// ---- worker
worker.onmessage = (e) => {
  const m = e.data;
  if (m.type === 'progress') bar(m.frac, m.text.toLowerCase());
  else if (m.type === 'opened') opened(m.info);
  else if (m.type === 'strings') {
    strings = m.data.strings; binary = new Set(m.data.binary);
    show('editor', true);
    render();
  } else if (m.type === 'file') save(m.bytes, m.name);
  else if (m.type === 'built') {
    built = m;
    $('do-build').disabled = false;
    const r = m.report, ch = r.sizeChange;
    $('build-report').textContent = `ok: ${r.edited} string(s) changed.\n${r.how}` +
      (ch ? `\nfile is ${size(Math.abs(ch))} ${ch > 0 ? 'bigger' : 'smaller'}.` : '');
    show('build-out', true);
  } else if (m.type === 'error') {
    show('work', false);
    $('do-build').disabled = false;
    if (m.cmd === 'open') show('drop', true);
    $('err').textContent = '! ' + m.message;
    show('err', true);
  }
};

function opened(info) {
  show('work', false);
  show('result', true);
  $('res').textContent =
    `> ${name}\n` +
    `  unity    ${info.unity || 'unknown'}\n` +
    `  version  v${info.version}\n` +
    `  size     ${size(info.size)}\n` +
    `  strings  ${info.strings >= 0 ? info.strings : 'unreadable'}\n` +
    `  ${info.how}`;
  if (info.strings >= 0) worker.postMessage({ cmd: 'strings' });
  show('build', info.canReencrypt && info.strings >= 0);
}

$('dl-dec').onclick = () => worker.postMessage({ cmd: 'decrypted' });

// ---- strings
function matches() {
  const q = $('search').value.toLowerCase();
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
  $('only').textContent = `[ edited: ${edits.size} ]`;
}

function row(i) {
  const d = document.createElement('div');
  d.className = 'row';
  const n = document.createElement('span'); n.className = 'n'; n.textContent = '#' + i;
  const ta = document.createElement('textarea');
  ta.rows = 1; ta.spellcheck = false;
  ta.value = esc(edits.has(i) ? edits.get(i) : strings[i]);
  ta.readOnly = binary.has(i);
  const side = document.createElement('div'); side.className = 'side';
  const info = document.createElement('span');
  const undo = document.createElement('button'); undo.textContent = '[ undo ]';
  const upd = () => {
    const ed = edits.has(i);
    const a = len(strings[i]), b = len(ed ? edits.get(i) : strings[i]);
    info.textContent = binary.has(i) ? 'binary' : ed && a !== b ? `${a}->${b} B` : `${b} B`;
    undo.hidden = !ed;
    d.classList.toggle('edited', ed);
  };
  ta.oninput = () => {
    const v = unesc(ta.value);
    if (v === strings[i]) edits.delete(i); else edits.set(i, v);
    upd(); changed();
  };
  undo.onclick = () => {
    edits.delete(i); ta.value = esc(strings[i]);
    upd(); changed();
    if (onlyEdited) render();
  };
  side.append(info, undo);
  d.append(n, ta, side);
  upd();
  return d;
}

function moreText(total) {
  $('more').textContent = !total ? 'nothing found.' : total > shown ? `showing ${shown} of ${total}. scroll for more.` : '';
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
$('search').oninput = () => { clearTimeout(timer); timer = setTimeout(() => { shown = 200; render(); }, 150); };
$('only').onclick = () => { onlyEdited = !onlyEdited; shown = 200; render(); };
window.addEventListener('scroll', () => {
  if ($('editor').hidden || window.innerHeight + window.scrollY < document.body.offsetHeight - 600) return;
  const m = matches();
  if (shown >= m.length) return;
  const f = document.createDocumentFragment();
  for (const i of m.slice(shown, shown + 200)) f.append(row(i));
  $('list').append(f);
  shown += 200;
  moreText(m.length);
});

// ---- re-encrypt
$('do-build').onclick = () => {
  $('do-build').disabled = true;
  show('err', false);
  worker.postMessage({ cmd: 'build', edits: Object.fromEntries(edits) });
};
$('dl-enc').onclick = () => built && save(built.enc, 'global-metadata.dat');
$('dl-edec').onclick = () => built && save(built.dec, 'global-metadata.decrypted.dat');
