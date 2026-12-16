'use strict';
const $ = (id) => document.getElementById(id);
const worker = new Worker('worker.js');
const enc = new TextEncoder();

let apkName = '';
let strings = [];          // original literals
let binary = new Set();    // indexes that aren't valid UTF-8 (read-only)
let edits = new Map();     // index -> new text
let filter = 'all';
let shown = 200;
let built = null;

// ---------- escaping: what the text box shows <-> the real string
const esc = (s) => s.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/\r/g, '\\r').replace(/\t/g, '\\t');
const unesc = (s) => s.replace(/\\(\\|n|r|t)/g, (_, c) => ({ '\\': '\\', n: '\n', r: '\r', t: '\t' })[c]);
const bytes = (s) => enc.encode(s).length;
const fmtSize = (n) => n > 1 << 20 ? (n / (1 << 20)).toFixed(1) + ' MB' : n > 1024 ? (n / 1024).toFixed(1) + ' KB' : n + ' B';

function save(data, name) {
  const url = URL.createObjectURL(new Blob([data], { type: 'application/octet-stream' }));
  const a = Object.assign(document.createElement('a'), { href: url, download: name });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function showError(msg) {
  $('err').textContent = msg;
  $('err').hidden = false;
}

// ---------- opening
function open(file) {
  if (!file) return;
  apkName = file.name.replace(/\.(apk|zip)$/i, '');
  edits.clear(); built = null;
  for (const id of ['err', 'result', 'editor', 'build', 'drop']) $(id).hidden = true;
  $('build-out').hidden = true;
  $('work').hidden = false;
  $('work-name').textContent = file.name;
  progress(0, 'Reading the APK');
  worker.postMessage({ cmd: 'open', file });
}

function progress(frac, text) {
  $('work-bar').style.width = (frac * 100).toFixed(0) + '%';
  $('work-pct').textContent = (frac * 100).toFixed(0) + '%';
  $('work-text').textContent = text;
}

$('drop').onclick = () => $('pick').click();
$('drop').onkeydown = (e) => { if (e.key === 'Enter' || e.key === ' ') $('pick').click(); };
$('pick').onchange = (e) => open(e.target.files[0]);
$('again').onclick = () => { $('pick').value = ''; for (const id of ['result', 'editor', 'build', 'err']) $(id).hidden = true; $('drop').hidden = false; };
for (const t of [document.body]) {
  t.addEventListener('dragover', (e) => { e.preventDefault(); $('drop').classList.add('over'); });
  t.addEventListener('dragleave', () => $('drop').classList.remove('over'));
  t.addEventListener('drop', (e) => { e.preventDefault(); $('drop').classList.remove('over'); open(e.dataTransfer.files[0]); });
}

// ---------- worker replies
worker.onmessage = (e) => {
  const m = e.data;
  if (m.type === 'progress') progress(m.frac, m.text);
  else if (m.type === 'opened') opened(m.info);
  else if (m.type === 'strings') {
    strings = m.data.strings; binary = new Set(m.data.binary);
    $('editor').hidden = false;
    $('ed-count').textContent = strings.length.toLocaleString() + ' string literals';
    render();
  } else if (m.type === 'file') save(m.bytes, m.name);
  else if (m.type === 'built') {
    built = m;
    $('do-build').disabled = false;
    const r = m.report, ch = r.sizeChange;
    $('build-report').textContent = `${r.edited} string${r.edited === 1 ? '' : 's'} changed. ${r.how}` +
      (ch ? ` The file is ${fmtSize(Math.abs(ch))} ${ch > 0 ? 'bigger' : 'smaller'}.` : '');
    $('build-out').hidden = false;
  } else if (m.type === 'error') {
    $('work').hidden = true;
    $('do-build').disabled = false;
    if (m.cmd === 'open') $('drop').hidden = false;
    showError(m.message);
  }
};

function opened(info) {
  $('work').hidden = true;
  $('result').hidden = false;
  $('res-name').textContent = apkName;
  $('res-how').textContent = info.how;
  const stats = [
    [info.unity || 'unknown', 'Unity version'],
    ['v' + info.version, 'Metadata version'],
    [fmtSize(info.size), 'Decrypted size'],
    [info.strings >= 0 ? info.strings.toLocaleString() : 'unreadable', 'String literals'],
  ];
  $('res-stats').innerHTML = '';
  for (const [b, s] of stats) {
    const d = document.createElement('div'); d.className = 'stat';
    const bb = document.createElement('b'); bb.textContent = b;
    const ss = document.createElement('span'); ss.textContent = s;
    d.append(bb, ss); $('res-stats').append(d);
  }
  if (info.strings >= 0) worker.postMessage({ cmd: 'strings' });
  $('build').hidden = !info.canReencrypt || info.strings < 0;
  $('build-note').innerHTML = info.scheme === 'plain'
    ? 'This game\'s metadata isn\'t encrypted, so the edited file is written plain.'
    : 'Writes a <code>global-metadata.dat</code> in the game\'s own protected format, with its own keys.';
}

$('dl-dec').onclick = () => worker.postMessage({ cmd: 'decrypted' });

// ---------- editor
function matches() {
  const q = $('search').value.toLowerCase();
  const out = [];
  for (let i = 0; i < strings.length; i++) {
    if (filter === 'edited' && !edits.has(i)) continue;
    const cur = edits.has(i) ? edits.get(i) : strings[i];
    if (!q && !cur.trim() && filter === 'all') continue; // hide whitespace-only literals
    if (q && !cur.toLowerCase().includes(q) && !strings[i].toLowerCase().includes(q) && String(i) !== q) continue;
    out.push(i);
  }
  return out;
}

function row(i) {
  const d = document.createElement('div');
  d.className = 'item' + (edits.has(i) ? ' edited' : '');
  const idx = document.createElement('div'); idx.className = 'idx'; idx.textContent = '#' + i;
  const ta = document.createElement('textarea');
  ta.rows = 1; ta.spellcheck = false;
  ta.value = esc(edits.has(i) ? edits.get(i) : strings[i]);
  const side = document.createElement('div'); side.className = 'side';
  const by = document.createElement('div'); by.className = 'bytes';
  const undo = document.createElement('button'); undo.className = 'undo'; undo.textContent = 'Undo';
  const upd = () => {
    const cur = edits.has(i) ? edits.get(i) : strings[i];
    const nb = bytes(cur), ob = bytes(strings[i]);
    by.textContent = edits.has(i) && nb !== ob ? `${ob} → ${nb} B` : `${nb} B`;
    by.classList.toggle('more', edits.has(i) && nb !== ob);
    undo.hidden = !edits.has(i);
    d.classList.toggle('edited', edits.has(i));
    $('ed-n').textContent = edits.size;
  };
  if (binary.has(i)) {
    ta.readOnly = true;
    const ro = document.createElement('div'); ro.className = 'ro'; ro.textContent = 'binary, read-only';
    side.append(ro);
  }
  ta.oninput = () => {
    const v = unesc(ta.value);
    if (v === strings[i]) edits.delete(i); else edits.set(i, v);
    built = null; $('build-out').hidden = true;
    upd();
  };
  undo.onclick = () => { edits.delete(i); ta.value = esc(strings[i]); built = null; $('build-out').hidden = true; upd(); if (filter === 'edited') render(); };
  side.append(by, undo);
  d.append(idx, ta, side);
  upd();
  return d;
}

function render() {
  const m = matches();
  const list = $('list');
  list.textContent = '';
  const frag = document.createDocumentFragment();
  for (const i of m.slice(0, shown)) frag.append(row(i));
  list.append(frag);
  $('more').textContent = m.length > shown ? `Showing ${shown} of ${m.length.toLocaleString()}. Scroll for more, or search to narrow it down.` : (m.length ? '' : 'Nothing matches.');
}

let t;
$('search').oninput = () => { clearTimeout(t); t = setTimeout(() => { shown = 200; render(); }, 120); };
document.querySelectorAll('.pill').forEach((p) => p.onclick = () => {
  document.querySelectorAll('.pill').forEach((x) => x.classList.toggle('on', x === p));
  filter = p.dataset.f; shown = 200; render();
});
window.addEventListener('scroll', () => {
  if ($('editor').hidden) return;
  if (window.innerHeight + window.scrollY > document.body.offsetHeight - 600) {
    const m = matches();
    if (shown < m.length) {
      const frag = document.createDocumentFragment();
      for (const i of m.slice(shown, shown + 200)) frag.append(row(i));
      $('list').append(frag);
      shown += 200;
      $('more').textContent = m.length > shown ? `Showing ${shown} of ${m.length.toLocaleString()}. Scroll for more, or search to narrow it down.` : '';
    }
  }
});

// ---------- re-encrypt
$('do-build').onclick = () => {
  $('do-build').disabled = true;
  $('err').hidden = true;
  worker.postMessage({ cmd: 'build', edits: Object.fromEntries(edits) });
};
$('dl-enc').onclick = () => built && save(built.enc, 'global-metadata.dat');
$('dl-edec').onclick = () => built && save(built.dec, 'global-metadata.decrypted.dat');
