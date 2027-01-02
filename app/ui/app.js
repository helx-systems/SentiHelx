import { clean, readError, readPlan, readProgress } from './read.js';

const { invoke, Channel } = window.__TAURI__.core;
const app = document.getElementById('app');
const live = document.getElementById('live');
let PAGE, VIEWER, QUESTIONS, LEVEL;
// What the person typed survives going back.
const form = { url: '', own: false };

function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === 'on') e.addEventListener('click', v);
    else if (k === 'class') e.className = v;
    else if (v !== null && v !== false) e.setAttribute(k, v === true ? '' : v);
  }
  e.append(...kids.filter((k) => k !== null && k !== undefined).map((k) => (typeof k === 'string' ? clean(k) : k)));
  return e;
}
const btn = (text, on, primary) => el('button', { type: 'button', class: 'btn' + (primary ? ' primary' : ''), on }, text);

const STEPS = { low: 1, medium: 2, high: 3, critical: 4 };
/** The viewer's gauge: filled up to the severity, empty when there is no verdict. */
function level(id, filled) {
  const n = filled ? STEPS[LEVEL[id]] : 0;
  return el('span', { class: 'level' },
    el('span', { class: 'gauge' + (n ? '' : ' off'), 'aria-hidden': 'true' }, ...[1, 2, 3, 4].map((k) => el('span', { class: k <= n ? 'seg l' : 'seg' }))),
    n ? null : el('span', { class: 'sr' }, 'severity if found: '), el('span', { class: 'word' }, LEVEL[id]));
}
const asks = () => QUESTIONS.map((q) => el('li', null, el('div', { class: 'lamp ask' }, el('span', { class: 'q' }, q.q), el('span', { class: 'id' }, q.id), el('span', { class: 'level' }, q.level))));
function lamp(check, cls, state, foot, gauge) {
  return el('li', null, el('div', { class: 'lamp ' + cls },
    el('span', { class: 'id' }, check.id),
    state ? el('span', { class: 'state' }, state) : null,
    foot ? el('span', { class: 'reason' }, foot) : null, gauge));
}

/** Every screen but the result: what to do on one side, the panel of lamps on the other. */
function screen(title, note, lamps, step) {
  document.body.classList.remove('framed');
  live.textContent = '';
  const h1 = step.querySelector('h1');
  app.replaceChildren(
    el('header', { class: 'col topbar' }, el('p', { class: 'brand' }, 'sentihelx')),
    el('main', { class: 'col' }, el('div', { class: 'intake' },
      el('div', { class: 'plate' }, step),
      el('section', { class: 'panel', 'aria-labelledby': 't-panel' }, el('h2', { id: 't-panel' }, title), el('p', { class: 'note' }, note), el('ul', { class: 'lamps' }, ...lamps)))));
  h1.tabIndex = -1;
  // A screen reader says the reason after the title, once.
  const why = step.querySelector('.lead');
  if (why) { why.id = 'lead'; h1.setAttribute('aria-describedby', 'lead'); }
  window.scrollTo(0, 0);
  h1.focus({ preventScroll: true });
}

const ASK_TITLE = 'The 12 questions it asks';
const ASK_NOTE = 'A yes is a problem. The word at the bottom is how severe it would be.';
/** The text of a box, with its lines apart. */
const spoken = (box) => [...box.childNodes].map((n) => n.textContent).join(' ');
const openFile = () => invoke('open_targets').catch(trouble);

/* 1. Address */
function address(stopped) {
  const input = el('input', { id: 'url', type: 'text', inputmode: 'url', autocomplete: 'off', spellcheck: 'false', 'aria-describedby': 'url-hint url-why' });
  input.value = form.url;
  const own = el('input', { id: 'own', type: 'checkbox', 'aria-describedby': 'own-hint own-why' });
  own.checked = form.own;
  // The permission is for the address it was given for.
  input.addEventListener('input', () => { own.checked = form.own = false; });
  const urlWhy = el('p', { class: 'why', id: 'url-why' });
  const ownWhy = el('p', { class: 'why', id: 'own-why' });
  const say = (field, box, ...text) => {
    field.setAttribute('aria-invalid', 'true');
    box.replaceChildren(...text);
    // A screen reader says the error when the focus comes to the field, and nothing if it was there.
    // Later, so the same error twice is said twice: the region was emptied a moment ago.
    if (document.activeElement === field) setTimeout(() => { live.textContent = spoken(box); }, 50);
    field.focus();
  };
  const submit = el('button', { type: 'submit', class: 'btn primary' }, 'See what will be sent');
  const demo = btn('Run the demo', () => scanning(null));
  const f = el('form', { class: 'step', novalidate: true },
    el('h1', { class: 'headline' }, stopped ? 'Stopped. No report was saved' : 'Check a site you own'),
    el('p', { class: 'lead' }, stopped || 'SentiHelx sends a few low-impact requests to your site and tells you what is misconfigured and how to fix it.'),
    el('div', { class: 'field' }, el('label', { for: 'url' }, 'Address of your site'), input,
      el('p', { class: 'fineprint', id: 'url-hint' }, 'For example http://127.0.0.1:3000 or https://staging.example.com'), urlWhy),
    el('div', null, el('label', { class: 'own' }, own, el('span', null, 'I own this site or have permission to test it')), el('p', { class: 'fineprint', id: 'own-hint' }, 'Kept in targets.toml, the list of sites SentiHelx may contact.'), ownWhy),
    submit,
    el('div', { class: 'second' },
      el('p', null, 'No site at hand? The demo scans a small website with flaws on purpose. It runs on this computer and closes at the end.'),
      demo));
  f.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (submit.disabled) return;
    form.url = input.value.trim();
    form.own = own.checked;
    for (const x of [input, own]) x.removeAttribute('aria-invalid');
    urlWhy.replaceChildren(); ownWhy.replaceChildren(); live.textContent = '';
    if (!form.url) return say(input, urlWhy, 'Write the address of the site.');
    if (!own.checked) return say(own, ownWhy, 'Tick the box to continue. SentiHelx only contacts sites their owner allows.');
    if (!/^https?:\/\//i.test(form.url)) return say(input, urlWhy, 'Write the full address, starting with http:// or https://');
    // Looking up the name can take seconds.
    const controls = [input, own, submit, demo];
    for (const x of controls) x.disabled = true;
    submit.textContent = live.textContent = 'Looking up the address';
    try {
      plan(form.url, await invoke('plan', { page: PAGE, url: form.url }));
    } catch (e) {
      for (const x of controls) x.disabled = false;
      submit.textContent = 'See what will be sent';
      live.textContent = '';
      const title = e.step === 'init' && /^error: target /m.test(e.message) ? 'That address cannot be used.'
        : e.step === 'plan' && /^error: could not resolve /m.test(e.message) ? 'That address was not found. Check the name and your connection.' : null;
      if (title) say(input, urlWhy, title, el('span', { class: 'mono' }, readError(e.message)));
      else trouble(e);
    }
  });
  screen(ASK_TITLE, ASK_NOTE, asks(), f);
  if (!stopped) input.focus({ preventScroll: true });
}

/* 2. What will be sent. Nothing has left yet. */
function plan(url, text, changed) {
  let p;
  try { p = readPlan(text); } catch (e) { return failed(e.message); }
  const skipped = p.checks.filter((c) => c.skip).length;
  const row = (k, ...v) => el('div', null, el('dt', null, k), el('dd', null, ...v));
  screen('What will be sent', 'The plan, as SentiHelx lists it. Some checks send more than one request.',
    p.checks.map((c) => c.skip ? lamp(c, 'noverdict', 'Left out', c.skip) : lamp(c, '', null, c.sends + (c.moved ? ', path set in targets.toml' : '') + (c.auth ? ', with your credential' : ''))),
    el('section', { class: 'step' },
      el('h1', { class: 'headline' }, 'Ready. No request has been sent yet'),
      changed ? el('p', { class: 'lead why' }, 'The plan is not the one you approved: targets.toml changed. Read it again before you start.') : null,
      el('p', null, 'Up to ' + (p.checks.length - skipped) + ' checks will run against your site. They only ask for pages: no password is guessed and no form is sent.'),
      el('dl', { class: 'meta' }, row('Site', p.target), row('Goes to', p.ip),
        row('Allowed in', 'targets.toml ', el('button', { type: 'button', class: 'link', on: openFile }, 'Open the file'))),
      ...p.notes.map((n) => el('p', { class: n.startsWith('Warning:') ? 'why' : 'fineprint' }, n)),
      el('div', { class: 'actions' }, btn('Start the scan', () => scanning({ url, plan: text, name: p.target }), true), btn('Change the address', () => address()))));
}

// The viewer's words, so nothing changes name between the scan and the result.
const NO_VERDICT = { NotRun: 'Not run', TimedOut: 'Timed out', Degraded: 'Degraded run' };

/* 3. Progress: one lamp per line the scanner prints. `site` is the approved plan; without it, the demo. */
async function scanning(site) {
  const done = [];
  const count = el('span', { class: 'n' }, '0');
  const why = el('p', { class: 'why', hidden: true });
  const stop = btn('Stop', () => { stop.disabled = true; invoke('stop'); });
  const lamps = () => QUESTIONS.map((q, i) => {
    const c = done[i];
    if (!c) return i === done.length ? lamp(q, 'now', 'Running') : lamp(q, 'waiting', 'Waiting');
    if (c.word === 'VULNERABLE') return lamp(c, 'review' + (STEPS[LEVEL[c.id]] > 2 ? ' top' : ''), 'To review', null, level(c.id, true));
    return c.word in NO_VERDICT ? lamp(c, 'noverdict', NO_VERDICT[c.word], null, level(c.id, false)) : lamp(c, 'clean', 'Clean');
  });
  screen('Checks', 'They run one after another.', lamps(), el('section', { class: 'step' },
    el('h1', { class: 'headline' }, count, ' of ' + QUESTIONS.length + ' checks done'),
    el('p', { class: 'mono' }, site ? site.name : 'The demo site, on this computer.'), why, stop));
  const list = app.querySelector('.lamps');
  const lines = new Channel();
  lines.onmessage = (text) => {
    const c = readProgress(text);
    if (!c) return;
    done.push(c);
    count.textContent = String(done.length);
    list.replaceChildren(...lamps());
    if (done.length % 4 === 0 && done.length < QUESTIONS.length) live.textContent = done.length + ' of ' + QUESTIONS.length + ' checks done';
    if ((c.word === 'Degraded' || c.word === 'TimedOut') && why.dataset.reason !== c.reason) {
      why.dataset.reason = c.reason;
      why.replaceChildren('A check could not finish.', el('span', { class: 'mono' }, c.reason));
      why.hidden = false;
      live.textContent = spoken(why);
    }
  };
  try {
    const end = await invoke('scan', { page: PAGE, site: site && [site.url, site.plan], lines });
    if (end.newPlan) plan(site.url, end.newPlan, true);
    else result(site, end.report);
  } catch (e) {
    if (e.step === 'stopped') address('The scan ended after ' + done.length + ' of ' + QUESTIONS.length + ' checks. No more requests are being sent.');
    else trouble(e);
  }
}

/* 4. Result: the published viewer, unchanged, in a frame. */
function result(site, json) {
  document.body.classList.add('framed');
  const report = JSON.parse(json);
  const nothing = report.summary.ran === 0;
  const reasons = new Set(report.findings.filter((f) => f.status !== 'not_run').map((f) => f.status_reason));
  const reason = reasons.size === 1 ? [...reasons][0] : 'Each check says below why it has no verdict.';
  live.textContent = nothing ? reason : '';
  const saved = el('p', { class: 'mono', role: 'status' });
  const save = btn('Save report', async () => {
    save.disabled = true;
    try {
      const path = await invoke('save');
      if (path) { saved.className = 'mono'; saved.textContent = 'Saved in ' + path; }
    } catch (e) { saved.className = 'why'; saved.textContent = 'The report was not saved: ' + e.message; }
    save.disabled = false;
    save.focus();
  });
  const frame = el('iframe', { title: site ? 'Scan result' : 'Demo result' });
  frame.addEventListener('load', () => {
    const d = frame.contentDocument;
    // Another report dropped here would show under the name of this one.
    for (const type of ['dragover', 'drop']) frame.contentWindow.addEventListener(type, (ev) => { ev.preventDefault(); ev.stopPropagation(); }, true);
    d.querySelector('.topbar').hidden = true;
    // The end of the report explains --fail-on and exit codes, which are for the terminal. Its first line stays: it says
    // what is not covered. Except when nothing ran: there it is about --fail-on too, and the headline already says it.
    new MutationObserver(() => {
      for (const x of d.querySelectorAll(nothing ? '.closing' : '.closing > :not(.endnote)')) x.hidden = true;
    }).observe(d.getElementById('report'), { childList: true });
    const input = d.querySelector('#pick input');
    const files = new DataTransfer();
    files.items.add(new File([json], 'report.json', { type: 'application/json' }));
    input.files = files.files;
    input.dispatchEvent(new Event('change'));
  }, { once: true });
  frame.srcdoc = VIEWER;
  app.replaceChildren(el('header', { class: 'resultbar' }, el('div', { class: 'col topbar' },
    el('div', { class: 'where' }, el('p', { class: 'brand' }, site ? 'Scan result' : 'Demo result'), el('p', { class: 'mono' }, report.target.url),
      nothing ? el('p', { class: 'why' }, reason) : null, saved),
    el('div', { class: 'actions' },
      btn(nothing ? 'Try again' : 'Scan again', () => scanning(site), nothing), save,
      btn(site ? 'Another site' : 'Check my site', () => address(), !site)))), frame);
}

/** What has no place next to a field. */
const trouble = (e) => e.step === 'start' ? broken(e.message) : failed(readError(e.message || String(e)));

/* Any other error of the scanner: a broken targets.toml, an expired credential, a file that cannot be written. */
function failed(message) {
  screen(ASK_TITLE, ASK_NOTE, asks(),
    el('section', { class: 'step' }, el('h1', { class: 'headline' }, 'SentiHelx could not go on'),
      el('p', { class: 'lead why' }, 'It stopped with this message:', el('span', { class: 'mono' }, message)),
      el('p', null, 'If you edited targets.toml, check what you changed.'),
      el('div', { class: 'actions' }, btn('Try again', () => address(), true), btn('Open targets.toml', openFile))));
}

/* The scanner itself cannot start: missing, or blocked by the antivirus. */
function broken(message) {
  screen(ASK_TITLE, ASK_NOTE, asks(),
    el('section', { class: 'step' }, el('h1', { class: 'headline' }, 'The scanner did not start'),
      el('p', { class: 'lead' }, 'A file of SentiHelx is missing or the antivirus blocked it. Nothing was sent to your site.'),
      el('p', { class: 'why' }, 'What Windows said:', el('span', { class: 'mono' }, message)),
      el('p', null, 'If trying again does not help, install SentiHelx again. Your list of sites is kept.'),
      el('div', { class: 'actions' }, btn('Try again', () => address(), true))));
}

[PAGE, VIEWER] = await invoke('start');
const page = new DOMParser().parseFromString(VIEWER, 'text/html');
document.head.prepend(el('style', null, page.querySelector('style').textContent));
QUESTIONS = [...page.querySelectorAll('.lamp.ask')].map((x) => ({ q: x.querySelector('.q').textContent, id: x.querySelector('.id').textContent, level: x.querySelector('.level').textContent }));
LEVEL = Object.fromEntries(QUESTIONS.map((q) => [q.id, q.level]));
address();
