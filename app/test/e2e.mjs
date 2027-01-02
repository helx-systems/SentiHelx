// Drives the real window: the built executable, its WebView2 and the scanner inside.
// Usage: node app/test/e2e.mjs <sentihelx-app.exe> [folder for screenshots]
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer as tcp } from 'node:net';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';

const exe = resolve(process.argv[2]), shots = process.argv[3];
const sleep = (ms) => new Promise((ok) => setTimeout(ok, ms));
async function until(what, f, ms = 15000) {
  for (const end = Date.now() + ms; Date.now() < end; await sleep(50)) {
    const v = await f();
    if (v) return v;
  }
  throw new Error('waited too long: ' + what);
}
const freePort = () => new Promise((ok) => { const s = tcp().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => ok(port)); }); });

const CLOSE = `Add-Type -Namespace W -Name U -MemberDefinition '[DllImport("user32", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindowEx(IntPtr a, IntPtr b, string c, string t); [DllImport("user32")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p); [DllImport("user32")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);'
$h = [IntPtr]::Zero; $p = 0
while (($h = [W.U]::FindWindowEx(0, $h, 'Tauri Window', 'SentiHelx')) -ne 0) { [void][W.U]::GetWindowThreadProcessId($h, [ref]$p); if ($p -eq PID) { [void][W.U]::PostMessage($h, 16, 0, 0) } }`;

/** One window, with its own list of sites. */
async function open(file, data) {
  const app = spawn(file, [], {
    env: { ...process.env, SENTIHELX_APP_DATA: data, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: '--remote-debugging-port=0', SENTIHELX_LLM: 'not-an-llm' },
    stdio: 'ignore'
  });
  // The browser writes here the port it took. The one of an earlier window does not answer.
  const port = () => readFileSync(join(data, 'webview', 'EBWebView', 'DevToolsActivePort'), 'utf8').split('\n')[0];
  const page = await until('the window', async () => {
    try { return (await (await fetch(`http://127.0.0.1:${port()}/json`)).json()).find((p) => p.type === 'page' && p.url.startsWith('http')); } catch { return null; }
  }, 30000).catch((e) => { app.kill(); throw e; });
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise((ok, no) => { ws.onopen = ok; ws.onerror = no; });
  const waiting = new Map(), problems = [];
  let last = 0;
  ws.onmessage = ({ data: raw }) => {
    const m = JSON.parse(raw);
    if (m.id) { waiting.get(m.id)(m); waiting.delete(m.id); }
    else if (m.method === 'Runtime.exceptionThrown') problems.push(m.params.exceptionDetails.exception?.description || m.params.exceptionDetails.text);
    else if (m.method === 'Log.entryAdded' && m.params.entry.level === 'error') problems.push(m.params.entry.text);
  };
  const send = (method, params = {}) => new Promise((ok, no) => {
    if (ws.readyState !== WebSocket.OPEN) return no(new Error('the window is closed'));
    waiting.set(++last, (m) => (m.error ? no(new Error(method + ': ' + m.error.message)) : ok(m.result)));
    ws.send(JSON.stringify({ id: last, method, params }));
  });
  const js = async (code) => {
    const r = await send('Runtime.evaluate', { expression: code, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(code + ': ' + (r.exceptionDetails.exception?.description || r.exceptionDetails.text));
    return r.result.value;
  };
  await send('Runtime.enable');
  await send('Log.enable');
  // Keys reach the page also when another window is in front.
  await send('Emulation.setFocusEmulationEnabled', { enabled: true });
  // Chromium drops the keys that come before the first paint.
  await until('the first paint', () => js('performance.getEntriesByName("first-contentful-paint").length'));
  const title = () => js('document.querySelector("h1")?.textContent');
  const w = {
    app, js, problems, title,
    at: (t, ms) => until(t, async () => (await title()) === t, ms),
    press: (t) => js(`[...document.querySelectorAll('button')].find((b) => b.textContent === ${JSON.stringify(t)}).click()`),
    // Real keys, so what the person gets with a keyboard is what is tested.
    type: async (url) => {
      await js('document.getElementById("url").focus(); document.getElementById("url").select()');
      await send('Input.insertText', { text: url });
    },
    key: async (key, code, vk, text) => {
      await send('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: vk, text });
      await send('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: vk });
    },
    // The page inside the frame, once the viewer has the report.
    viewer: () => until('the viewer', () => js(`(() => {
      const d = document.querySelector('iframe')?.contentDocument, r = d?.getElementById('report');
      return r && !r.hidden && r.querySelector('.headline') && {
        headline: r.querySelector('.headline').textContent, bar: d.querySelector('.topbar').hidden,
        terminal: d.querySelector('.thresholds')?.hidden ?? true, font: d.defaultView.getComputedStyle(d.body).fontFamily, ground: d.defaultView.getComputedStyle(d.body).backgroundColor };
    })()`)),
    shot: async (name) => {
      if (!shots) return;
      mkdirSync(shots, { recursive: true });
      await sleep(150);
      writeFileSync(join(shots, name + '.png'), Buffer.from((await send('Page.captureScreenshot')).data, 'base64'));
    },
    reload: () => send('Page.reload'),
    said: () => js('document.getElementById("live").textContent'),
    // The window of 640 x 560 with a zoom of 200%.
    zoomed: (on) => on ? send('Emulation.setDeviceMetricsOverride', { width: 320, height: 280, deviceScaleFactor: 2, mobile: false }) : send('Emulation.clearDeviceMetricsOverride'),
    // As the X does: the process has other windows, so the message goes to the one the person sees.
    close: async () => {
      const ended = new Promise((ok) => app.once('exit', () => ok(true)));
      spawn('powershell', ['-NoProfile', '-Command', CLOSE.replace('PID', app.pid)], { stdio: 'ignore' });
      if (await Promise.race([ended, sleep(15000)])) return;
      app.kill();
      throw new Error('the window did not close');
    }
  };
  return w;
}

const temp = mkdtempSync(join(tmpdir(), 'sentihelx-e2e-'));
const data = join(temp, 'data of Ana');
let hits = 0, slow = 0, hangUp = false;
const site = createServer((req, res) => { hits++; if (hangUp) req.socket.destroy(); else setTimeout(() => res.end('hello'), slow); });
await new Promise((ok) => site.listen(0, '127.0.0.1', ok));
const own = 'http://127.0.0.1:' + site.address().port;
const windows = [];
const launch = async (...args) => { const w = await open(...args); windows.push(w); return w; };
const why = (id) => `document.getElementById(${JSON.stringify(id)}).textContent`;

const steps = {
  async 'the questions come from the viewer, and the focus is on the address'() {
    await w.at('Check a site you own');
    assert.equal(await w.js('document.querySelectorAll(".lamp.ask").length'), 12);
    assert.equal(await w.js('document.activeElement.id'), 'url');
    assert.match(await w.js('getComputedStyle(document.body).fontFamily'), /B612/);
    await w.shot('1-address');
  },
  async 'an error is said aloud also when the focus does not move'() {
    await w.key('Enter', 'Enter', 13, '\r');
    await until('the error', async () => (await w.said()) === 'Write the address of the site.');
    await w.js('window.heard = []; new MutationObserver(() => heard.push(document.getElementById("live").textContent)).observe(document.getElementById("live"), { childList: true })');
    await w.key('Enter', 'Enter', 13, '\r');
    await until('the same error, said again', async () => (await w.js('heard.join("|")')) === '|Write the address of the site.');
  },
  async 'without the box nothing is asked or sent'() {
    await w.type(own); await w.key('Enter', 'Enter', 13, '\r');
    await until('the reason', () => w.js(why('own-why') + ".startsWith('Tick the box')"));
    assert.equal(existsSync(join(data, 'targets.toml')), false);
  },
  async 'an address the scanner refuses says why next to the field'() {
    await w.type(own + '/?q=1'); await w.js('document.getElementById("own").click()'); await w.press('See what will be sent');
    await until('the reason', () => w.js(why('url-why')));
    assert.match(await w.js(why('url-why')), /^That address cannot be used\..*query/);
    await w.shot('2-refused');
    assert.equal(await w.js('document.getElementById("own").disabled'), false);
  },
  async 'the permission does not carry over to another address'() {
    await w.type(own);
    assert.equal(await w.js('document.getElementById("own").checked'), false);
  },
  async 'the plan shows the site and sends nothing, with the keyboard alone'() {
    await w.key('Tab', 'Tab', 9); await w.key(' ', 'Space', 32, ' '); await w.key('Enter', 'Enter', 13, '\r');
    await w.at('Ready. No request has been sent yet');
    assert.equal(await w.js('document.querySelector(".meta dd").textContent'), own);
    assert.equal(await w.js('document.querySelectorAll(".lamp").length'), 12);
    assert.equal(hits, 0);
    await w.shot('3-plan');
  },
  async 'a list of sites edited meanwhile asks again'() {
    const file = join(data, 'targets.toml'), list = readFileSync(file, 'utf8');
    writeFileSync(file, list.replace(', "OPTIONS"', ''));
    await w.press('Start the scan');
    await until('the notice', () => w.js('document.querySelector(".lead.why")?.textContent'));
    assert.equal(hits, 0);
    await w.shot('4-changed');
    writeFileSync(file, list);
    await w.press('Change the address'); await w.press('See what will be sent');
    await w.at('Ready. No request has been sent yet');
  },
  async 'the window does not leave the app for another page'() {
    await w.js('void (location.href = ' + JSON.stringify(own) + ')');
    await sleep(1000);
    assert.equal(await w.title(), 'Ready. No request has been sent yet');
  },
  async 'stop ends the requests and keeps the address'() {
    slow = 400;
    await w.press('Start the scan');
    await until('a check done', () => w.js('Number(document.querySelector("h1 .n")?.textContent) > 0'));
    await until('the progress, said aloud', async () => (await w.said()) === '4 of 12 checks done');
    await w.shot('5-scanning');
    await w.press('Stop');
    await w.at('Stopped. No report was saved', 3000);
    await w.shot('6-stopped');
    const then = hits;
    await sleep(1500);
    assert.equal(hits, then);
    assert.equal(await w.js('document.getElementById("url").value'), own);
  },
  async 'a reload ends the scan, and no other one starts'() {
    await w.press('See what will be sent'); await w.at('Ready. No request has been sent yet');
    assert.equal(await w.js('document.getElementById("live").textContent'), '');
    await w.press('Start the scan');
    await until('a check done', () => w.js('Number(document.querySelector("h1 .n")?.textContent) > 0'));
    await w.reload();
    await w.at('Check a site you own');
    const then = hits;
    await sleep(1500);
    assert.equal(hits, then);
  },
  async 'the result is the one of the viewer'() {
    slow = 0;
    await w.type(own); await w.js('document.getElementById("own").click()');
    await w.press('See what will be sent'); await w.at('Ready. No request has been sent yet');
    await w.press('Start the scan');
    const v = await w.viewer();
    assert.match(v.headline, /vulnerable/); assert.equal(v.bar, true); assert.equal(v.terminal, true);
    assert.match(v.font, /B612/); assert.equal(v.ground, await w.js('getComputedStyle(document.body).backgroundColor'));
    await w.shot('7-result');
    await w.press('Another site'); await w.at('Check a site you own');
  },
  async 'the demo'() {
    await w.press('Run the demo');
    assert.equal((await w.viewer()).headline, '12 vulnerable to review by hand');
    await w.shot('8-demo');
    // Another report dropped on it would show under this name.
    await w.js(`(() => {
      const f = document.querySelector('iframe').contentWindow, files = new DataTransfer();
      files.items.add(new File(['{}'], 'other.json'));
      f.document.body.dispatchEvent(new f.DragEvent('drop', { dataTransfer: files, bubbles: true, cancelable: true }));
    })()`);
    await sleep(300);
    assert.equal((await w.viewer()).headline, '12 vulnerable to review by hand');
  },
  async 'a site that is off says it from the first check'() {
    const off = 'http://127.0.0.1:' + await freePort();
    await w.press('Check my site'); await w.type(off); await w.js('document.getElementById("own").click()');
    await w.press('See what will be sent'); await w.at('Ready. No request has been sent yet'); await w.press('Start the scan');
    await until('the reason', () => w.js('!document.querySelector(".step .why")?.hidden && document.querySelector(".step .why").textContent.includes("connection refused")'));
    await w.shot('9-off');
    assert.match(await w.said(), /^A check could not finish\. \w/);
    assert.match(await w.js('document.querySelector(".lamp.noverdict .level").textContent'), /^severity if found: \w+$/);
    await w.press('Stop'); await w.at('Stopped. No report was saved', 3000);
  },
  async 'a result without answers says why, and fits with a zoom of 200%'() {
    hangUp = true;
    await w.type(own); await w.js('document.getElementById("own").click()');
    await w.press('See what will be sent'); await w.at('Ready. No request has been sent yet'); await w.press('Start the scan');
    assert.equal((await w.viewer()).headline, 'No check finished');
    assert.equal(await w.said(), await w.js('document.querySelector(".resultbar .why").textContent'));
    await w.zoomed(true);
    await w.shot('12-zoom');
    assert.ok(await w.js('document.querySelector("iframe").clientHeight >= 200 && document.documentElement.scrollHeight > innerHeight && document.documentElement.scrollWidth <= innerWidth'));
    await w.zoomed(false);
    hangUp = false;
    await w.press('Another site'); await w.at('Check a site you own');
  },
  async 'a broken list of sites shows the words of the scanner'() {
    const file = join(data, 'targets.toml'), list = readFileSync(file, 'utf8');
    writeFileSync(file, 'x = [');
    await w.press('See what will be sent'); await w.at('SentiHelx could not go on');
    assert.match(await w.js('document.getElementById("lead").textContent'), /invalid TOML/);
    await w.shot('10-broken-list');
    writeFileSync(file, list);
    await w.press('Try again'); await w.at('Check a site you own');
  },
  async 'closing it during a scan ends the scan and cleans up'() {
    slow = 400;
    await w.type(own); await w.js('document.getElementById("own").click()');
    await w.press('See what will be sent'); await w.at('Ready. No request has been sent yet'); await w.press('Start the scan');
    await until('a check done', () => w.js('Number(document.querySelector("h1 .n")?.textContent) > 0'));
    assert.deepEqual(w.problems, []);
    await w.close();
    const then = hits;
    await sleep(1500);
    assert.equal(hits, then);
    assert.deepEqual(readdirSync(data).filter((f) => f.startsWith('run-')), []);
  },
  async 'the scan does not outlive an app that ends badly'() {
    w = await launch(exe, data);
    await w.at('Check a site you own');
    await w.type(own); await w.js('document.getElementById("own").click()');
    await w.press('See what will be sent'); await w.at('Ready. No request has been sent yet'); await w.press('Start the scan');
    await until('a check done', () => w.js('Number(document.querySelector("h1 .n")?.textContent) > 0'));
    const ended = new Promise((ok) => w.app.once('exit', ok));
    w.app.kill();
    await ended;
    const then = hits;
    await sleep(1500);
    assert.equal(hits, then);
  },
  async 'without the scanner, it says what Windows said'() {
    const alone = join(temp, 'alone');
    mkdirSync(alone);
    copyFileSync(exe, join(alone, 'sentihelx-app.exe'));
    w = await launch(join(alone, 'sentihelx-app.exe'), data);
    await w.at('Check a site you own'); await w.press('Run the demo'); await w.at('The scanner did not start');
    await w.shot('11-no-scanner');
    await w.close();
  }
};

let w, bad = 0;
assert.ok(existsSync(join(dirname(exe), 'sentihelx.exe')), 'sentihelx.exe must be next to the app');
try {
  w = await launch(exe, data);
  for (const [name, step] of Object.entries(steps)) {
    try { await step(); console.log('ok   ' + name); } catch (e) {
      bad++;
      console.log('FAIL ' + name + '\n     ' + e.message + '\n     screen: ' + await w.title().catch(() => 'closed') + '\n     ' + w.problems.join('\n     '));
      break;
    }
  }
} catch (e) {
  bad++;
  console.log('FAIL ' + e.message);
} finally {
  site.closeAllConnections(); site.close();
  for (const x of windows) if (x.app.exitCode === null && x.app.signalCode === null) await x.close();
  // WebView2 lets go of its files a moment after the window. The retries of rmSync miss a file added meanwhile on Node 22.
  await until('the temporary folder to be free', () => { try { rmSync(temp, { recursive: true }); return true; } catch { return false; } });
}
process.exit(bad);
