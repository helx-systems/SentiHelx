// The readers against the real scanner. Usage: node --test app/test/read.test.mjs
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';
import { clean, readError, readPlan, readProgress } from '../ui/read.js';

const exe = fileURLToPath(new URL('../binaries/sentihelx-x86_64-pc-windows-msvc.exe', import.meta.url));
function run(t, args, targets) {
  const cwd = mkdtempSync(join(tmpdir(), 'sentihelx-app-'));
  t.after(() => rmSync(cwd, { recursive: true }));
  if (targets) writeFileSync(join(cwd, 'targets.toml'), targets);
  const { stderr, status } = spawnSync(exe, args, { cwd, encoding: 'utf8', stdio: ['ignore', 'ignore', 'pipe'] });
  return { cwd, status, text: stderr.replaceAll('\r', '') };
}
const WORD = { vulnerable: 'VULNERABLE', ok: 'OK', not_run: 'NotRun', timed_out: 'TimedOut', degraded: 'Degraded' };

for (const args of [['demo'], ['demo', '--fixed']]) {
  test('each lamp says what the report says: ' + args.join(' '), (t) => {
    const { cwd, text } = run(t, [...args, '--format', 'json']);
    const report = JSON.parse(readFileSync(join(cwd, 'sentihelx-demo-report.json'), 'utf8'));
    const lamps = text.split('\n').map(readProgress).filter(Boolean);
    assert.deepEqual(lamps.map((l) => [l.n, l.total, l.id, l.word]), report.findings.map((f, i) => [i + 1, 12, f.test_id, WORD[f.outcome]]));
  });
}

const SITE = `[[target]]
url = "http://192.0.2.1"
allow_private = true
owner = true
allowed_methods = ["GET", "OPTIONS"]
[target.paths]
auth-bypass-admin = "/internal/staff/panel"
[target.credential]
type = "bearer"
value = "demo_token_alice"
`;
const dryRun = ['scan', '--dry-run', '--', 'http://192.0.2.1'];

test('the plan keeps the credential, its warning, the moved path and what is left out', (t) => {
  const { text } = run(t, dryRun, SITE);
  const p = readPlan(text);
  assert.equal(p.target, 'http://192.0.2.1');
  assert.equal(p.ip, '192.0.2.1');
  assert.equal(p.checks.length, 12);
  assert.ok(p.checks.some((c) => c.auth));
  assert.equal(p.checks.find((c) => c.moved).sends, 'GET /internal/staff/panel');
  assert.deepEqual(p.checks.filter((c) => c.skip).map((c) => [c.id, c.skip]), [['methods-trace-enabled', 'method not allowed']]);
  assert.match(p.notes[0], /^Credential: bearer/);
  assert.match(p.notes[1], /^Warning: the credential travels unencrypted/);
  assert.equal(p.notes.length, 2);
  // A check that is not understood is not approved unseen.
  assert.throws(() => readPlan(text.replace(/^ {2}\[7.*\n/m, '')), /could not be read in full/);
});

test('text that a site can choose does not act on the page, as in the viewer', () => {
  assert.equal(clean('a\u202eb\u0007'), 'a\\u202eb\\u0007');
  const rule = (code) => code.match(/\/\[\\u0000.*\/gu/)[0];
  const read = (path) => readFileSync(new URL(path, import.meta.url), 'utf8');
  assert.equal(rule(read('../ui/read.js')), rule(read('../../tools/report-viewer.html')));
});

test('the reason of an error comes without its prefix', (t) => {
  assert.match(readError(run(t, ['init', '--i-own-this', '--', 'foo']).text), /^target foo: invalid URL: /);
  const broken = run(t, dryRun, 'x = [');
  assert.equal(broken.status, 1);
  assert.match(readError(broken.text), /targets\.toml: invalid TOML: /);
  assert.equal(readError(''), 'It ended without a message.');
});
