// What the scanner prints, read back. Nothing here touches the page, so Node can test it against the real scanner.

/** The viewer's `sanitize`: a site can put control characters and bidi marks in what the scanner says about it. They show as
 *  visible \uXXXX instead of acting. */
export function clean(value) {
  return String(value).replace(
    /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028\u2029\u202a-\u202e\u2060\u2066-\u2069\ufeff\u{e0000}-\u{e007f}]/gu,
    (c) => { const cp = c.codePointAt(0); return cp > 0xffff ? '\\u{' + cp.toString(16) + '}' : '\\u' + cp.toString(16).padStart(4, '0'); }
  );
}

/** The output of `scan --dry-run`. */
export function readPlan(text) {
  const head = text.split(/^Checks:$/m)[0].split('\n').filter(Boolean);
  const rows = [...text.matchAll(/^ {2}\[\d+\/(\d+)\] (\S+) \((\S+ \S+)\)(.*)$/gm)];
  // Whatever is not understood stops the person from approving half a plan.
  if (!rows.length || rows.length !== Number(rows[0][1])) throw new Error('The plan could not be read in full.');
  return {
    target: (text.match(/^Target: (.*)$/m) || [])[1],
    ip: (text.match(/IP pinned for the whole run: (.*)$/m) || [])[1],
    // Base path, CA file, credentials and warnings: shown as they come.
    notes: head.filter((l) => !/^(Target|Scope|Allowlist fingerprint|LLM): |^Authorized by /.test(l)),
    checks: rows.map(([, , id, sends, tags]) => ({
      id, sends,
      auth: tags.endsWith(' [auth]'),
      moved: tags.startsWith(' [path override;'),
      skip: (tags.match(/ \[not run: (.*?)\](?= \[|$)/) || [])[1] || (tags.includes(' [disabled]') ? 'disabled' : null)
    }))
  };
}

/** One line of a scan, `[3/12] id... OK`, or null if it is another kind of line. */
export function readProgress(line) {
  const m = line.match(/^\[(\d+)\/(\d+)\] (\S+)\.\.\. (\w+)(?: \((.*)\))?$/);
  return m && { n: Number(m[1]), total: Number(m[2]), id: m[3], word: m[4], reason: m[5] || null };
}

/** The reason in `error: <reason>`. */
export const readError = (text) => (text.match(/^error: (.*)$/m) || [, text.trim() || 'It ended without a message.'])[1];
