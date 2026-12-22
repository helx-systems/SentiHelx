//! Static guards for the `tools/report-viewer.html` viewer (self-contained, offline, no build).
//! They read the file as text: they do not run JS (the state logic is self-checked with `?selftest`).

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn viewer() -> String {
    let path = root().join("tools").join("report-viewer.html");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()))
}

#[test]
fn viewer_never_builds_html_from_strings_or_evals_code() {
    let html = viewer();
    // The needles are built in two parts so this file does not contain them.
    let banned = [
        concat!("inner", "HTML"),
        concat!("outer", "HTML"),
        concat!("insertAdjacent", "HTML"),
        concat!("document.", "write"),
        concat!("ev", "al("),
        concat!("new ", "Function"),
    ];
    for needle in banned {
        assert!(!html.contains(needle), "the viewer contains `{needle}`");
    }
}

#[test]
fn viewer_has_csp_that_blocks_network() {
    let html = viewer();
    assert!(
        html.contains("<meta http-equiv=\"Content-Security-Policy\""),
        "CSP meta is missing"
    );
    assert!(
        html.contains("connect-src 'none'"),
        "the CSP must set connect-src 'none'"
    );
    assert!(
        html.contains("default-src 'none'"),
        "the CSP must start from default-src 'none'"
    );
}

#[test]
fn viewer_has_no_external_urls() {
    let html = viewer();
    for scheme in ["http://", "https://"] {
        assert!(
            !html.contains(scheme),
            "the viewer contains a `{scheme}` URL"
        );
    }
}

#[test]
fn viewer_stays_under_size_budget() {
    let len = std::fs::metadata(root().join("tools").join("report-viewer.html"))
        .expect("tools/report-viewer.html is missing")
        .len();
    assert!(len <= 400 * 1024, "the viewer weighs {len} B (cap 400 KiB)");
}

#[test]
fn viewer_knows_the_report_schema_and_selftest() {
    let html = viewer();
    assert!(html.contains("sentihelx.report/1"));
    assert!(
        html.contains("stateOf"),
        "the pure function stateOf is missing"
    );
    assert!(
        html.contains("selftest"),
        "the ?selftest self-check is missing"
    );
}

#[test]
fn viewer_font_families_avoid_default_faces() {
    let html = viewer().to_lowercase();
    let banned = [
        "inter",
        "roboto",
        "geist",
        "dm sans",
        "space grotesk",
        "plus jakarta",
        "manrope",
        "poppins",
        "outfit",
        "system-ui",
    ];
    let mut declarations = 0;
    for (start, _) in html.match_indices("font-family") {
        declarations += 1;
        let rest = &html[start..];
        let end = rest.find([';', '}']).unwrap_or(rest.len());
        let decl = &rest[..end];
        for name in banned {
            // Whole word: `inter` must not trigger on `interface`.
            let hit = decl.match_indices(name).any(|(i, _)| {
                let before = decl[..i].chars().next_back();
                let after = decl[i + name.len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric())
                    && !after.is_some_and(|c| c.is_alphanumeric())
            });
            assert!(!hit, "font-family uses the forbidden face `{name}`: {decl}");
        }
    }
    assert!(declarations > 0, "the viewer declares no font-family");
}

#[test]
fn viewer_fixtures_are_valid_reports() {
    let dir = root().join("tests").join("fixtures").join("viewer");
    for name in ["report-full.json", "report-clean.json"] {
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["schema"], "sentihelx.report/1", "{name}");
        assert!(v["findings"].is_array(), "{name}");
    }
}

#[test]
fn viewer_data_face_is_not_the_broken_mono() {
    // B612 Mono draws punctuation with gaps ("http: //127. 0. 0. 1: 8080"): data goes in Spline Sans Mono.
    let html = viewer();
    assert!(
        !html.contains("B612 Mono"),
        "B612 Mono must not be used for data"
    );
    assert!(html.contains("Spline Sans Mono"));
}

#[test]
fn viewer_keeps_brand_and_buttons_on_one_line_and_detail_in_two_columns() {
    let html = viewer();
    assert!(html.contains(".brand,.btn{white-space:nowrap}"));
    assert!(
        html.contains("@media (min-width:720px)"),
        "the detail needs its 2-column grid from 720 px"
    );
}

#[test]
fn viewer_headline_has_one_scale_for_every_state() {
    let html = viewer();
    assert!(
        html.contains("--t-headline:clamp("),
        "the single scale is missing"
    );
    assert!(
        html.matches("var(--t-headline)").count() >= 2,
        "verdict, empty and error must use the same scale"
    );
    assert!(
        !html.contains(".headline.calm"),
        "the clean state uses the same headline size as the findings state"
    );
}

#[test]
fn viewer_meter_is_the_system_language() {
    let html = viewer();
    assert!(
        html.contains(".gauge.xl"),
        "the large headline gauge is missing"
    );
    assert!(
        html.contains(".gauge.off"),
        "the muted no-severity variant is missing"
    );
    assert!(
        html.contains("--t-number:clamp("),
        "the headline number has its own scale"
    );
}

#[test]
fn viewer_header_meta_reads_as_three_instrument_columns() {
    let html = viewer();
    assert!(html.contains("repeat(3,minmax(0,1fr))"));
}

#[test]
fn viewer_primary_group_outweighs_the_rest() {
    let html = viewer();
    assert!(html.contains(".group.action h2{"));
    assert!(html.contains("min-height:56px"));
    assert!(
        html.contains("--sec:48px"),
        "a single spacing rule between groups"
    );
}

#[test]
fn viewer_microcopy_hides_codes_and_tells_how_to_generate_a_report() {
    let html = viewer();
    assert!(html.contains("--format json --report sentihelx-report.json"));
    assert!(html.contains("not in the baseline"));
    assert!(
        !html.contains("No LLM label (' + sanitize(f.source)"),
        "the source code only goes in the detail"
    );
    assert!(html.contains("The triage returned no label"));
}

#[test]
fn viewer_surfaces_have_distinct_hover_and_a_light_panel_step() {
    let html = viewer();
    assert!(html.contains(".btn:hover{background:var(--hover);border-color:var(--text)}"));
    assert!(html.contains(".row>summary:hover{background:var(--hover)}"));
    assert!(
        html.contains("--panel:"),
        "the detail panel has its own step"
    );
    assert!(html.contains(".detail .fixrow"));
}

#[test]
fn viewer_light_mode_is_warm_paper_not_ice_blue() {
    let html = viewer().to_lowercase();
    assert!(
        !html.contains("#edf7fa"),
        "the light background is no longer ice blue"
    );
    assert!(
        !html.contains("#964d09"),
        "the light signal is no longer brown"
    );
}

#[test]
fn viewer_group_notes_are_short_and_the_closing_hides_the_long_detail() {
    let html = viewer();
    assert!(!html.contains("Vulnerable and not dismissed"));
    assert!(html.contains("How it is computed"));
}

#[test]
fn viewer_panels_stay_inside_the_column() {
    let html = viewer();
    assert!(
        !html.contains("margin-inline:calc(-1*var(--i3))"),
        "no panel sticks out past the column rules"
    );
}

#[test]
fn viewer_has_a_single_type_set_and_stays_small() {
    // Closed decision: B612 + Barlow Condensed 600 + Spline Sans Mono. Set B no longer exists.
    let html = viewer();
    assert!(!html.contains("Source Serif"), "set B was deleted");
    assert!(
        !html.contains("data-type"),
        "there is no data-type attribute anymore"
    );
    assert!(
        !html.contains("get('type')"),
        "there is no ?type parameter anymore"
    );
    let len = html.len();
    // 140 KiB until 0.6.0, when the issue keys and their comparison were added.
    assert!(len <= 144 * 1024, "the viewer weighs {len} B (cap 144 KiB)");
}

#[test]
fn viewer_does_not_repeat_the_cli_filler_as_justification() {
    // Without an LLM, the CLI fills `rationale` with "triage unavailable: ..."; the viewer does not repeat it.
    let html = viewer();
    assert!(html.contains("'Rationale', e.isDegraded ? null : f.rationale"));
}

#[test]
fn viewer_real_reports_follow_the_contract() {
    // Reports generated by the binary against scripts/demo_target.py (with and without an LLM).
    let dir = root().join("tests").join("fixtures").join("viewer");
    for name in ["report-real.json", "report-real-no-llm.json"] {
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        assert!(!text.contains(":\\"), "{name} carries an absolute path");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["schema"], "sentihelx.report/1", "{name}");
        assert!(v["generated_at"].is_string() && v["target"]["fingerprint"].is_string());
        let findings = v["findings"].as_array().unwrap();
        assert!(findings.len() >= 8, "{name}");
        for f in findings {
            assert!(
                f["id"].as_str().unwrap().contains('#'),
                "{name}: id without #N"
            );
            assert!(f["test_id"].is_string() && f["verdict"].is_string());
            assert!(["ran", "not_run", "timed_out", "degraded"]
                .contains(&f["status"].as_str().unwrap()));
            assert!(f["vulnerable"].is_boolean());
        }
    }
}

// ---------- CSP hashes and script/stylesheet guards ----------

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16
            | (*chunk.get(1).unwrap_or(&0) as u32) << 8
            | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Exact content of the only script element, with newlines normalized as the HTML parser does.
fn script_body(html: &str) -> String {
    let html = html.replace("\r\n", "\n");
    let start = html.find("<script>").expect("script is missing") + "<script>".len();
    let end = html[start..]
        .find("</script>")
        .expect("</script> is missing")
        + start;
    html[start..end].to_string()
}

#[test]
fn viewer_csp_pins_the_script_by_hash_and_drops_unsafe_inline_for_scripts() {
    use sha2::{Digest, Sha256};
    let html = viewer().replace("\r\n", "\n");
    let expected = base64(&Sha256::digest(script_body(&html).as_bytes()));
    let marker = "script-src 'sha256-";
    let at = html.find(marker).unwrap_or_else(|| {
        panic!("script-src must pin the script by hash; expected hash: sha256-{expected}")
    });
    let rest = &html[at + marker.len()..];
    let got = &rest[..rest.find('\'').unwrap()];
    assert_eq!(
        got, expected,
        "stale hash after editing the script; set script-src 'sha256-{expected}'"
    );
    let meta_start = html.find("Content-Security-Policy").unwrap();
    let meta_end = html[meta_start..].find('>').unwrap() + meta_start;
    let csp = &html[meta_start..meta_end];
    let script_src = &csp[csp.find("script-src").unwrap()..];
    let script_src = &script_src[..script_src.find(';').unwrap()];
    assert!(!script_src.contains("unsafe-inline"), "{script_src}");
    assert!(!csp.contains("img-src"), "there are no images: no img-src");
}

/// Exact content of the only style element, with newlines normalized as the HTML parser does.
fn style_body(html: &str) -> String {
    let html = html.replace("\r\n", "\n");
    let start = html.find("<style>").expect("style is missing") + "<style>".len();
    let end = html[start..].find("</style>").expect("</style> is missing") + start;
    html[start..end].to_string()
}

#[test]
fn viewer_csp_pins_the_style_by_hash_and_drops_unsafe_inline_for_styles() {
    use sha2::{Digest, Sha256};
    let html = viewer().replace("\r\n", "\n");
    assert_eq!(
        html.matches("<style").count(),
        1,
        "there must be a single <style>"
    );
    let expected = base64(&Sha256::digest(style_body(&html).as_bytes()));
    let meta_start = html.find("Content-Security-Policy").unwrap();
    let meta_end = html[meta_start..].find('>').unwrap() + meta_start;
    let csp = &html[meta_start..meta_end];
    assert!(
        !csp.contains("unsafe-inline"),
        "the CSP does not allow unsafe-inline; style-src must be 'sha256-{expected}'"
    );
    let marker = "style-src 'sha256-";
    let at = csp.find(marker).unwrap_or_else(|| {
        panic!("style-src must pin the stylesheet by hash; expected hash: sha256-{expected}")
    });
    let rest = &csp[at + marker.len()..];
    let got = &rest[..rest.find('\'').unwrap()];
    assert_eq!(
        got, expected,
        "stale hash after editing the style; set style-src 'sha256-{expected}'"
    );
    // No inline styles or script-written styles: the stylesheet hash is enough.
    for needle in ["style=", "setAttribute('style'", ".style."] {
        assert!(!html.contains(needle), "{needle} is not allowed");
    }
}

#[test]
fn viewer_shows_optional_cwe_and_has_forced_colors_rules() {
    let html = viewer();
    assert!(html.contains("pair(null, 'CWE', f.cwe, true)"));
    assert!(html.contains("@media (forced-colors:active)"));
}

/// #18: findings with `authenticated: true` carry a visible marker in both the grouped rows and the clean list.
#[test]
fn viewer_marks_findings_seen_through_the_credential() {
    let html = viewer();
    assert!(html.contains("function authNote(f)"));
    assert!(
        html.contains("authNote(f) ? el('span', 'why', authNote(f)) : null"),
        "grouped rows do not show the marker"
    );
    assert!(
        html.contains("(authNote(x.f) ? ' · ' + authNote(x.f) : '')"),
        "the clean list does not show the marker"
    );
}

#[test]
fn viewer_blocks_dom_injection_and_navigation_apis() {
    let html = viewer();
    for needle in [
        "createContextualFragment",
        "DOMParser",
        "srcdoc",
        ".href",
        ".src =",
        "createElement('a'",
        "window.open",
        "location.assign",
        "location.replace",
        "location =",
        "import(",
    ] {
        assert!(!html.contains(needle), "the viewer contains `{needle}`");
    }
    // setAttribute only with names from a closed list: never href, src or on*.
    for (i, _) in html.match_indices("setAttribute(") {
        let arg = &html[i + "setAttribute(".len()..];
        let name = arg.trim_start_matches(['\'', '"']);
        let name = &name[..name.find(['\'', '"']).unwrap()];
        assert!(
            !(name.starts_with("on") || ["href", "src", "srcset", "xlink:href"].contains(&name)),
            "setAttribute({name}) is not allowed"
        );
    }
}

#[test]
fn viewer_neutralizes_invisible_and_tag_characters() {
    let html = viewer();
    assert!(html.contains("\\u200b-\\u200f"));
    assert!(html.contains("\\u2028\\u2029"));
    assert!(html.contains("\\ufeff"));
    assert!(html.contains("\\u00ad"));
    assert!(html.contains("\\u2060"));
    assert!(html.contains("\\u{e0000}-\\u{e007f}"));
    assert!(html.contains("/gu"), "the class needs the u flag");
}

#[test]
fn viewer_hostile_fixture_is_valid_json_with_the_nasty_cases() {
    let dir = root().join("tests").join("fixtures").join("viewer");
    let text = std::fs::read_to_string(dir.join("report-hostile.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["schema"], "sentihelx.report/1");
    let findings = v["findings"].as_array().unwrap();
    assert!(findings.iter().any(|f| f["test_id"] == "__proto__"));
    assert!(findings
        .iter()
        .any(|f| f["verdict"].as_str().unwrap().len() > 4000));
    assert!(text.contains("\\u202e") && text.contains("\\udb40\\udc41"));
}

const HARNESS: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
import path from 'node:path';
const [html, dir] = process.argv.slice(2);
const src = fs.readFileSync(html, 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const logs = [];
const ctx = { console: { log: (s) => logs.push(String(s)), error: (s) => logs.push(String(s)) }, location: { search: '?selftest' } };
vm.createContext(ctx);
const api = vm.runInContext(m[1] + '\n;({ validate, analyze, headlineOf })', ctx);
let n = 0;
for (const f of fs.readdirSync(dir)) {
  if (!f.endsWith('.json') || f === 'report-broken.json') continue;
  const d = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
  const e = api.validate(d);
  if (e) { logs.push('FAIL fixture ' + f + ': ' + e); continue; }
  api.headlineOf(api.analyze(d));
  n++;
}
logs.push('fixtures: ' + n + ' OK');
console.log(logs.join('\n'));
"#;

#[test]
fn viewer_script_runs_selftest_and_loads_every_fixture_under_node() {
    let dir = tempfile::tempdir().unwrap();
    let harness = dir.path().join("harness.mjs");
    std::fs::write(&harness, HARNESS).unwrap();
    let out = match std::process::Command::new("node")
        .arg(&harness)
        .arg(root().join("tools").join("report-viewer.html"))
        .arg(root().join("tests").join("fixtures").join("viewer"))
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "in CI `node` is mandatory and is not on the PATH ({e}); the viewer JS did not run"
            );
            eprintln!("skipped: no `node` on the PATH ({e}); the viewer JS did not run");
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "node failed:\n{stdout}\n{stderr}");
    assert!(!stdout.contains("FAIL"), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("selftest: "))
        .unwrap_or_else(|| panic!("no selftest line:\n{stdout}"));
    let (a, b) = line["selftest: ".len()..].split_once('/').unwrap();
    assert!(
        b.ends_with(" OK") && a == b.trim_end_matches(" OK"),
        "{line}"
    );
    assert!(stdout.contains("fixtures: 5 OK"), "{stdout}");
}

#[test]
fn viewer_closing_never_claims_safety_with_unfinished_tests() {
    let html = viewer();
    assert!(html.contains("not safe"));
    assert!(html.contains("code 5"));
    assert!(html.contains("function endText("));
}

#[test]
fn viewer_empty_and_error_states_have_no_meter_and_share_one_command() {
    let html = viewer();
    let empty = &html[html.find("id=\"empty\"").unwrap()..];
    let empty = &empty[..empty.find("</section>").unwrap()];
    assert!(!empty.contains("gauge"), "the empty state has no gauge");
    assert!(
        !html.contains("box.append(gauge("),
        "the error state has no gauge"
    );
    assert!(
        html.matches("sentihelx scan URL --format json --report sentihelx-report.json")
            .count()
            >= 2
    );
}

#[test]
fn viewer_layout_has_stable_severity_grid_and_uniform_group_rules() {
    let html = viewer();
    assert!(html.contains("repeat(4,minmax(0,1fr))"));
    assert!(
        html.contains(".cleanbox>summary{") && html.contains("border-bottom:1px solid var(--rule)")
    );
    assert!(
        html.contains("minmax(0,1fr);gap:var(--i4)}"),
        "the detail value does not overflow"
    );
}

#[test]
fn viewer_a11y_labels_start_with_visible_text_and_focus_moves_to_the_headline() {
    let html = viewer();
    assert!(!html.contains("aria-label=\"Choose report JSON\""));
    assert!(!html.contains("'Choose another report JSON'"));
    assert!(html.contains("tabIndex = -1"));
    assert!(html.contains("preventScroll"));
}

#[test]
fn viewer_read_errors_are_not_confused_with_render_bugs() {
    let html = viewer();
    let read_fn = &html[html.find("async function readFile(").unwrap()..];
    let read_fn = &read_fn[..read_fn.find("\nfunction wireInput").unwrap()];
    assert!(
        !read_fn.contains("showText(await"),
        "painting cannot go inside the try"
    );
    assert!(read_fn.contains("console.error(e)"));
}

// ---------- layout and microcopy ----------

#[test]
fn viewer_command_block_scrolls_instead_of_wrapping() {
    let html = viewer();
    let at = html.find(".command{").expect(".command is missing");
    let rule = &html[at..at + html[at..].find('}').unwrap()];
    assert!(
        rule.contains("white-space:nowrap") && rule.contains("overflow-x:auto"),
        "{rule}"
    );
    assert!(
        rule.contains("user-select:all"),
        "it is copied whole with one click"
    );
}

#[test]
fn viewer_severity_row_cannot_outgrow_the_column() {
    let html = viewer();
    assert!(
        !html.contains("max-content)"),
        "the columns cannot be wider than the column"
    );
    assert!(html.contains(".dist li{") && html.contains("min-width:0"));
}

#[test]
fn viewer_counts_use_the_same_words_as_the_closing_and_notes_name_the_real_cause() {
    let html = viewer();
    assert!(html.contains("finished without a verdict"));
    assert!(html.contains("not run"));
    assert!(html.contains("There was no LLM triage; review them by hand."));
    assert!(html.contains("function reviewNote("));
}

#[test]
fn viewer_detail_labels_are_not_tiny() {
    let html = viewer();
    assert!(html.contains(".detail dt{color:var(--muted);font-size:.8125rem"));
    assert!(html.contains(".meta dt{color:var(--muted);font-size:.8125rem"));
}

// ---------- non-text keys and load races ----------

const HARNESS_KEYS: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(process.argv[2], 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const ctx = { console: { log() {}, error() {} }, location: { search: '' } };
vm.createContext(ctx);
const api = vm.runInContext(m[1] + '\n;({ validate })', ctx);
const bad = [{ toString: null }, { valueOf: null, toString: null }, [], 5, null, true, {}];
const base = (o) => Object.assign({ id: 'a#1', test_id: 'a', category: 'c', severity: 'high', status: 'ran', status_reason: null, vulnerable: true, verdict: 'v', label: null, source: null, rationale: null, fix: null, reference: null, cwe: null }, o);
const doc = (f) => ({ schema: 'sentihelx.report/1', generated_at: 'x', target: { url: 'u', fingerprint: 'f' }, findings: [f] });
const counts = { fixed: 0, new: 0, persisting: 0, not_comparable: 0, clean: 0, no_verdict: 0 };
const withBase = (t) => Object.assign(doc(base({})), { baseline: { generated_at: null, fingerprint: 'f', fingerprint_matches: true, counts, tests: [t] } });
const optional = ['label', 'source', 'status_reason', 'rationale', 'fix', 'reference', 'cwe'];
let n = 0;
const fails = [];
const probe = (name, d) => {
  let r;
  try { r = api.validate(d); } catch (e) { fails.push(name + ' throws ' + e.message); return; }
  if (typeof r !== 'string') fails.push(name + ' passes validation'); else n++;
};
for (const v of bad) {
  const j = JSON.stringify(v);
  for (const field of ['id', 'test_id', 'category', 'severity', 'status', 'verdict', 'vulnerable', ...optional]) {
    if (v === null && optional.includes(field)) continue;
    if (v === true && field === 'vulnerable') continue;
    probe(field + '=' + j, doc(base({ [field]: v })));
  }
  probe('schema=' + j, Object.assign(doc(base({})), { schema: v }));
  if (!Array.isArray(v)) probe('findings=' + j, Object.assign(doc(base({})), { findings: v }));
  probe('baseline.test_id=' + j, withBase({ test_id: v, class: 'new' }));
  probe('baseline.class=' + j, withBase({ test_id: 'a', class: v }));
  probe('root=' + j, v);
}
console.log(fails.length ? 'FAIL keys: ' + fails.join(' | ') : 'keys: ' + n + ' OK');
"#;

const HARNESS_RACE: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(process.argv[2], 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const inputs = [{ disabled: false }];
let live = false;
const doc = { querySelectorAll: () => (live ? inputs : []), addEventListener() {}, getElementById: () => ({}), body: { setAttribute() {}, removeAttribute() {} }, documentElement: {} };
const ctx = { console: { log() {}, error() {} }, location: { search: '' }, document: doc, setTimeout };
vm.createContext(ctx);
vm.runInContext(m[1], ctx);
live = true;
const calls = [];
ctx.showText = (t) => calls.push('ok:' + t);
ctx.error = (t) => calls.push('err:' + t);
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const file = (ms, v, fail, size = 10) => ({ size, text: () => new Promise((res, rej) => setTimeout(() => (fail ? rej(new Error('x')) : res(v)), ms)) });
const out = [];
const testCase = async (name, a, b, expected) => {
  calls.length = 0;
  inputs[0].disabled = false;
  const pa = ctx.readFile(a);
  await delay(10);
  const pb = ctx.readFile(b);
  await Promise.all([pa, pb]);
  await delay(5);
  const ok = JSON.stringify(calls) === JSON.stringify(expected) && inputs[0].disabled === false;
  out.push((ok ? 'OK ' : 'FAIL ') + name + ' ' + JSON.stringify(calls) + ' disabled=' + inputs[0].disabled);
};
await testCase('A slow, B fast: B wins', file(80, 'A'), file(5, 'B'), ['ok:B']);
await testCase('late failure of A does not clobber B', file(80, 'A', true), file(5, 'B'), ['ok:B']);
await testCase('B exceeds the cap: A is invalidated', file(80, 'A'), file(5, 'B', false, 5 * 1024 * 1024), ['err:The file is too large']);
await testCase('failure of B stays with B', file(5, 'A'), file(30, 'B', true), ['ok:A', 'err:Could not read the file']);
console.log(out.join('\n'));
"#;

fn run_node(harness: &str, extra: &[PathBuf]) -> Option<String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("h.mjs");
    std::fs::write(&file, harness).unwrap();
    let out = match std::process::Command::new("node")
        .arg(&file)
        .arg(root().join("tools").join("report-viewer.html"))
        .args(extra)
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            assert!(
                std::env::var_os("CI").is_none(),
                "in CI `node` is mandatory and is not on the PATH ({e})"
            );
            eprintln!("skipped: no `node` on the PATH ({e})");
            return None;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "node failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(stdout)
}

#[test]
fn viewer_validation_never_throws_on_non_text_keys() {
    let Some(stdout) = run_node(HARNESS_KEYS, &[]) else {
        return;
    };
    assert!(!stdout.contains("FAIL"), "{stdout}");
    assert!(
        stdout.contains("keys: ") && stdout.contains(" OK"),
        "{stdout}"
    );
}

#[test]
fn viewer_stale_loads_never_overwrite_the_latest_one() {
    let Some(stdout) = run_node(HARNESS_RACE, &[]) else {
        return;
    };
    assert!(!stdout.contains("FAIL"), "{stdout}");
    assert_eq!(stdout.matches("OK ").count(), 4, "{stdout}");
    let html = viewer();
    assert!(html.contains("++loadSeq") && html.contains("!== loadSeq"));
}

// ---------- issue keys ----------

/// Renders reports into a minimal fake DOM and returns the text nodes, so what reaches the page is observable:
/// keys must arrive as text (never markup), invisible characters visible, and malformed `issues` ignored.
const HARNESS_ISSUES: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(process.argv[2], 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const tags = new Set();
const markup = [];
class Node {
  constructor(tag, text) { this.tag = tag; this.text = text; this.children = []; }
  append(...c) { this.children.push(...c); }
  replaceChildren(...c) { this.children = c; }
  setAttribute() {}
  focus() {}
  set textContent(v) { this.children = [new Node('#text', String(v))]; }
  set innerHTML(v) { markup.push(v); }
  texts(out = []) { if (this.tag === '#text') out.push(this.text); for (const c of this.children) c.texts(out); return out; }
}
let mounts = {};
const document = {
  createElement: (t) => { tags.add(t); return new Node(t); },
  createTextNode: (t) => new Node('#text', String(t)),
  getElementById: (id) => (mounts[id] ||= new Node('div')),
  querySelectorAll: () => [], addEventListener() {},
  body: { setAttribute() {}, removeAttribute() {} },
};
const ctx = { console: { log() {}, error() {} }, location: { search: '' }, document, Node, window: { scrollTo() {} } };
vm.createContext(ctx);
const api = vm.runInContext(m[1] + '\n;({ validate, renderReport })', ctx);
const render = (d) => {
  const invalid = api.validate(d);
  if (invalid) return ['INVALID ' + invalid];
  mounts = {};
  api.renderReport(d);
  return mounts.report.texts();
};
const finding = (o) => Object.assign({ id: 'a#1', test_id: 'a', category: 'c', severity: 'high', status: 'ran', status_reason: null, vulnerable: true, verdict: 'VULNERABLE: x', label: null, source: null, rationale: null, fix: null, reference: null }, o);
const report = (f, baseline) => Object.assign({ schema: 'sentihelx.report/1', generated_at: 'x', target: { url: 'u', fingerprint: 'f' }, findings: [finding(f)] }, baseline ? { baseline } : {});
const counts = { fixed: 0, new: 1, persisting: 0, not_comparable: 0, clean: 0, no_verdict: 0 };
const baseline = (o, t) => Object.assign({ generated_at: null, fingerprint: 'f', fingerprint_matches: true, counts, tests: [Object.assign({ test_id: 'a', class: 'new' }, t)] }, o);
const hostile = '<img src=x onerror=alert(1)>\u202e';
const shown = '<img src=x onerror=alert(1)>\\u202e';
const fails = [];
const check = (name, ok, seen) => { if (!ok) fails.push(name + ': ' + JSON.stringify(seen)); };

let t = render(report({ issues: [hostile, '/.env'] }, baseline({ issues_compared: false }, { new: [hostile], fixed: ['/.git/HEAD'], not_comparable: ['/metrics'] })));
check('detail keys', t.includes('Issues') && t.includes(shown + ', /.env'), t);
check('comparison keys', t.includes('new: ' + shown + '; fixed: /.git/HEAD; not comparable: /metrics'), t);
check('notice', t.some((s) => s.includes('no issue keys')), t);
check('raw control character', !t.some((s) => s.includes('\u202e')), t);

t = render(report({}, baseline({}, {})));
check('report without keys', !t.includes('Issues') && !t.some((s) => s.includes('no issue keys') || s.startsWith('new:')), t);
t = render(report({ issues: [] }, baseline({ issues_compared: true }, {})));
check('compared by key', !t.includes('Issues') && !t.some((s) => s.includes('no issue keys')), t);

t = render(report({ issues: ['x'] }, baseline({}, { class: 'persisting' })));
check('persisting is excused', t.includes('For --fail-on, counting what is not persisting in the comparison above: ') && t.includes('high 0') && t.some((s) => s.includes('left probes without an answer')), t);
t = render(report({}));
check('no baseline', t.includes('If you use --fail-on: ') && t.includes('high 1') && !t.some((s) => s.includes('not persisting') || s.includes('left probes')), t);

for (const status of ['not_run', 'timed_out']) {
  t = render(report({ status, vulnerable: false }));
  check('no check ran: ' + status, t.some((s) => s.startsWith('End of report. No check ran: --fail-on exits with code 5.')) && !t.some((s) => s.includes('Nothing requires') || s.includes('do not change the exit code') || s.includes('If you use --fail-on')), t);
}

for (const bad of ['abc', 5, null, true, { length: 1 }, [1, null, {}, { toString: null }, ['x']]]) {
  try {
    t = render(report({ issues: bad }, baseline({ issues_compared: 'no' }, { new: bad, fixed: bad, not_comparable: bad })));
    check('malformed ' + JSON.stringify(bad), !t.includes('Issues') && !t.some((s) => s.startsWith('new:') || s.startsWith('INVALID') || s.includes('no issue keys')), t);
  } catch (e) { fails.push('malformed ' + JSON.stringify(bad) + ' throws ' + e.message); }
}
check('markup', markup.length === 0 && !['img', 'script', 'iframe'].some((x) => tags.has(x)), [markup, [...tags]]);
console.log(fails.length ? 'FAIL issues: ' + fails.join(' | ') : 'issues: OK');
"#;

#[test]
fn viewer_shows_issue_keys_as_text_and_reports_without_them_as_before() {
    let Some(stdout) = run_node(HARNESS_ISSUES, &[]) else {
        return;
    };
    assert!(stdout.contains("issues: OK"), "{stdout}");
}
