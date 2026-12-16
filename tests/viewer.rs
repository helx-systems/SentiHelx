//! Guardias estáticas del visor `tools/report-viewer.html` (autocontenido, offline, sin build).
//! Leen el archivo como texto: no ejecutan JS (la lógica de estado se autochequea con `?selftest`).

use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn viewer() -> String {
    let path = root().join("tools").join("report-viewer.html");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("no se pudo leer {}: {e}", path.display()))
}

#[test]
fn viewer_never_builds_html_from_strings_or_evals_code() {
    let html = viewer();
    // Las agujas se arman en dos partes para que este archivo no las contenga.
    let banned = [
        concat!("inner", "HTML"),
        concat!("outer", "HTML"),
        concat!("insertAdjacent", "HTML"),
        concat!("document.", "write"),
        concat!("ev", "al("),
        concat!("new ", "Function"),
    ];
    for needle in banned {
        assert!(!html.contains(needle), "el visor contiene `{needle}`");
    }
}

#[test]
fn viewer_has_csp_that_blocks_network() {
    let html = viewer();
    assert!(
        html.contains("<meta http-equiv=\"Content-Security-Policy\""),
        "falta la meta CSP"
    );
    assert!(
        html.contains("connect-src 'none'"),
        "la CSP debe fijar connect-src 'none'"
    );
    assert!(
        html.contains("default-src 'none'"),
        "la CSP debe partir de default-src 'none'"
    );
}

#[test]
fn viewer_has_no_external_urls() {
    let html = viewer();
    for scheme in ["http://", "https://"] {
        assert!(
            !html.contains(scheme),
            "el visor contiene una URL `{scheme}`"
        );
    }
}

#[test]
fn viewer_stays_under_size_budget() {
    let len = std::fs::metadata(root().join("tools").join("report-viewer.html"))
        .expect("falta tools/report-viewer.html")
        .len();
    assert!(len <= 400 * 1024, "el visor pesa {len} B (tope 400 KiB)");
}

#[test]
fn viewer_knows_the_report_schema_and_selftest() {
    let html = viewer();
    assert!(html.contains("sentihelx.report/1"));
    assert!(html.contains("estadoDe"), "falta la función pura estadoDe");
    assert!(html.contains("selftest"), "falta el autochequeo ?selftest");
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
            // Palabra completa: `inter` no debe saltar con `interface`.
            let hit = decl.match_indices(name).any(|(i, _)| {
                let before = decl[..i].chars().next_back();
                let after = decl[i + name.len()..].chars().next();
                !before.is_some_and(|c| c.is_alphanumeric())
                    && !after.is_some_and(|c| c.is_alphanumeric())
            });
            assert!(!hit, "font-family usa la cara prohibida `{name}`: {decl}");
        }
    }
    assert!(declarations > 0, "el visor no declara ningún font-family");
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
    // B612 Mono pinta la puntuación con huecos ("http: //127. 0. 0. 1: 8080"): los datos van en Spline Sans Mono.
    let html = viewer();
    assert!(
        !html.contains("B612 Mono"),
        "B612 Mono no debe usarse para datos"
    );
    assert!(html.contains("Spline Sans Mono"));
}

#[test]
fn viewer_keeps_brand_and_buttons_on_one_line_and_detail_in_two_columns() {
    let html = viewer();
    assert!(html.contains(".marca,.btn{white-space:nowrap}"));
    assert!(
        html.contains("@media (min-width:720px)"),
        "el detalle necesita su rejilla de 2 columnas desde 720 px"
    );
}

#[test]
fn viewer_headline_has_one_scale_for_every_state() {
    let html = viewer();
    assert!(html.contains("--t-titular:clamp("), "falta la escala única");
    assert!(
        html.matches("var(--t-titular)").count() >= 2,
        "veredicto, vacío y error deben usar la misma escala"
    );
    assert!(
        !html.contains(".veredicto.calma"),
        "el estado limpio usa el mismo tamaño de titular que el de hallazgos"
    );
}

#[test]
fn viewer_meter_is_the_system_language() {
    let html = viewer();
    assert!(
        html.contains(".medidor.xl"),
        "falta el medidor grande del titular"
    );
    assert!(
        html.contains(".medidor.off"),
        "falta la variante apagada sin severidad"
    );
    assert!(
        html.contains("--t-numero:clamp("),
        "el número del titular tiene su propia escala"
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
    assert!(html.contains(".grupo.accion h2{"));
    assert!(html.contains("min-height:56px"));
    assert!(
        html.contains("--sec:48px"),
        "una sola regla de espacio entre grupos"
    );
}

#[test]
fn viewer_microcopy_hides_codes_and_tells_how_to_generate_a_report() {
    let html = viewer();
    assert!(html.contains("--format json --report sentihelx-report.json"));
    assert!(html.contains("no estaba en el baseline"));
    assert!(
        !html.contains("Sin etiqueta del LLM (' + limpio(f.source)"),
        "el código del origen solo va en el detalle"
    );
    assert!(html.contains("El triaje no devolvió etiqueta"));
}

#[test]
fn viewer_surfaces_have_distinct_hover_and_a_light_panel_step() {
    let html = viewer();
    assert!(html.contains(".btn:hover{background:var(--hover);border-color:var(--text)}"));
    assert!(html.contains(".fila>summary:hover{background:var(--hover)}"));
    assert!(
        html.contains("--panel:"),
        "el panel de detalle tiene su propio escalón"
    );
    assert!(html.contains(".detalle .corregir"));
}

#[test]
fn viewer_light_mode_is_warm_paper_not_ice_blue() {
    let html = viewer().to_lowercase();
    assert!(
        !html.contains("#edf7fa"),
        "el fondo claro ya no es azul hielo"
    );
    assert!(!html.contains("#964d09"), "la señal clara ya no es marrón");
}

#[test]
fn viewer_group_notes_are_short_and_the_closing_hides_the_long_detail() {
    let html = viewer();
    assert!(!html.contains("Vulnerables y sin descartar"));
    assert!(html.contains("Cómo se calcula"));
}

#[test]
fn viewer_panels_stay_inside_the_column() {
    let html = viewer();
    assert!(
        !html.contains("margin-inline:calc(-1*var(--i3))"),
        "ningún panel sobresale de los filetes de la columna"
    );
}

#[test]
fn viewer_has_a_single_type_set_and_stays_small() {
    // Decisión cerrada: B612 + Barlow Condensed 600 + Spline Sans Mono. El juego B ya no existe.
    let html = viewer();
    assert!(!html.contains("Source Serif"), "el juego B se borró");
    assert!(!html.contains("data-type"), "ya no hay atributo data-type");
    assert!(!html.contains("get('type')"), "ya no hay parámetro ?type");
    let len = html.len();
    assert!(len <= 140 * 1024, "el visor pesa {len} B (tope 140 KiB)");
}

#[test]
fn viewer_does_not_repeat_the_cli_filler_as_justification() {
    // Sin LLM, el CLI rellena `rationale` con "triaje no disponible: ..."; el visor no lo repite.
    let html = viewer();
    assert!(html.contains("'Justificación', e.degradado ? null : f.rationale"));
}

#[test]
fn viewer_real_reports_follow_the_contract() {
    // Reportes generados por el binario contra scripts/demo_target.py (con y sin LLM).
    let dir = root().join("tests").join("fixtures").join("viewer");
    for name in ["report-real.json", "report-real-no-llm.json"] {
        let text = std::fs::read_to_string(dir.join(name)).unwrap();
        assert!(!text.contains(":\\"), "{name} trae una ruta absoluta");
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["schema"], "sentihelx.report/1", "{name}");
        assert!(v["generated_at"].is_string() && v["target"]["fingerprint"].is_string());
        let findings = v["findings"].as_array().unwrap();
        assert!(findings.len() >= 8, "{name}");
        for f in findings {
            assert!(f["id"].as_str().unwrap().contains('#'), "{name}: id sin #N");
            assert!(f["test_id"].is_string() && f["verdict"].is_string());
            assert!(["ran", "not_run", "timed_out", "degraded"]
                .contains(&f["status"].as_str().unwrap()));
            assert!(f["vulnerable"].is_boolean());
        }
    }
}

// ---------- Ronda 5 ----------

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

/// Contenido exacto del único elemento script, con saltos normalizados como hace el parser HTML.
fn script_body(html: &str) -> String {
    let html = html.replace("\r\n", "\n");
    let start = html.find("<script>").expect("falta el script") + "<script>".len();
    let end = html[start..].find("</script>").expect("falta </script>") + start;
    html[start..end].to_string()
}

#[test]
fn viewer_csp_pins_the_script_by_hash_and_drops_unsafe_inline_for_scripts() {
    use sha2::{Digest, Sha256};
    let html = viewer().replace("\r\n", "\n");
    let expected = base64(&Sha256::digest(script_body(&html).as_bytes()));
    let marker = "script-src 'sha256-";
    let at = html.find(marker).unwrap_or_else(|| {
        panic!("script-src debe fijar el script por hash; hash esperado: sha256-{expected}")
    });
    let rest = &html[at + marker.len()..];
    let got = &rest[..rest.find('\'').unwrap()];
    assert_eq!(
        got, expected,
        "hash desactualizado tras editar el script; pon script-src 'sha256-{expected}'"
    );
    let meta_start = html.find("Content-Security-Policy").unwrap();
    let meta_end = html[meta_start..].find('>').unwrap() + meta_start;
    let csp = &html[meta_start..meta_end];
    let script_src = &csp[csp.find("script-src").unwrap()..];
    let script_src = &script_src[..script_src.find(';').unwrap()];
    assert!(!script_src.contains("unsafe-inline"), "{script_src}");
    assert!(!csp.contains("img-src"), "no hay imágenes: sin img-src");
}

/// Contenido exacto del único elemento style, con saltos normalizados como hace el parser HTML.
fn style_body(html: &str) -> String {
    let html = html.replace("\r\n", "\n");
    let start = html.find("<style>").expect("falta el style") + "<style>".len();
    let end = html[start..].find("</style>").expect("falta </style>") + start;
    html[start..end].to_string()
}

#[test]
fn viewer_csp_pins_the_style_by_hash_and_drops_unsafe_inline_for_styles() {
    use sha2::{Digest, Sha256};
    let html = viewer().replace("\r\n", "\n");
    assert_eq!(
        html.matches("<style").count(),
        1,
        "debe haber un solo <style>"
    );
    let expected = base64(&Sha256::digest(style_body(&html).as_bytes()));
    let meta_start = html.find("Content-Security-Policy").unwrap();
    let meta_end = html[meta_start..].find('>').unwrap() + meta_start;
    let csp = &html[meta_start..meta_end];
    assert!(
        !csp.contains("unsafe-inline"),
        "la CSP no admite unsafe-inline; style-src debe ser 'sha256-{expected}'"
    );
    let marker = "style-src 'sha256-";
    let at = csp.find(marker).unwrap_or_else(|| {
        panic!("style-src debe fijar la hoja por hash; hash esperado: sha256-{expected}")
    });
    let rest = &csp[at + marker.len()..];
    let got = &rest[..rest.find('\'').unwrap()];
    assert_eq!(
        got, expected,
        "hash desactualizado tras editar el style; pon style-src 'sha256-{expected}'"
    );
    // Sin estilos en línea ni escritos por script: el hash de la hoja basta.
    for needle in ["style=", "setAttribute('style'", ".style."] {
        assert!(!html.contains(needle), "no se admite {needle}");
    }
}

#[test]
fn viewer_shows_optional_cwe_and_has_forced_colors_rules() {
    let html = viewer();
    assert!(html.contains("par(null, 'CWE', f.cwe, true)"));
    assert!(html.contains("@media (forced-colors:active)"));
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
        assert!(!html.contains(needle), "el visor contiene `{needle}`");
    }
    // setAttribute solo con nombres de una lista cerrada: nunca href, src ni on*.
    for (i, _) in html.match_indices("setAttribute(") {
        let arg = &html[i + "setAttribute(".len()..];
        let name = arg.trim_start_matches(['\'', '"']);
        let name = &name[..name.find(['\'', '"']).unwrap()];
        assert!(
            !(name.starts_with("on") || ["href", "src", "srcset", "xlink:href"].contains(&name)),
            "setAttribute({name}) no está permitido"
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
    assert!(html.contains("/gu"), "la clase necesita el flag u");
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
const api = vm.runInContext(m[1] + '\n;({ validar, analizar, titular })', ctx);
let n = 0;
for (const f of fs.readdirSync(dir)) {
  if (!f.endsWith('.json') || f === 'report-broken.json') continue;
  const d = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
  const e = api.validar(d);
  if (e) { logs.push('FALLA fixture ' + f + ': ' + e); continue; }
  api.titular(api.analizar(d));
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
                "en CI `node` es obligatorio y no está en el PATH ({e}); el JS del visor no se ejecutó"
            );
            eprintln!("se salta: no hay `node` en el PATH ({e}); el JS del visor no se ejecutó");
            return;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "node falló:\n{stdout}\n{stderr}");
    assert!(!stdout.contains("FALLA"), "{stdout}");
    let line = stdout
        .lines()
        .find(|l| l.starts_with("selftest: "))
        .unwrap_or_else(|| panic!("sin línea selftest:\n{stdout}"));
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
    assert!(html.contains("no es seguro"));
    assert!(html.contains("código 5"));
    assert!(html.contains("function textoFin("));
}

#[test]
fn viewer_empty_and_error_states_have_no_meter_and_share_one_command() {
    let html = viewer();
    let vacio = &html[html.find("id=\"vacio\"").unwrap()..];
    let vacio = &vacio[..vacio.find("</section>").unwrap()];
    assert!(!vacio.contains("medidor"), "el vacío no lleva medidor");
    assert!(
        !html.contains("box.append(medidor("),
        "el error no lleva medidor"
    );
    assert!(
        html.matches("sentihelx scan --target URL --format json --report sentihelx-report.json")
            .count()
            >= 2
    );
}

#[test]
fn viewer_layout_has_stable_severity_grid_and_uniform_group_rules() {
    let html = viewer();
    assert!(html.contains("repeat(4,minmax(0,1fr))"));
    assert!(
        html.contains(".sinh>summary{") && html.contains("border-bottom:1px solid var(--rule)")
    );
    assert!(
        html.contains("minmax(0,1fr);gap:var(--i4)}"),
        "el valor del detalle no se desborda"
    );
}

#[test]
fn viewer_a11y_labels_start_with_visible_text_and_focus_moves_to_the_headline() {
    let html = viewer();
    assert!(!html.contains("aria-label=\"Elegir reporte JSON\""));
    assert!(!html.contains("'Elegir otro reporte JSON'"));
    assert!(html.contains("tabIndex = -1"));
    assert!(html.contains("preventScroll"));
}

#[test]
fn viewer_read_errors_are_not_confused_with_render_bugs() {
    let html = viewer();
    let leer = &html[html.find("async function leer(").unwrap()..];
    let leer = &leer[..leer.find("\nfunction conectar").unwrap()];
    assert!(
        !leer.contains("mostrarTexto(await"),
        "pintar no puede ir dentro del try"
    );
    assert!(leer.contains("console.error(e)"));
}

// ---------- Ronda 6 ----------

#[test]
fn viewer_command_block_scrolls_instead_of_wrapping() {
    let html = viewer();
    let at = html.find(".cmd{").expect("falta .cmd");
    let rule = &html[at..at + html[at..].find('}').unwrap()];
    assert!(
        rule.contains("white-space:nowrap") && rule.contains("overflow-x:auto"),
        "{rule}"
    );
    assert!(
        rule.contains("user-select:all"),
        "se copia entero con un clic"
    );
}

#[test]
fn viewer_severity_row_cannot_outgrow_the_column() {
    let html = viewer();
    assert!(
        !html.contains("max-content)"),
        "las columnas no pueden medir más que la columna"
    );
    assert!(html.contains(".dist li{") && html.contains("min-width:0"));
}

#[test]
fn viewer_counts_use_the_same_words_as_the_closing_and_notes_name_the_real_cause() {
    let html = viewer();
    assert!(html.contains("terminó sin veredicto"));
    assert!(html.contains("no ejecutada"));
    assert!(html.contains("No hubo triaje con LLM; revísalas a mano."));
    assert!(html.contains("function notaRevisar("));
}

#[test]
fn viewer_detail_labels_are_not_tiny() {
    let html = viewer();
    assert!(html.contains(".detalle dt{color:var(--muted);font-size:.8125rem"));
    assert!(html.contains(".meta dt{color:var(--muted);font-size:.8125rem"));
}

// ---------- CodeRabbit: claves no texto y carrera de cargas ----------

const HARNESS_KEYS: &str = r#"
import fs from 'node:fs';
import vm from 'node:vm';
const src = fs.readFileSync(process.argv[2], 'utf8').replace(/\r\n/g, '\n');
const m = src.match(/<script>([\s\S]*?)<\/script>/);
const ctx = { console: { log() {}, error() {} }, location: { search: '' } };
vm.createContext(ctx);
const api = vm.runInContext(m[1] + '\n;({ validar })', ctx);
const bad = [{ toString: null }, { valueOf: null, toString: null }, [], 5, null, true, {}];
const base = (o) => Object.assign({ id: 'a#1', test_id: 'a', category: 'c', severity: 'high', status: 'ran', status_reason: null, vulnerable: true, verdict: 'v', label: null, source: null, rationale: null, fix: null, reference: null, cwe: null }, o);
const doc = (f) => ({ schema: 'sentihelx.report/1', generated_at: 'x', target: { url: 'u', fingerprint: 'f' }, findings: [f] });
const counts = { fixed: 0, new: 0, persisting: 0, not_comparable: 0, clean: 0, no_verdict: 0 };
const withBase = (t) => Object.assign(doc(base({})), { baseline: { generated_at: null, fingerprint: 'f', fingerprint_matches: true, counts, tests: [t] } });
const optional = ['label', 'source', 'status_reason', 'rationale', 'fix', 'reference', 'cwe'];
let n = 0;
const fails = [];
const probe = (nombre, d) => {
  let r;
  try { r = api.validar(d); } catch (e) { fails.push(nombre + ' lanza ' + e.message); return; }
  if (typeof r !== 'string') fails.push(nombre + ' pasa la validación'); else n++;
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
  probe('raiz=' + j, v);
}
console.log(fails.length ? 'FALLA claves: ' + fails.join(' | ') : 'claves: ' + n + ' OK');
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
ctx.mostrarTexto = (t) => calls.push('ok:' + t);
ctx.error = (t) => calls.push('err:' + t);
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
const file = (ms, v, fail, size = 10) => ({ size, text: () => new Promise((res, rej) => setTimeout(() => (fail ? rej(new Error('x')) : res(v)), ms)) });
const out = [];
const caso = async (nombre, a, b, esperado) => {
  calls.length = 0;
  inputs[0].disabled = false;
  const pa = ctx.leer(a);
  await delay(10);
  const pb = ctx.leer(b);
  await Promise.all([pa, pb]);
  await delay(5);
  const ok = JSON.stringify(calls) === JSON.stringify(esperado) && inputs[0].disabled === false;
  out.push((ok ? 'OK ' : 'FALLA ') + nombre + ' ' + JSON.stringify(calls) + ' disabled=' + inputs[0].disabled);
};
await caso('A lenta, B rápida: gana B', file(80, 'A'), file(5, 'B'), ['ok:B']);
await caso('fallo tardío de A no pisa a B', file(80, 'A', true), file(5, 'B'), ['ok:B']);
await caso('B excede el tope: A queda invalidada', file(80, 'A'), file(5, 'B', false, 5 * 1024 * 1024), ['err:El archivo es demasiado grande']);
await caso('fallo de B es de B', file(5, 'A'), file(30, 'B', true), ['ok:A', 'err:No se pudo leer el archivo']);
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
                "en CI `node` es obligatorio y no está en el PATH ({e})"
            );
            eprintln!("se salta: no hay `node` en el PATH ({e})");
            return None;
        }
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success(),
        "node falló:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    Some(stdout)
}

#[test]
fn viewer_validation_never_throws_on_non_text_keys() {
    let Some(stdout) = run_node(HARNESS_KEYS, &[]) else {
        return;
    };
    assert!(!stdout.contains("FALLA"), "{stdout}");
    assert!(
        stdout.contains("claves: ") && stdout.contains(" OK"),
        "{stdout}"
    );
}

#[test]
fn viewer_stale_loads_never_overwrite_the_latest_one() {
    let Some(stdout) = run_node(HARNESS_RACE, &[]) else {
        return;
    };
    assert!(!stdout.contains("FALLA"), "{stdout}");
    assert_eq!(stdout.matches("OK ").count(), 4, "{stdout}");
    let html = viewer();
    assert!(html.contains("++generacion") && html.contains("!== generacion"));
}
