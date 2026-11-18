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
    assert!(html.contains("centinela.report/1"));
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
        assert_eq!(v["schema"], "centinela.report/1", "{name}");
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
    assert!(html.contains("--format json --report reporte.json"));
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
        assert_eq!(v["schema"], "centinela.report/1", "{name}");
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
