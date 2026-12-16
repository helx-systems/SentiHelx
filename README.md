# sentihelx

Escáner de seguridad local para tus propios targets, con triaje por LLM opcional.

## Instalación y Requisitos

- **Requisitos**: Rust 1.89+ y `cargo` (el mínimo es el `rust-version` de `Cargo.toml`).
- **Compilación en release**:
  ```bash
  cargo build --release
  ```
  El binario queda en `target/release/sentihelx` (o `target/release/sentihelx.exe` en Windows).
- **Instalación local en PATH**:
  ```bash
  cargo install --path .
  ```

## Inicio rápido (Demo reproducible)

Prueba el escáner completo localmente en 30 segundos sin configurar staging ni infraestructura:

1. **Inicia el target de prueba vulnerable** (déjalo corriendo; los pasos siguientes van en otra terminal):
   ```bash
   python scripts/demo_target.py --port 3000
   ```
2. **Copia los objetivos de ejemplo**:
   ```bash
   cp targets.example.toml targets.toml
   ```
3. **Lanza el scan** (con `--yes` para confirmación no interactiva):
   ```bash
   cargo run --release -- scan --target http://127.0.0.1:3000 --yes
   ```
   Contra el modo vulnerable las 8 pruebas activas del catálogo salen `VULNERABLE` (8/8).
4. **Verifica la remediación** (detén el servidor vulnerable con Ctrl+C para liberar el puerto 3000, arranca `--fixed` y re-escanea desde la otra terminal):
   ```bash
   python scripts/demo_target.py --port 3000 --fixed
   cargo run --release -- scan --target http://127.0.0.1:3000 --yes
   ```
   En modo `--fixed` las 8 pruebas corren y ninguna es vulnerable (0/8). El demo responde `404` fuera de sus rutas y emite `'unsafe-inline'` en `script-src` y `style-src` en `GET /` a propósito; sin `--fixed` es un target deliberadamente inseguro: no lo expongas fuera de `127.0.0.1`.

## Uso

```
sentihelx scan --target http://127.0.0.1:3000 [--dry-run] [--yes]
               [--targets targets.toml] [--catalog catalog.toml] [--report sentihelx-report.md] [--format md|json|sarif]
               [--baseline sentihelx-report.json]
               [--fail-on <low|medium|high|critical>] [--trust-llm-fp]
               [--llm <preset> | --llm-cmd "<comando>" | --llm-url <url> --llm-model <modelo>]
               [--config sentihelx.toml]
```

- `targets.toml` (fuera de git) es la lista blanca: cada `[[target]]` declara `url`, `owner = true`,
  `allowed_methods` y, para IDOR, `[target.auth.identity_a|identity_b]`. Un target ausente o sin `owner` aborta (exit 1) sin mandar requests; una clave desconocida (un typo como `alow_private`), un `expires_at` mal formado o una tabla raíz mal escrita también abortan al cargar.
- `[target.paths]` (opcional, dentro de `[[target]]`) sustituye la ruta de una prueba del catálogo para ese target, por `test_id`:
  ```toml
  [[target]]
  url = "https://staging.example.test"
  owner = true
  allowed_methods = ["GET", "HEAD", "OPTIONS"]

  [target.paths]
  auth-bypass-admin = "/panel"
  idor-second-identity = "/v1/orders/{id}"
  ```
  - Admiten override todas las pruebas con una sola ruta (`path` o `path_template`): `headers-csp-script-unsafe`, `headers-csp-style-unsafe`, `cors-reflected-credentials`, `auth-bypass-admin`, `idor-second-identity`, `cookies-flags` y `headers-security-basic`. `exposed-files` no (usa su `path` como base de varias sondas más un baseline): un override para ella aborta. `auth-bypass-admin` sigue comparando contra su ruta aleatoria en la raíz.
  - Se valida al cargar, antes de DNS y también con `--dry-run`, con exit 1: la ruta debe empezar con `/`, no contener `//` ni cambiar el origen; si la prueba usa `path_template` el override debe contener `{id}` con las llaves cerradas, y si usa `path` fijo no puede traer placeholders; la ruta va en forma canónica, tal como se enviará: con no ASCII y espacios ya percent-encoded (`/p%C3%A1nel`, `/a%20b`), sin `.` ni `..` como segmentos, `\`, fragmento `#` ni caracteres de control (el error muestra cómo se enviaría para copiarla); un `test_id` que no existe en el catálogo es un error (typos). Un override para una prueba deshabilitada se acepta y no tiene efecto. El override sustituye el campo que lee el check de la prueba (`path_template` solo en `idor_cross_identity`, `path` en los demás); si la prueba habilitada no lo define, se rechaza.
  - El plan que se imprime antes de la confirmación marca cada prueba con override y muestra la ruta efectiva y la del catálogo. Las rutas entran en la huella de la lista blanca (solo si hay overrides: sin ellos la huella no cambia), así que agregarlas a un target con baseline dispara el aviso de que la lista blanca cambió.
- Sin terminal interactiva y sin `--yes` aborta con exit 2. Salidas: 0 ok (incluso con triaje degradado), 1 config/autorización, 2 rechazo, 3 bug de IDs (sin reporte), 4 hallazgos sobre umbral (`--fail-on`), 5 scan incompleto (`--fail-on`), 130 Ctrl+C (cooperativo: el primer Ctrl+C corta sin escribir reporte; el segundo termina de inmediato).
- `--fail-on <severidad>`: compuerta para CI. Sale con exit 4 si existen vulnerabilidades con severidad $\ge$ umbral (por defecto en CI, `likely_fp` del LLM no anula el exit 4 para evitar bypass por prompt injection indirecto desde el target hostil; usar `--trust-llm-fp` para permitir que el LLM descarte hallazgos); sale con exit 5 si alguna prueba quedó incompleta (`Status::TimedOut` o `Status::Degraded` por 429).
- `--format <md|json|sarif>` (por defecto `md`): `md` escribe `sentihelx-report.md` para humanos; `json` y `sarif` son para CI y escriben `sentihelx-report.json` / `sentihelx-report.sarif` (o la ruta de `--report`). Mismos invariantes que el Markdown: orden del catálogo, aserción de IDs antes de escribir, escritura atómica y saneo de texto externo. Ninguno incluye petición ni respuesta crudas.
  - `json`: `{"schema": "sentihelx.report/1", "generated_at", "target": {url, fingerprint}, "findings": [{id, test_id, category, severity, status, status_reason, vulnerable, verdict, label, source, rationale, fix, reference, cwe}]}` (`cwe` es `CWE-<n>` del catálogo o `null`). `target.url` va redactada (sin userinfo ni secretos de query o fragmento) y `target.fingerprint` es la huella de la lista blanca que imprime el plan. `generated_at` es el instante de la corrida (RFC 3339); la siguiente corrida que use este reporte como baseline lo muestra.
  - `sarif`: SARIF 2.1.0; una regla por prueba (`ruleId = test_id`), `results` solo con los hallazgos `VULNERABLE` (`level`: critical/high `error`, medium `warning`, low `note`) y las pruebas no ejecutadas, con timeout o degradadas como `invocations[0].toolExecutionNotifications`.
  - Límite de GitHub Code Scanning: un escáner de URLs no tiene archivo fuente, así que la ubicación de cada resultado es la URL del target (sin credenciales ni query secretos). GitHub recomienda que `artifactLocation.uri` sea una ruta relativa a la raíz del repositorio y rechaza la subida si un URI absoluto no coincide con el esquema de la raíz de código ([SARIF support for code scanning](https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning)). Es SARIF 2.1.0 válido, pero la subida a GitHub Code Scanning no está verificada y probablemente exige reemplazar la URL por una ruta del repositorio.
- `--baseline <sentihelx-report.json>` compara la corrida con un reporte JSON anterior (esquema `sentihelx.report/1`; nunca Markdown ni SARIF) y dice, por id de prueba, qué se arregló, qué es nuevo y qué sigue. Flujo:
  1. `sentihelx scan --target URL --format json --report antes.json`
  2. Se corrige el target.
  3. `sentihelx scan --target URL --format json --report despues.json --baseline antes.json`
  - Clases: `arreglado` (antes vulnerable, ahora corrió y no lo es), `nuevo` (ahora vulnerable y antes no, no había corrido o la prueba no existía), `sigue` (vulnerable en ambas), `sin comparar` (ahora sin veredicto —`not_run`, `timed_out` o `degraded`— habiéndolo tenido en el baseline, vulnerable o limpia; o una prueba antes vulnerable que ya no está en el catálogo). Un timeout o un 429 nunca cuentan como arreglado. Las pruebas que corrieron limpias y las que no tuvieron veredicto en ninguna de las dos corridas (p. ej. una deshabilitada o sin identidades) no se listan: solo se cuentan (`sin hallazgo` y `sin veredicto en ambas corridas`).
  - Sale como sección "Comparación con el baseline" en Markdown, objeto `baseline` en JSON (`generated_at` y huella del baseline, si la huella coincide, `counts` con `fixed`, `new`, `persisting`, `not_comparable`, `no_verdict` y `clean`, y la clase por prueba listada) y `baselineState` (`new` o `unchanged`) en cada resultado SARIF. Sin `--baseline` la salida no cambia, salvo los campos `target` y `generated_at` del JSON.
  - Falla con exit 1 y sin mandar requests (también con `--dry-run`) si el archivo no existe o no se puede leer, excede el tope de 4 MiB, no es JSON, tiene un `test_id` de más de 200 bytes o con caracteres de control, no declara `sentihelx.report/1`, no trae `target` (reporte generado antes de `--baseline`: hay que regenerarlo) o es de otra URL. Una huella distinta con la misma URL no aborta: avisa "la lista blanca cambió desde el baseline" en el plan y en el reporte.
  - Del baseline solo se usan el esquema, la URL, la huella, `generated_at` (RFC 3339, si existe) y, por prueba, `test_id`, `status` y `vulnerable`; el resto se ignora y nada de su texto llega al reporte. Puede ser la misma ruta que `--report`: se lee entero antes de escribir.
- Sin LLM configurado el scan corre igual y todo queda `needs_review` (`llm_unavailable`) con aviso.
- **Visor de reportes.** `tools/report-viewer.html` es un solo archivo, sin servidor ni red, que muestra un reporte `--format json` agrupado por estado (exige acción, para revisar, probable falso positivo, sin veredicto, sin hallazgo) y su comparación con el baseline.
- Ábrelo con doble clic y arrastra el JSON a la página (o elige el archivo). Todo se lee en el navegador y el texto del reporte entra como texto, nunca como HTML.
- `?selftest` en la URL corre el autochequeo de la lógica de estados en el navegador.
- `cargo test --test viewer` ejecuta: las guardias estáticas del archivo (CSP con el script y la hoja de estilos fijados por hash, sin `unsafe-inline`, sin APIs de inyección, fuentes, tamaño), la validez de los fixtures y el script del visor con ese mismo autochequeo y la carga de cada fixture bajo `node`. Sin `node` en el PATH esos tests se saltan en local, pero con la variable `CI` definida (como en GitHub Actions) su ausencia es un fallo. No ejecuta el render en un navegador ni la interacción (arrastrar, abrir detalles, foco); eso se revisa a mano. Tras editar el script o la hoja de estilos, el test imprime el hash que va en `script-src` o `style-src`; `.gitattributes` fija LF en el archivo porque el hash depende de los bytes.

## Triaje LLM (cualquier modelo)

El LLM solo etiqueta (`confirmed` / `likely_fp` / `needs_review`); la severidad sale del catálogo. Cada hallazgo viaja con el `criterion` de su prueba en `catalog.toml` (la condición que la hace vulnerable y lo que se omite a propósito, escrita por el operador), pero nunca con el veredicto del check (`Finding.evidence`): el LLM juzga la evidencia contra el criterio. Una prueba habilitada sin `criterion` hace fallar la carga del catálogo (exit 1); el valor no puede estar vacío, tener más de 400 bytes, controles ni llaves. Se etiqueta `confirmed` si la evidencia cumple el criterio, aunque el problema parezca menor. Elige un backend (`--llm`, `--llm-cmd` y `--llm-url` son excluyentes):

**Preset seguro** (`--llm` o env `SENTIHELX_LLM`): expande a la invocación de solo texto, sin herramientas. Recomendado.

| Preset | Comando que arma | Verificado |
|---|---|---|
| `claude` | `claude -p --tools ""` | Claude Code 2.1.319 |
| `ollama:<modelo>` | `ollama run <modelo>` | ollama 0.40.2 (solo el comando; el modelo debe estar descargado) |

`<modelo>` admite solo `[A-Za-z0-9._:/-]` y no puede empezar con `-` (el nombre llega a un shell). `codex` y `gemini` no son presets: su modo solo-texto no se verificó; úsalos con `--llm-cmd`.

```
sentihelx scan --target <url> --llm claude
sentihelx scan --target <url> --llm ollama:llama3.1:8b
```

**Comando** (`--llm-cmd` o env `SENTIHELX_LLM_CMD`): el prompt entra por stdin, la respuesta sale por stdout (50 s máx.). El comando corre con `SENTIHELX_LLM_KEY` removida de su entorno: la key del backend HTTP no se hereda a un CLI externo.

```
sentihelx scan --target <url> --llm-cmd "claude -p"
sentihelx scan --target <url> --llm-cmd "codex exec"
sentihelx scan --target <url> --llm-cmd "gemini -p"
sentihelx scan --target <url> --llm-cmd "ollama run llama3"
```

**HTTP** compatible con OpenAI `/v1/chat/completions` (Ollama, LM Studio, vLLM, OpenRouter). Key opcional en `SENTIHELX_LLM_KEY` (Bearer solo si existe). Con key, un `http://` solo se acepta hacia loopback (`127.0.0.1`, `::1`, `localhost`); hacia cualquier otro host usa `https://` (exit 1 si no).

```
sentihelx scan --target <url> --llm-url http://localhost:11434/v1/chat/completions --llm-model llama3
```

El comando lo define solo el operador. `--llm-cmd` es para casos avanzados: el CLI que invoques puede tener herramientas y la evidencia del target es dato no confiable, así que imprime un aviso de inyección. Con preset el aviso dice "modo solo texto". Riesgo residual: ninguna mitigación de prompt es una garantía; la defensa real es correr el CLI sin herramientas, y un preset solo la da mientras el CLI respete ese modo.

## Configuración (`sentihelx.toml`)

Archivo opcional en el cwd (fuera de control de versiones) o `--config <ruta>` (si se indica y no existe, exit 1). Evita repetir flags y olvidar el modo solo texto.

```toml
[llm]            # exactamente uno de: preset | cmd | url + model
preset = "claude"
# cmd = "claude -p --tools \"\""
# url = "http://localhost:11434/v1/chat/completions"
# model = "llama3"

[paths]
targets = "targets.toml"
catalog = "catalog.toml"
report = "sentihelx-report.md"
```

- Precedencia, nivel por nivel: flag > entorno > archivo > default. Entorno: `SENTIHELX_LLM`, `SENTIHELX_LLM_CMD`, `SENTIHELX_TARGETS`, `SENTIHELX_CATALOG`, `SENTIHELX_REPORT`. Un nivel que define un backend lo reemplaza entero (no se mezclan campos entre niveles).
- Campos desconocidos, backends en conflicto, preset inválido o `[llm]` vacío abortan con exit 1 antes de mandar requests.
- La clave API va solo en `SENTIHELX_LLM_KEY`; un campo `key` en el archivo se rechaza.
- Un `sentihelx.toml` descubierto solo por estar en el cwd (sin `--config`) no puede elegir `cmd` ni un backend HTTP (`url` + `model`): sale con exit 1 y pide `--config sentihelx.toml` o el flag equivalente. Así un repositorio clonado no ejecuta comandos ni envía tráfico (ni `SENTIHELX_LLM_KEY`) sin que lo confirmes. Los presets sí se aceptan.

## Evaluación del triaje (`sentihelx eval`)

Mide precisión y recall del triaje LLM contra un baseline heurístico ("la evidencia empieza por `VULNERABLE`": una evidencia `OK ... VULNERABLE` no cuenta como confirmada) sobre un holdout de verdad conocida. No usa `targets.toml` ni pide confirmación; exige un LLM (mismos flags que `scan`) y el catálogo (`--catalog`, con la misma resolución que `scan`: flag, `SENTIHELX_CATALOG`, `[paths]` o `catalog.toml`), del que salen los criterios. Sin catálogo falla con exit 1; las filas cuyo `test_id` no está en él van sin criterio.

```
sentihelx eval --llm claude [--expected expected.toml] [--catalog catalog.toml] [--out eval.md]
```

- `expected.toml` (fuera de git) lleva por `[[entry]]`: `id`, `split` (`calibration`|`holdout`), `truth` (`confirmed`|`likely_fp`, etiquetada a mano, no por el LLM) y el snapshot ya redactado del hallazgo: `test_id`, `category`, `request`, `response`, `evidence`. Campos desconocidos se rechazan. Formato de referencia con datos SINTÉTICOS: `expected.example.toml`.
- Aborta con exit 1 antes de llamar al LLM si el holdout no tiene exactamente 20 entradas, si `calibration` tiene más de 10 o si hay ids repetidos. `calibration` no entra en la cifra: solo se lista aparte.
- Clase positiva = `confirmed`; `needs_review` y los veredictos degradados cuentan como NO confirmed. Denominador 0 imprime `n/a (sin casos)`.
- El reporte (stdout y `--out`, escritura atómica) trae precisión y recall del LLM y del baseline, cada cifra con su intervalo de Clopper-Pearson 95%, el hash SHA-256 del prompt congelado y, aparte, cuántas filas del holdout llevaron criterio y el hash de los pares `test_id`/`criterion` usados (dos corridas con catálogos distintos no son comparables aunque el prompt sea el mismo). Un lote del LLM caído o fuera de esquema aborta sin cifras.

## Catálogo activo de pruebas

| ID | Categoría | Severidad | Descripción del chequeo |
|---|---|---|---|
| `headers-csp-script-unsafe` | `headers` | Medium | Falta CSP, o `script-src` / `default-src` con `'unsafe-inline'` o `'unsafe-eval'` |
| `headers-csp-style-unsafe` | `headers` | Low | `style-src` / `default-src` con `'unsafe-inline'` (sin CSP es cubierto por el anterior) |
| `cors-reflected-credentials` | `cors` | High | Reflejo de origen ajeno o null con `Access-Control-Allow-Credentials: true` |
| `auth-bypass-admin` | `auth` | Critical | Comparación de ruta `/admin` contra baseline aleatorio sin seguir redirecciones |
| `idor-second-identity` | `idor` | Critical | Intento de acceso cruzado a recursos privados usando credenciales de otra identidad |
| `cookies-flags` | `cookies` | Medium | `Set-Cookie` sin `HttpOnly` (no se exige a `XSRF-TOKEN` ni `csrftoken`) o, solo si el target es https, sin `Secure`; sobre http anota `Secure no evaluable sobre http` |
| `headers-security-basic` | `headers` | Low | Falta de `X-Content-Type-Options: nosniff`, `Referrer-Policy` o `X-Frame-Options`; en targets https, HSTS ausente o con `max-age` < 15552000 s; `Server` o `X-Powered-By` con número de versión |
| `exposed-files` | `exposure` | High | Exposición pública de archivos sensibles (`/.git/HEAD`, `/.git/config`, `/.env`, `/.DS_Store`, `/backup.zip`) y de endpoints de depuración o docs (`/actuator/env`, `/openapi.json`, `/swagger.json`, `/api-docs`, `/metrics`, `/server-status`), solo con marcador de contenido |

## Límites conocidos

sentihelx no promete cobertura total. Esto es lo que hoy no hace:

- **Redacción de secretos de mejor esfuerzo.** Enmascara claves sensibles de JSON, formularios y URLs, `Bearer`, `Basic`, JWT, claves `AKIA`/`ASIA`, bloques `PRIVATE KEY` y las credenciales declaradas en `targets.toml`. En `Set-Cookie` quedan visibles el nombre de la cookie y los flags (`Secure`, `HttpOnly`, `SameSite`, `Max-Age`, `Priority`, `Partitioned`); el valor, `Path`, `Domain` y `Expires` salen como `[REDACTED]`. Un secreto con otro formato (token opaco sin prefijo, hex o base64 suelto, una cookie reflejada en HTML) pasa intacto. Revisa el reporte antes de compartirlo.
- **`cookies-flags` y http.** Sobre un target http no evalúa `Secure` (lo anota como no evaluable): una cookie sin `Secure` en http no da hallazgo. Solo exime de `HttpOnly` a `XSRF-TOKEN` y `csrftoken` (nombre exacto, sin distinguir mayúsculas); otras cookies CSRF (`_csrf`, `csrf-token`) se siguen marcando.
- **Claves PEM sin cierre.** Si el `-----END ... PRIVATE KEY-----` queda a más de 16 KiB de la cabecera, se enmascaran la cabecera y las líneas base64 que la siguen (saltando líneas en blanco y las cabeceras `Proc-Type:` y `DEK-Info:`). Una cabecera `Proc-Type:` o `DEK-Info:` malformada que contenga `-----` corta el enmascarado. Tras una cabecera de clave privada, una línea suelta de solo letras y dígitos también se enmascara.
- **Fragmentos de URL.** Solo se enmascaran los pares cuya clave es sensible (`token`, `code`, `session`...). Un fragmento como `#frag=valor` sale tal cual.
- **Credenciales en otras codificaciones.** Las credenciales de `targets.toml` se buscan en claro, `%`-codificadas y con escapes JSON (`\"` y `\/`), no en base64.
- **SARIF y GitHub Code Scanning.** El archivo es SARIF 2.1.0 válido, pero la subida a GitHub no está verificada (ver `--format` en Uso).
- **`auth-bypass-admin` no distingue una pantalla de login.** Un 200 distinto del baseline se marca `VULNERABLE` con aviso de verificar a mano.
- **`--llm-cmd` recibe evidencia no confiable del target.** Si el CLI tiene herramientas, invócalo en modo solo texto; los presets `--llm` ya lo hacen.
- **`random_path` del catálogo no tiene efecto:** la comparación contra ruta aleatoria se hace siempre.
- **TLS inválido sin test real.** El rechazo de un certificado autofirmado o inválido no tiene test: solo se prueba que un fallo de handshake queda como error de la prueba y que `src/` no contiene el flag que desactiva la verificación.
- **CSP de mejor esfuerzo.** Se evalúan `script-src-elem`, `script-src-attr` y `style-src-elem` con caída a `script-src`, `style-src` y `default-src`; varias cabeceras se intersectan. `style-src-attr` y `Content-Security-Policy-Report-Only` no se evalúan.
- **Redirects:** nunca se siguen; se anota el `Location` y la prueba evalúa la respuesta 3xx.
- **Un target por corrida** (#20): `[target.paths]` cubre las rutas por target; `--all`, varios `--target`, un reporte por target y límites de tiempo por target siguen pendientes. Los overrides se validan solo para el target elegido con `--target`, no para los demás `[[target]]` del archivo, y no hay prefijo global de ruta.
- **`--baseline` compara por id de prueba.** Dos corridas con catálogos distintos solo comparan los ids que comparten; una prueba renombrada cuenta como nueva y su versión anterior como `sin comparar`. Compara solo dos corridas y no mira el contenido del hallazgo: si el mismo id sigue vulnerable por otra causa, sale `sigue`. La URL se compara en su forma redactada, así que dos URL que difieren solo en un secreto de query se consideran el mismo target. Un `--fail-on` que mire solo hallazgos nuevos no existe.
- **En SARIF lo arreglado no aparece.** El SARIF solo trae vulnerables (con `baselineState` `new` o `unchanged`); lo arreglado y lo que quedó sin comparar se ven en el Markdown y el JSON.

## Desarrollo y pruebas

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

- `tests/cli.rs` corre el binario real contra un target y un LLM fixture en `127.0.0.1`; los de `viewer` se describen en Uso.
- **Ctrl+C real** (`cargo test --test cli sigint`): solo en Unix, con `SIGINT` y exit 130 sin reporte. En Windows no hay test: mandar `CTRL_C_EVENT` a un hijo exige Win32 (`GenerateConsoleCtrlEvent`) y un crate o `unsafe` (#7).
- **Procesos colgados:** el test del LLM que no responde lanza un nieto acotado sin PowerShell (en Windows, `ping`) y comprueba que no queda vivo tras el timeout (#32).
- **Mutaciones** para comprobar que un test puede fallar: compílalas con otro `CARGO_TARGET_DIR` (o `cargo clean -p sentihelx` después); con el mismo target cargo reutiliza el binario mutado y los resultados salen falsos.

## Nombre y versionado

- **Binario y producto**: `sentihelx` (CLI ejecutable `sentihelx scan`, `sentihelx eval`).
- **Repositorio**: `Zemamo`.
- **Versionado**: SemVer (`0.1.0`). Los tags y releases formales se publican según el ciclo de releases del autor.

## Licencia

Pendiente de definición por el autor del proyecto.
