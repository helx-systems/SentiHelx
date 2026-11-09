# centinela

Escáner de seguridad local para tus propios targets, con triaje por LLM opcional.

## Uso

```
centinela scan --target http://127.0.0.1:3000 [--dry-run] [--yes]
               [--targets targets.toml] [--catalog catalog.toml] [--report reporte.md]
               [--llm-cmd "<comando>" | --llm-url <url> --llm-model <modelo>]
```

- `targets.toml` (fuera de git) es la lista blanca: cada `[[target]]` declara `url`, `owner = true`,
  `allowed_methods` y, para IDOR, `[target.auth.identity_a|identity_b]`. Un target ausente o sin `owner` aborta (exit 1) sin mandar requests.
- Sin terminal interactiva y sin `--yes` aborta con exit 2. Salidas: 0 ok (incluso con triaje degradado), 1 config/autorización, 2 rechazo, 3 bug de IDs (sin reporte), 130 Ctrl+C.
- Sin LLM configurado el scan corre igual y todo queda `needs_review` (`llm_unavailable`) con aviso.

## Triaje LLM (cualquier modelo)

El LLM solo etiqueta (`confirmed` / `likely_fp` / `needs_review`); la severidad sale del catálogo. Elige un backend:

**Comando** (`--llm-cmd` o env `CENTINELA_LLM_CMD`): el prompt entra por stdin, la respuesta sale por stdout (50 s máx.).

```
centinela scan --target <url> --llm-cmd "claude -p"
centinela scan --target <url> --llm-cmd "codex exec"
centinela scan --target <url> --llm-cmd "gemini -p"
centinela scan --target <url> --llm-cmd "ollama run llama3"
```

**HTTP** compatible con OpenAI `/v1/chat/completions` (Ollama, LM Studio, vLLM, OpenRouter). Key opcional en `CENTINELA_LLM_KEY` (Bearer solo si existe).

```
centinela scan --target <url> --llm-url http://localhost:11434/v1/chat/completions --llm-model llama3
```

`--llm-cmd` y `--llm-url` son excluyentes. El comando lo define solo el operador.

## Evaluación del triaje (`centinela eval`)

Mide precisión y recall del triaje LLM contra un baseline heurístico ("la evidencia contiene `VULNERABLE`") sobre un holdout de verdad conocida. No usa `targets.toml` ni pide confirmación; exige un LLM (mismos flags que `scan`).

```
centinela eval --llm-cmd "claude -p" [--expected expected.toml] [--out eval.md]
```

- `expected.toml` (fuera de git) lleva por `[[entry]]`: `id`, `split` (`calibration`|`holdout`), `truth` (`confirmed`|`likely_fp`, etiquetada a mano, no por el LLM) y el snapshot ya redactado del hallazgo: `test_id`, `category`, `request`, `response`, `evidence`. Campos desconocidos se rechazan. Formato de referencia con datos SINTÉTICOS: `expected.example.toml`.
- Aborta con exit 1 antes de llamar al LLM si el holdout no tiene exactamente 20 entradas, si `calibration` tiene más de 10 o si hay ids repetidos. `calibration` no entra en la cifra: solo se lista aparte.
- Clase positiva = `confirmed`; `needs_review` y los veredictos degradados cuentan como NO confirmed. Denominador 0 imprime `n/a (sin casos)`.
- El reporte (stdout y `--out`, escritura atómica) trae precisión y recall del LLM y del baseline, cada cifra con su intervalo de Clopper-Pearson 95%, y el hash SHA-256 del prompt congelado. Un lote del LLM caído o fuera de esquema aborta sin cifras.
