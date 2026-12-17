# Contributing

Bug reports and pull requests are welcome. For a new check or a larger change, open an issue first so we can agree on the approach.

## Before you open a pull request

You need Rust 1.89 or newer. All four commands must pass, and CI runs the same ones on Linux, macOS and Windows:

```bash
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --no-default-features --locked
```

- A new check or behavior comes with a test that fails without your change.
- The LLM only labels findings. Severity always comes from `catalog.toml`.
- Nothing from the target may reach a report unmasked. If you touch reports or evidence, run the redaction tests.
- `src/types.rs` is the shared contract between modules. Change it only when there's no other way.

## Report format and exit codes

Treat the JSON schema `sentihelx.report/1`, the exit codes and the MCP tool names as a public API. You can add fields. Removing or renaming one means a new schema version.
