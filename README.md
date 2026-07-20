# SecretSieve

SecretSieve is a fast, streaming secret-redaction tool for CI logs, terminal output, diagnostic bundles, and text files. It is intentionally conservative: it detects high-confidence formats and transparent, configured rules; it does not promise perfect secret detection.

## Quick start

```sh
cargo install --path crates/secretsieve-cli
secretsieve redact build.log > build.redacted.log
secretsieve scan --format sarif artifacts/
command-that-logs | secretsieve pipe
secretsieve generate-config > .secretsieve.toml
```

`scan` emits only rule, location, length, and confidence: detected values are never printed in findings, JSON, SARIF, or GitHub annotations.

## Commands

| Command | Purpose |
| --- | --- |
| `secretsieve redact [FILES...]` | Redact files or directories to stdout, an output file, or atomically in place. |
| `secretsieve scan [FILES...]` | Report findings without changing content. Supports `text`, `json`, and `sarif`. |
| `secretsieve pipe` | Redact stdin incrementally. |
| `secretsieve test-config CONFIG` | Parse and compile a TOML policy. |
| `secretsieve explain RULE_ID` | Show detector purpose and false-positive guidance. |
| `secretsieve generate-config` | Print a documented TOML starter. |

## Safety properties

SecretSieve processes files in 64 KiB reads with an 8 KiB retained overlap for tokens split across reads; it preserves original bytes and LF/CRLF outside matches. It does not follow symlinks, skips likely binary input unless `--allow-binary` is supplied, enforces a 1 GiB per-file and 10,000-file default limit, and applies include/exclude globs before scanning.

The default marker is `[REDACTED:RULE_ID]`; use `--length-preserving` when byte length must stay fixed. Configure literals from environment-variable *names*, custom regexes, glob policy, thresholds, enabled rules, and marker style in TOML. Custom expressions should have a bounded practical match length of 8 KiB or less to work across input reads.

Use `secretsieve redact --in-place --backup file.log` only when a backup is explicitly wanted. In-place writes are atomic and SecretSieve refuses ordinary output paths that alias an input.

See [the detector guide](docs/detector-writing.md), [threat model](docs/threat-model.md), [security policy](SECURITY.md), and the [pre-commit example](examples/pre-commit.yaml).

## Important

Redaction limits further disclosure; it cannot revoke access to a value already exposed. Rotate any secret that may have appeared in logs, CI output, tickets, or diagnostic bundles.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench --no-run
cargo check --manifest-path fuzz/Cargo.toml
cargo build --workspace --release
```

Licensed under [Apache-2.0](LICENSE).
