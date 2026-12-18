# Contributing to `agent-guard`

Thank you for contributing to `agent-guard`. Please read the architectural invariants and lint rules in [AGENTS.md](AGENTS.md) before making code changes (in particular: `unsafe_code = "forbid"`, zero `unwrap()`/`expect()`/`panic!()` across all targets including tests, pure `crates/core`, and mandatory positive/negative/evasion tests for every new policy rule).

## Reporting Issues & Security Vulnerabilities

- **Security vulnerabilities, policy bypasses, or audit-chain tampering:** Do **not** open a public issue or pull request. Report privately through [GitHub Security Advisories](https://github.com/fabmas787/agent-guard/security/advisories/new) (see [SECURITY.md](SECURITY.md)).
- **Bugs & feature requests:** Primary audit logs (`audit.jsonl` / `audit.db`) contain full tool arguments in plaintext. Include only **synthetic data** or hand-reviewed output from `agent-guard audit export`—never paste raw logs, HMAC keys, or secrets into public issues.

## Local Verification Matrix

Run the full `--locked` check matrix before opening a pull request:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo clippy --locked --workspace --all-targets --features sqlite -- -D warnings
cargo test --locked --workspace --features sqlite
cargo clippy --locked --workspace --all-targets --features http -- -D warnings
cargo test --locked --workspace --features http
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-features
sh examples/demo.sh
```

CI checks Ubuntu stable, macOS latest, Rust `1.89.0` (MSRV), `examples/demo.sh`, and `cargo audit`. Windows is currently untested.

## License

By contributing to `agent-guard`, you agree that your contributions will be dual-licensed under the Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)) or the MIT License ([LICENSE-MIT](LICENSE-MIT)), at the user's option.
