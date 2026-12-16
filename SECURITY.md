# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

**Please do not report security vulnerabilities, policy bypasses, path-traversal escapes, or audit-chain tampering issues through public GitHub issues or pull requests.**

Instead, report them privately via GitHub Security Advisories:

- <https://github.com/fabmas787/agent-guard/security/advisories/new>

When submitting a report, please include:

1. A clear description of the vulnerability or bypass vector (e.g., rule evasion, TOCTOU path escape, JSON-RPC smuggling, or audit hash-chain forgery).
2. A minimal reproducible test case or payload (along with the `policies.toml` configuration used).
3. The affected crate(s) (`agent-guard-core`, `agent-guard-policies`, `agent-guard-audit`, `agent-guard-proxy`), Rust version, and operating system.

### Response Expectations

- We aim to acknowledge receipt of private reports within **72 hours**.
- Confirmed vulnerabilities will be fixed with a regression/evasion test before public disclosure.

## Scope & Threat Model Note

`agent-guard` provides deterministic policy evaluation, affine `ExecutionPermit` compile-time gating, lexical + runtime anti-TOCTOU path checks, and tamper-evident audit logs. It is designed as a **defense-in-depth** layer and must be paired with OS-level sandboxing, least-privilege credentials, and network controls.
