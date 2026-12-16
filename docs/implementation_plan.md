# Implementation Plan: `agent-guard`

> **Note:** Historical architecture and Phase 1 implementation plan. Phases 1–3 as well as `SqliteAuditSink` (`sqlite` feature), HTTP JSON-RPC (`http` feature), and GitHub Actions CI are already implemented; see [README.md](../README.md) for current project status and usage.

## Overview

`agent-guard` è un execution proxy deterministico e guardrail engine in Rust progettato per intercettare le richieste di invocazione tool provenienti da AI Agent prima che possano produrre qualsiasi side-effect sul sistema ospite.

Ogni richiesta attraversa una `PolicyEngine` 100% deterministica che applica regole componibili e rilascia un `ExecutionPermit` non forgiabile a compile-time esclusivamente in caso di verdetto `Allow` (o a seguito di approvazione esplicita validata), registrando ogni decisione e traccia in un audit log append-only con supporto al `replay` riproducibile.

Le invarianti non negoziabili del progetto sono formalizzate in `AGENTS.md` nella root del repository.

---

## Architettura del Cargo Workspace

Il repository è strutturato come un Cargo workspace composto da quattro crate modulari con dipendenze strettamente unidirezionali verso il dominio puro:

```text
agent-guard/
├── AGENTS.md
├── Cargo.toml                  # Workspace root + [workspace.lints] + [workspace.dependencies]
├── configs/                    # Esempi di policy e configurazione proxy (Fasi 2-4)
└── crates/
    ├── core/                   # agent-guard-core: modelli dominio, PolicyRule, PolicyEngine, ExecutionPermit, trait estensibili
    ├── policies/               # agent-guard-policies: regole deterministiche (allow/deny, argomenti, path, rate/budget)
    ├── audit/                  # agent-guard-audit: AuditSink (JSONL/SQLite) + ReplayEngine deterministico
    └── proxy/                  # agent-guard-proxy: CLI, runtime async, MCP STDIO / HTTP JSON-RPC, GuardedExecutor
```

```mermaid
flowchart TD
    Agent["AI Agent / Client"] -->|"ToolRequest (MCP STDIO / HTTP JSON-RPC)"| Proxy["crates/proxy (agent-guard-proxy)"]
    Proxy -->|"Valuta richiesta"| Engine["PolicyEngine (crates/core)"]
    Policies["crates/policies (Regole deterministiche)"] -->|"Implementa PolicyRule"| Engine
    Engine -->|"Allow -> rilascia"| Permit["ExecutionPermit (affine, non Clone)"]
    Engine -->|"Deny"| Block["Blocco Fail-Closed"]
    Engine -->|"RequireApproval"| Approval["ApprovalProvider (CLI / Webhook)"]
    Approval -->|"Approved -> rilascia"| Permit
    Approval -->|"Rejected / Timeout"| Block
    Permit -->|"Consuma permit per valore"| Executor["GuardedExecutor (Side-Effect + check runtime)"]
    Engine -->|"Emette ExecutionTrace"| Audit["crates/audit (JsonlAuditSink / SqliteAuditSink)"]
    Audit -->|"Replay deterministico"| Replay["ReplayEngine"]
    Replay -->|"Riesegue con FixedClock"| Engine
```

### Responsabilità e API dei Crate

* **`crates/core` (`agent-guard-core`)**:
  * Modelli di dominio puri e serializzabili (`ToolRequest`, `RequestId`, `ActorContext`, `PolicyContext`, `PolicyDecision`, `DecisionKind`, `ReasonCode`, `RuleHit`).
  * Astrazione temporale deterministica (`Clock`, `FixedClock`).
  * Token lineare `ExecutionPermit` (privo di `Clone`, `Copy`, `Default`, `Deserialize`, costruibile solo in `crates/core`).
  * Traccia `ExecutionTrace` con calcolo del digest canonico SHA-256.
  * Trait `PolicyRule` (con `RuleVerdict`: `Allow`, `Deny`, `RequireApproval`, `Abstain`) e `PolicyEngine` (`ShortCircuitOnDeny` / `EvaluateAll`, semantica `deny-overrides` e `fail-closed`).
  * Trait di estensione per future integrazioni Team/Enterprise senza sporcare il core: `PolicySource` (es. `LocalTomlPolicySource` in MVP, futuri registry remoti firmati) e `ApprovalProvider` (es. conferma CLI in MVP, futuri webhook Slack/Teams).
  * `CoreError` tipizzato via `thiserror`.
* **`crates/policies` (`agent-guard-policies`)**:
  * `ToolListRule`: allowlist/denylist con pattern glob.
  * `ArgMatcherRule`: regex lineari immuni a ReDoS e parsing/tokenizzazione su argomenti shell e payload JSON.
  * `PathTraversalGuardRule`: filtro statico/lessicale (normalizzazione multi-pass, root jail, blocco `..`, null byte `\0`, separatori misti `/` e `\`, percent-encoding).
  * `RateBudgetRule`: token bucket / finestra fissa e tetto costi/chiamate guidato esclusivamente dal `Clock` iniettato.
* **`crates/audit` (`agent-guard-audit`)**:
  * Trait `AuditSink`.
  * `JsonlAuditSink` (default): append-only con hash chaining tamper-evident SHA-256 e politica di flush/fsync configurabile.
  * `SqliteAuditSink` (opzionale, feature flag `sqlite`): modalità WAL e schema append-only protetto da trigger `BEFORE UPDATE` / `BEFORE DELETE`.
  * `ReplayEngine`: rilegge le tracce, ricostruisce `FixedClock` e verifica l'assenza di drift tra verdetti storici e regole correnti.
* **`crates/proxy` (`agent-guard-proxy`)**:
  * CLI `clap`, caricamento configurazione TOML, orchestratore `Pipeline`.
  * Trait `GuardedExecutor` che consuma `ExecutionPermit` per valore per eseguire il side-effect reale ed effettua i controlli runtime anti-TOCTOU (es. verifica symlink/root jail al momento dell'apertura file).
  * Trasporto prioritario **MCP STDIO** (JSON-RPC 2.0 su stdin/stdout verso server child) e trasporto **HTTP JSON-RPC** (`axum`, opzionale dietro feature flag `http`).

---

## Decisioni Architetturali Chiave

1. **Enforcement a compile-time tramite `ExecutionPermit`**:
   * Nessun esecutore di side-effect può essere invocato senza ricevere un `ExecutionPermit` per valore:

     ```rust
     pub trait GuardedExecutor {
         type Output;
         type Error;
         fn execute(&self, permit: ExecutionPermit, req: &ToolRequest) -> Result<Self::Output, Self::Error>;
     }
     ```
   * Il costruttore di `ExecutionPermit` è `pub(crate)` in `crates/core`; il tipo non implementa `Clone`, `Copy`, `Default` o `Deserialize`.
2. **Semantica `deny-overrides` e `fail-closed` (confermata)**:
   * Qualsiasi `Deny` prevale su `Allow` e `RequireApproval`.
   * Se l'insieme di regole è vuoto, tutte restituiscono `Abstain` o una regola restituisce `Err(...)`, `PolicyEngine` emette sempre `DecisionKind::Deny` (`DefaultDenyNoMatchingRule` o `RuleEvaluationError`) e `permit = None`.
3. **Ciclo di vita di `RequireApproval`**:
   * Quando `PolicyEngine::evaluate` restituisce `DecisionKind::RequireApproval`, **non** viene rilasciato alcun `ExecutionPermit` (`None`).
   * `crates/core` espone un `ApprovalChallenge` legato crittograficamente al `canonical_digest` della `ToolRequest`.
   * Il proxy delega la conferma a un `ApprovalProvider` (in Fase 4: prompt sincrono CLI `[y/N]` o risposta di blocco strutturata per client non interattivi). Solo a fronte di un `ApprovalReceipt` valido corrispondente allo stesso digest, `PolicyEngine::issue_approved_permit(...)` emette l'`ExecutionPermit` e registra la traccia di approvazione nell'audit log.
4. **Stato mutabile e determinismo nelle regole stateful (`RateBudgetRule`)**:
   * `PolicyRule::evaluate(&self, req: &ToolRequest, ctx: &PolicyContext, clock: &dyn Clock)` usa interior mutability thread-safe (`Mutex` / atomici) solo per i contatori di stato, guidati esclusivamente dal `Clock` iniettato.
   * Le regole stateful vengono valutate in modo deterministico rispetto all'ordine della pipeline; nei test e nel `ReplayEngine`, l'avanzamento controllato di `FixedClock` garantisce riproducibilità esatta.
5. **Difesa in profondità sui path (Statico + Runtime TOCTOU)**:
   * `PathTraversalGuardRule` in `crates/policies` esegue la validazione lessicale pura (zero I/O).
   * `GuardedExecutor` in `crates/proxy` applica la verifica runtime finale contro symlink escape e race condition TOCTOU al momento dell'esecuzione sul filesystem.
6. **Canonicalizzazione JSON per `ExecutionTrace`**:
   * Prima del calcolo SHA-256, ogni valore JSON viene normalizzato ricorsivamente ordinando le chiavi degli oggetti tramite `BTreeMap` (senza dipendere da `preserve_order` di `serde_json`).
7. **Zero `unwrap`/`expect`/`panic`/`unsafe` a livello di workspace**:
   * `[workspace.lints]` impone `unsafe_code = "forbid"` e `unwrap_used`, `expect_used`, `panic`, `indexing_slicing`, `todo`, `unimplemented`, `dbg_macro` a `"deny"`, ereditati da ogni crate (inclusi i test, dove si usa `Result<(), Box<dyn std::error::Error>>`).
8. **Toolchain ed Edition**:
   * Si adotta `edition = "2024"` (richiede Rust $\ge$ 1.89). Prima del Task 1.1, verificare la versione reale installata con `rustc --version` e `cargo --version`.

---

## Dipendenze Rust Consigliate

| Crate / Ruolo | Dipendenze Consigliate | Motivazione |
| --- | --- | --- |
| **Workspace / `core`** | `serde` (`derive`), `serde_json`, `thiserror`, `sha2`, `hex` | Serializzazione canonica, errori tipizzati senza `panic`, digest deterministici SHA-256. |
| **`crates/policies`** | `regex`, `globset`, `shlex` | Motore regex NFA lineare immune a ReDoS, matching glob veloce, tokenizzazione shell deterministica. |
| **`crates/audit`** | `rusqlite` (opzionale, feature `sqlite` + `bundled`), `sha2`, `hex` | Persistenza JSONL zero-dependency di default; SQLite embedded opzionale per query e audit strutturato. |
| **`crates/proxy`** | `tokio` (`rt-multi-thread`, `macros`, `io-std`, `io-util`, `process`, `signal`, `net`), `clap` (`derive`), `tracing`, `tracing-subscriber` (`env-filter`, `json`), `anyhow`, `toml`, `axum` (opzionale, feature `http`) | Runtime async con feature minimali, CLI ergonomica, logging strutturato, config TOML ed HTTP opzionale. |
| **Dev-dependencies** | `tempfile`, `proptest` (opzionale) | Directory temporanee isolate per test di audit/proxy e property-based testing su path e regole. |

---

## Task Breakdown — MVP Fase 1 (`crates/core` + primi test)

```mermaid
flowchart LR
    T11["Task 1.1: Bootstrap Workspace & Lints"] --> T12["Task 1.2: Modelli Dominio, CoreError & Clock"]
    T12 --> T13["Task 1.3: ExecutionPermit, ApprovalChallenge & ExecutionTrace"]
    T13 --> CP1A["Checkpoint 1A"]
    CP1A --> T14["Task 1.4: PolicyRule, Trait Estensione & PolicyEngine"]
    T14 --> T15["Task 1.5: Test Invarianti, Determinismo & Evasione"]
    T15 --> CP1B["Checkpoint 1B: MVP Fase 1 Completo"]
```

### Task 1.1: Bootstrap Cargo Workspace & Lints di Sicurezza

Verificare la toolchain locale (`rustc --version`), creare il `Cargo.toml` root con `[workspace]`, `[workspace.package]` (`edition = "2024"`), `[workspace.lints]` e `[workspace.dependencies]`, insieme al manifest iniziale e al modulo radice minimale di `crates/core` (`agent-guard-core`).

**Acceptance criteria:**

* [x] `Cargo.toml` root configura `resolver = "2"`, `members = ["crates/*"]` e tutti i lint di sicurezza definiti in `AGENTS.md`.
* [x] `crates/core/Cargo.toml` eredita `[lints] workspace = true` e non dichiara dipendenze async, di rete o di filesystem.
* [x] `crates/core/src/lib.rs` compila senza warning.

**Verification:**

* [x] `rustc --version` confermato $\ge$ 1.89
* [x] `cargo check --workspace`
* [x] `cargo clippy --workspace --all-targets -- -D warnings`

**Files likely touched:** `Cargo.toml`, `crates/core/Cargo.toml`, `crates/core/src/lib.rs`

---

### Task 1.2: Modelli Dominio Puri, `CoreError` e `Clock` Deterministico

Implementare gli errori tipizzati in `CoreError` (`thiserror`), il trait `Clock` e `FixedClock`, i modelli della richiesta (`ToolRequest`, `RequestId`, `ActorContext`, `PolicyContext`) e i modelli della decisione (`PolicyDecision`, `DecisionKind`, `ReasonCode`, `RuleHit`) usando esclusivamente `BTreeMap` per garantire serializzazione deterministica.

**Acceptance criteria:**

* [x] `ToolRequest`, `PolicyContext` e `PolicyDecision` supportano round-trip `serde` senza perdita di informazione.
* [x] `Clock` fornisce il timestamp deterministico in nanosecondi UTC senza accedere a `SystemTime::now()` dentro `core`; `FixedClock` permette avanzamento controllato nei test e nel replay.
* [x] Zero usi di `unwrap`, `expect`, `panic` o `HashMap` nei modelli esposti.

**Verification:**

* [x] `cargo check -p agent-guard-core`
* [x] `cargo clippy -p agent-guard-core --all-targets -- -D warnings`

**Files likely touched:** `crates/core/src/error.rs`, `crates/core/src/clock.rs`, `crates/core/src/request.rs`, `crates/core/src/decision.rs`

---

### Task 1.3: `ExecutionPermit`, `ApprovalChallenge` ed `ExecutionTrace` con Digest Canonico

Implementare `ExecutionPermit` come capability affine (nessuna derivazione di `Clone`, `Copy`, `Default`, `Deserialize`; costruttore `pub(crate)` accessibile solo in `crates/core`), `ApprovalChallenge` / `ApprovalReceipt` legati al digest della richiesta, ed `ExecutionTrace` versionato con metodo `compute_canonical_digest()` basato su SHA-256 e canonicalizzazione ricorsiva dei valori JSON.

**Acceptance criteria:**

* [x] `ExecutionPermit` non può essere istanziato, clonato o deserializzato da crate esterni a `agent-guard-core`.
* [x] `ExecutionTrace::compute_canonical_digest()` produce un hash SHA-256 esadecimale deterministico identico anche quando le chiavi di oggetti JSON annidati vengono fornite in ordine diverso.
* [x] `ExecutionTrace` include `schema_version`, `timestamp_ns`, `request`, `decision`, `rule_hits` e `canonical_digest`.

**Verification:**

* [x] `cargo check -p agent-guard-core`
* [x] `cargo clippy -p agent-guard-core --all-targets -- -D warnings`

**Files likely touched:** `crates/core/src/permit.rs`, `crates/core/src/trace.rs`

---

### Checkpoint 1A: Dopo Task 1.1–1.3

* [x] `cargo test -p agent-guard-core` compila ed esegue senza errori
* [x] `cargo clippy --workspace --all-targets -- -D warnings` passa a zero warning
* [x] Verifica che `ExecutionPermit` non esponga costruttori pubblici o `Clone`

---

### Task 1.4: Trait `PolicyRule`, Trait di Estensione e Motore Deterministico `PolicyEngine`

Definire:

* `PolicyRule` (`id()`, `evaluate(&self, req: &ToolRequest, ctx: &PolicyContext, clock: &dyn Clock) -> Result<RuleVerdict, CoreError>`).
* Trait di estensione `PolicySource` e `ApprovalProvider` (solo interfacce pure in `core`).
* `PolicyEngine` con supporto a `EvaluationStrategy` (`ShortCircuitOnDeny` e `EvaluateAll`), combinazione deterministica `deny-overrides`, comportamento `fail-closed` su insieme di regole vuoto, `Abstain` unanime o errore di valutazione, rilascio di `(PolicyDecision, ExecutionTrace, Option<ExecutionPermit>)` e metodo `issue_approved_permit` per il flusso `RequireApproval`.

**Acceptance criteria:**

* [x] `PolicyEngine::evaluate` è sincrono, puro e deterministico (accetta `&dyn Clock`).
* [x] Qualsiasi `RuleVerdict::Deny` produce `DecisionKind::Deny` e `permit = None`, anche in presenza di precedenti `RuleVerdict::Allow`.
* [x] Un errore restituito da una regola (`Err(...)`) viene convertito in `DecisionKind::Deny` (`ReasonCode::RuleEvaluationError`) senza propagare panic né rilasciare `ExecutionPermit`.
* [x] Regole vuote o tutte `Abstain` producono `DecisionKind::Deny` (`ReasonCode::DefaultDenyNoMatchingRule`).
* [x] `RequireApproval` non rilascia mai `ExecutionPermit` direttamente da `evaluate()`.

**Verification:**

* [x] `cargo check -p agent-guard-core`
* [x] `cargo clippy -p agent-guard-core --all-targets -- -D warnings`

**Files likely touched:** `crates/core/src/rule.rs`, `crates/core/src/engine.rs`, `crates/core/src/traits.rs`, `crates/core/src/lib.rs`

---

### Task 1.5: Suite di Test di Invarianti, Determinismo ed Evasione su `crates/core`

Scrivere le suite di integration test per validare tutte le invarianti della Fase 1: test positivi (`Allow` con rilascio di `ExecutionPermit`), test negativi (`Deny`, `RequireApproval` senza `ExecutionPermit`), flusso `ApprovalChallenge` -> `issue_approved_permit` (incluso rifiuto se il digest non corrisponde), test di conflitto (`Allow` + `Deny` -> `Deny` in entrambe le strategie), fail-closed su regola in errore e lista regole vuota, invarianza del digest canonico su JSON con chiavi riordinate e stabilità bit-per-bit su esecuzioni ripetute.

**Acceptance criteria:**

* [x] Copertura completa di tutti i rami decisionali di `PolicyEngine`.
* [x] Test espliciti che dimostrano l'identità del `canonical_digest` su `ToolRequest` con payload JSON aventi chiavi in ordine permutato.
* [x] Zero `unwrap()` / `expect()` / indexing diretto nei test (uso di `Result<(), Box<dyn std::error::Error>>`).

**Verification:**

* [x] `cargo test -p agent-guard-core`
* [x] `cargo clippy --workspace --all-targets -- -D warnings`

**Files likely touched:** `crates/core/tests/engine_invariants.rs`, `crates/core/tests/trace_determinism.rs`

---

### Checkpoint 1B: Completamento MVP Fase 1

* [x] `cargo fmt --all -- --check` passa
* [x] `cargo clippy --workspace --all-targets -- -D warnings` passa
* [x] `cargo test --workspace` passa al 100%
* [x] Revisione umana completata prima di avviare la Fase 2

---

## Roadmap Fasi Successive (Fasi 2–4)

* **Fase 2 — `crates/policies` (`agent-guard-policies`)**: implementazione di `ToolListRule`, `ArgMatcherRule` (regex lineari + tokenizzazione shell/JSON), `PathTraversalGuardRule` (normalizzazione lessicale, root jail, blocco `..`, `\0`, separatori misti, doppio percent-encoding) e `RateBudgetRule` pilotata da `Clock`. Ogni regola sarà accompagnata da test positivi, negativi e di evasione.
* **Fase 3 — `crates/audit` (`agent-guard-audit`)**: implementazione di `AuditSink`, `JsonlAuditSink` (default, append-only con hash chain SHA-256), `SqliteAuditSink` (feature flag `sqlite`, WAL mode e trigger immutabilità) e `ReplayEngine`. *(Parallelizzabile con la Fase 2 una volta completata la Fase 1).*
* **Fase 4 — `crates/proxy` (`agent-guard-proxy`)**: implementazione della CLI `clap`, configurazione TOML (`LocalTomlPolicySource`), `TerminalApprovalProvider`, `Pipeline` con `GuardedExecutor(ExecutionPermit)` e check anti-TOCTOU, trasporto prioritario **MCP STDIO** e trasporto **HTTP JSON-RPC** (`axum`, feature `http`), con test end-to-end.

---

## Decisioni Confermate per l'Avvio

1. **Edition:** `edition = "2024"` (previa verifica `rustc --version >= 1.89`).
2. **Semantica default:** `default-deny` (`fail-closed`).
3. **Trasporto prioritario Fase 4:** **MCP STDIO** prima di HTTP JSON-RPC (`axum`).
4. **Backend Audit Fase 3:** **JSONL con hash-chain** di default, **SQLite** dietro feature flag `sqlite`.