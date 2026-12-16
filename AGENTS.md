# AGENTS.md — Invarianti Architetturali e Regole di Contribuzione (`agent-guard`)

Questo documento definisce il contratto architetturale e le invarianti di sicurezza non negoziabili per qualsiasi sviluppatore umano o agente AI che operi sul repository `agent-guard`. Ogni modifica al codice, alle dipendenze o alla configurazione del workspace deve rispettare integralmente queste regole.

## 1. Le 4 Invarianti Non Negoziabili

### Invariante 1 — Gatekeeper Unico (`PolicyEngine` prima di ogni side-effect)

Nessun side-effect (esecuzione di comandi o processi figlio, chiamate HTTP o di rete, letture o scritture su filesystem, forwarding di messaggi MCP/JSON-RPC) può avvenire senza aver prima superato la valutazione di `PolicyEngine::evaluate`.

L'invariante è garantita a compile-time tramite il pattern Capability / Type-State: ogni esecutore di side-effect deve implementare `GuardedExecutor` e richiedere in ingresso un token `ExecutionPermit` consumabile per valore:

```rust
pub trait GuardedExecutor {
    type Output;
    type Error;
    fn execute(&self, permit: ExecutionPermit, req: &ToolRequest) -> Result<Self::Output, Self::Error>;
}
```

`ExecutionPermit` non deve implementare `Clone`, `Copy`, `Default` né `Deserialize`, e il suo costruttore deve restare privato (`pub(crate)`) all'interno di `crates/core`. Il token viene emesso esclusivamente da `PolicyEngine` in due soli casi:
1. quando il verdetto finale di `PolicyEngine::evaluate` è `DecisionKind::Allow`;
2. a seguito di approvazione esplicita validata tramite `PolicyEngine::issue_approved_permit(...)` a fronte di una coppia `ApprovalChallenge` / `ApprovalReceipt` crittograficamente vincolata al `canonical_digest` della richiesta.

`DecisionKind::RequireApproval` **non** rilascia mai un `ExecutionPermit` direttamente da `evaluate()`. Il sistema opera in modalità **fail-closed** di default: errori di valutazione, input malformati, regole assenti o assenza di un match esplicito producono sempre `Deny` e non rilasciano alcun `ExecutionPermit`.

### Invariante 2 — Determinismo 100% della `PolicyEngine`

La decisione di sicurezza deve essere una funzione pura e deterministica di `(ToolRequest, PolicyContext, RuleSet, Clock)`. A parità di input, stato iniziale e clock iniettato, la valutazione deve produrre sempre il medesimo `PolicyDecision` e il medesimo digest canonico di `ExecutionTrace`.

La firma canonica di valutazione è:

```rust
fn evaluate(
    &self,
    req: &ToolRequest,
    ctx: &PolicyContext,
    clock: &dyn Clock,
) -> Result<RuleVerdict, CoreError>;
```

All'interno di `PolicyRule` e `PolicyEngine` è rigorosamente vietato:
- effettuare chiamate a LLM o servizi esterni;
- eseguire richieste di rete o I/O su filesystem;
- leggere direttamente l'orologio di sistema (`SystemTime::now()`, `Instant::now()`);
- utilizzare generatori di numeri casuali non seedati o sorgenti di entropia esterne.

Tempo e stato devono essere iniettati dall'esterno tramite astrazioni deterministiche (`Clock`, `FixedClock`, snapshot o store controllati) così da garantire un `replay` bit-per-bit riproducibile tramite `ReplayEngine`. Le regole stateful (come `RateBudgetRule`) possono utilizzare interior mutability thread-safe (`Mutex` o atomici) esclusivamente per i contatori di stato guidati dal `Clock` iniettato.

Per metadati, payload canonici e tracce si devono impiegare strutture ordinate (`BTreeMap`, `BTreeSet`), evitando iterazioni non deterministiche su `HashMap` o `HashSet`. Prima del calcolo del digest SHA-256 in `ExecutionTrace`, ogni valore JSON deve essere sottoposto a canonicalizzazione ricorsiva ordinando tutte le chiavi degli oggetti tramite `BTreeMap`, indipendentemente dall'eventuale feature `serde_json/preserve_order`.

### Invariante 3 — Zero `unwrap()` e Zero `expect()` (Inclusi i Test)

In tutto il workspace (`edition = "2024"`, MSRV Rust >= 1.89) è vietato l'uso di `.unwrap()`, `.expect()`, `panic!()`, `todo!()`, `unimplemented!()`, `unreachable!()` e di indicizzazioni potenzialmente panicking (`slice[i]`). Ogni errore deve essere propagato e gestito esplicitamente.

Questa invariante è applicata meccanicamente a **tutti i target, inclusi i test** (`--all-targets`), tramite `[workspace.lints]` nel `Cargo.toml` root ed ereditata da tutti i crate con `[lints] workspace = true`:

```toml
[workspace.lints.rust]
unsafe_code = "forbid"

[workspace.lints.clippy]
unwrap_used = "deny"
expect_used = "deny"
panic = "deny"
indexing_slicing = "deny"
todo = "deny"
unimplemented = "deny"
dbg_macro = "deny"
```

È vietato inserire `#[allow(clippy::unwrap_used, clippy::expect_used)]` (o equivalenti) in qualsiasi file di produzione o di test: anche nei test è obbligatorio restituire `Result<(), Box<dyn std::error::Error>>` utilizzando l'operatore `?` ed evitare indicizzazioni dirette su slice. Nei crate libreria (`crates/core`, `crates/policies`, `crates/audit`) gli errori tipizzati devono usare `thiserror`; `anyhow` è consentito esclusivamente nel binario/entrypoint (`crates/proxy`).

### Invariante 4 — Test Obbligatori per Ogni Regola di Policy

Ogni nuova implementazione del trait `PolicyRule` deve includere unit/integration test che coprano obbligatoriamente tutte e tre le seguenti categorie:
1. **Test positivi (allow/pass)**: richieste legittime che devono essere consentite senza generare falsi positivi.
2. **Test negativi (deny/block)**: violazioni dirette che devono produrre `Deny` con gli attesi `rule_id` e `reason_code`.
3. **Test di edge-case ed evasione (adversarial)**: tentativi di bypass noti e casi limite, tra cui sequenze `..`, doppio percent-encoding (`%2e%2e`), separatori misti `/` e `\`, null byte (`\0`), symlink escape, caratteri Unicode/omoglifi, metacaratteri e commenti shell, JSON profondamente annidati, valori limite di rate/budget e condizioni di overflow.

Per i path su filesystem si applica una difesa in profondità su due livelli: `PathTraversalGuardRule` in `crates/policies` esegue la validazione lessicale pura (zero I/O), mentre `GuardedExecutor` in `crates/proxy` esegue la verifica runtime finale anti-TOCTOU e anti-symlink-escape al momento dell'accesso reale.

## 2. Confini dei Crate e Regole di Dipendenza

Il workspace è organizzato in quattro crate modulari con confini netti:

- **`crates/core` (`agent-guard-core`)**: dominio puro, motore di valutazione e trait puri di estensione (`PolicyRule`, `PolicySource`, `ApprovalProvider`, `GuardedExecutor`). È vietato aggiungere dipendenze verso runtime async (`tokio`), client HTTP, database, filesystem o parser CLI (`clap`).
- **`crates/policies` (`agent-guard-policies`)**: implementazioni deterministiche di `PolicyRule`. Dipende esclusivamente da `agent-guard-core` e da librerie pure e deterministiche (es. `regex` lineare senza backtracking, parser di argomenti/tokenizzazione, `globset`).
- **`crates/audit` (`agent-guard-audit`)**: registrazione append-only delle tracce e motore di `replay` deterministico. Dipende da `agent-guard-core` e dai backend di persistenza previsti (JSONL con hash-chain di default, SQLite opzionale dietro feature flag `sqlite`).
- **`crates/proxy` (`agent-guard-proxy`)**: unico crate autorizzato a contenere il binario CLI (`clap`), il runtime async (`tokio`), i trasporti (MCP STDIO prioritario, HTTP JSON-RPC opzionale) e gli esecutori di side-effect vincolati al consumo di `ExecutionPermit`.

## 3. Definition of Done e Comandi di Verifica

Nessun task o pull request può considerarsi completato finché tutti i seguenti comandi non terminano con exit code `0` senza warning:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

È severamente vietato silenziare lint di sicurezza, disabilitare o saltare test di evasione, oppure aggirare l'obbligo di `ExecutionPermit` per far passare la build.
