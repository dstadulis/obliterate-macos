# Surgical Forensic Ablation SDK (`elective_packs/<public|private>/<name>/`)

`obliterate-macos` erases sensitive files and the system-wide traces they leave across macOS caches, indexes, logs, snapshots, and disk blocks. In real-world workflows, however, sensitive items often sit **inside shared files**—such as a multi-user SQLite database, an application `.plist` preference file, or an audit log—right alongside everyday records that must not be lost.

**Surgical Forensic Ablation Packs** plug into `obliterate-macos` via `--ablation-pack <pack_dir>` (with `--module <pack_dir>` kept as a compatible alias) to cleanly excise specific records from shared applications and files while guaranteeing four properties:

1. **Scope**: Coordinated multi-phase coverage across all application processes, UNIX IPC sockets, staging buffers, databases, preferences, logs, sidecars, caches, and downstream APFS CoW extents (`P0`..`P7`).
2. **Depth**: Sub-file structural excision—rewriting SQLite B-trees + `wal_checkpoint(TRUNCATE)` + `VACUUM`, AST-pruning nested binary `bplist00` object/string tables, and compacting `.jsonl` / `.log` / `.gz` streams so zero residual bytes survive raw page carving.
3. **Precision (`FP = 0`, `Precision = 1.000`)**: Zero collateral destruction of co-resident benign tenant/user records sharing the *exact same* SQLite tables, `bplist00` preference files, and structured logs (`BenignStatePreserved`).
4. **Accuracy (`FN = 0`, `Recall = 1.000`, `Accuracy = 1.000`)**: Zero surviving target forensic traces across logical queries, raw binary pages, APFS snapshots/unallocated extents, and physical NAND pools (`¬ CompositeRecoverableContainer` & `¬ CompositeRecoverablePhysicalNAND`).

---

## 1. Two-Tier Pack Namespace: `public/` vs. `private/`

Ablation packs are partitioned under `elective_packs/` into two isolation tiers:

| Namespace | Git Tracking on `main` | Purpose & Isolation Guarantees |
| :--- | :--- | :--- |
| **`elective_packs/public/<name>/`** | **Tracked & Committed on `main`** | Upload-safe reference and domain-general surgical ablation packs (such as [`elective_packs/public/vault_ipc_ablation/`](../elective_packs/public/vault_ipc_ablation/)). Automatically verified during `make verify`. |
| **`elective_packs/private/<name>/`** | **Gitignored & Blocked by Hooks** | Operation-specific or environment-restricted ablation packs. Excluded via `.gitignore` and enforced by `.git/hooks/pre-commit` & `pre-push` diff scanners; each private pack maintains its own isolated nested `.git` repository so restricted identifiers never enter root `.git/objects`. |

Verify any public or private pack end-to-end with:

```zsh
# Canonical target
make verify-ablation PACK=elective_packs/public/vault_ipc_ablation
make verify-ablation PACK=elective_packs/private/<pack-name>

# Backwards-compatible alias
make verify-module MODULE=elective_packs/private/<pack-name>
```

---

## 2. Ablation Pack Directory Layout

```text
elective_packs/<public|private>/<name>/
├── manifest.json               # Pack metadata & hooked canonical phases (P0, P1, P2)
├── README.md                   # Threat surface, precision guarantees & boundary disclosures
├── ablation.zsh                # Surgical zsh hooks (falls back to module.zsh if absent)
├── audit_plugin.py             # Adversarial binary carver & sandbox evidence/benign planter
├── test_<name>.py              # Confusion-matrix sandbox suite (TP=100%, FP=0%, TN=100%, FN=0%)
├── lean/
│   └── <PackName>.lean         # Lean 4 proof of ValidAblationPack & benign preservation
└── proofs/
    ├── <name>.smt2             # Z3 dual unsat proofs (target remanence + benign collateral loss)
    └── ltl_module.json         # Concurrent daemon & CoW artifact spec for CTL/LTL checking
```

---

## 3. Manifest Contract (`manifest.json`)

Validated by `lean/.lake/build/bin/obliterate-lean --verify-ablation <pack_dir>/manifest.json` (`--verify-module` alias) and `scripts/verify_lean_manifest.py --ablation-pack <pack_dir>`:

```json
{
  "name": "vault_ipc_ablation",
  "schema_version": "1.0.0",
  "phases": [
    "P0_QuiesceAndIsolate",
    "P1_PurgeClientArtifacts",
    "P2_SanitizeSQLiteStores"
  ]
}
```

> [!IMPORTANT]
> **Upstream Hook Invariant (`PhaseId.allowedModuleHookPhases`) & `EXCLUDE_P7=1` Compatibility**: Ablation hooks execute exclusively within `P0_QuiesceAndIsolate`, `P1_PurgeClientArtifacts`, and `P2_SanitizeSQLiteStores`. Because sub-file compaction (`VACUUM`, `bplist00` rewrite, `.gz` log rewrite) allocates fresh APFS Copy-on-Write extents while stranding pre-ablation tainted blocks in unallocated container space and `.fseventsd`, running all ablation hooks upstream guarantees that core phases `P4`–`P6` sweep 100% of resulting CoW shadow extents, journals, and snapshots—and ensures every `ValidAblationPack` works identically under both full `P0..P7` builds and host-disk-safe `EXCLUDE_P7=1` (`P0..P6`) builds.

---

## 4. Lean 4 Surgical Ablation & Precision Contract (`lean/*.lean`)

Pack proofs import `Obliterate` (`cd lean && lake env lean ../elective_packs/<tier>/<name>/lean/<PackName>.lean`) with **zero `sorry`**, **zero `admit`**, and **zero custom `axiom` declarations**:

1. **Negative Counterexample (`blunt_wipe_violates_ablation_precision`)**: Whole-store deletion (`rm` on shared SQLite DBs, plists, or audit logs) clears target taint at the cost of destroying co-resident benign records (`¬ BenignStatePreserved`).
2. **Positive Compositional Soundness & Precision (`surgical_ablation_sound_and_precise`)**: Instantiating `AblationPack M` / `ValidAblationPack mod` (`ElectiveModule` / `ValidElectiveModule` aliases) proves simultaneously:
   - **Target Non-Recoverability**: `¬ CompositeRecoverableContainer` (Tier 1) and `¬ CompositeRecoverablePhysicalNAND` (Tier 2).
   - **Collateral-Free Benign Preservation**: `BenignStatePreserved` holds across co-resident SQLite rows (`benignSqliteRowsIntact`), preference keys (`benignPlistKeysIntact`), and structured log records (`benignLogEntriesIntact`).

---

## 5. Z3 SMT-LIB2 Dual `unsat` & LTL Contracts (`proofs/`)

### 5.1 Z3 Remanence + Collateral-Loss Refutation (`proofs/*.smt2`)
Verified via `python3 proofs/z3_verify.py --ablation-pack <pack_dir>` (`--module` alias):
1. **Base Consistency (`sat`)**: Proves pack + core axioms are satisfiable and non-vacuous prior to refutation queries.
2. **Zero Target Remanence (`unsat`)**: Proves target secret recovery is `unsat` after surgical ablation + `P0..P7`.
3. **Zero Benign Collateral Loss (`unsat`)**: Proves loss or corruption of co-resident benign tenant state under surgical ablation is `unsat` (whereas blunt whole-file wipe yields `sat` for collateral damage).
4. **Leave-One-Out Necessity (`sat`)**: Proves omitting daemon quiescence, `VACUUM`, `bplist00` string-table rewrite, or log compaction flips target recovery to `sat`.

### 5.2 Concurrent Daemon TOCTOU Specification (`proofs/ltl_module.json`)
Verified via `python3 proofs/ltl_model_checker.py --ablation-pack <pack_dir>` (`--module` alias): composes pack daemons and sub-file CoW artifacts into the explicit-state Kripke structure, synthesizing shortest TOCTOU races when unquiesced and proving `AG (complete -> AG ~recoverable)` when quiesced in `P0`.

---

## 6. Shell Hooks & Sub-File Surgical Helpers (`ablation.zsh`)

Sourced by `scripts/preflight_check.zsh --ablation-pack <pack_dir>` and `scripts/obliterate.zsh --ablation-pack <pack_dir>` (resolving `<pack_dir>/ablation.zsh` first, falling back to `<pack_dir>/module.zsh`):

### Lifecycle Hook Functions
- `ablation_preflight` *(fallback: `module_preflight`)* — Read-only surface inventory without echoing sensitive filenames.
- `ablation_p0_quiesce` *(fallback: `module_p0_quiesce`)* — Terminates pack daemons/workers, closes UNIX IPC sockets, and verifies zero open FDs.
- `ablation_p1_purge` *(fallback: `module_p1_purge`)* — Unlinks ephemeral staging files/sockets and runs sub-file `bplist00` and structured log ablation.
- `ablation_p2_sqlite` *(fallback: `module_p2_sqlite`)* — Executes surgical row-level SQLite excision + `wal_checkpoint(TRUNCATE)` + `VACUUM`.

### Exposed Variables & Zero-`argv` Surgical Primitives
All helper functions pipe sensitive tokens strictly over **NUL-delimited `stdin`** (`0` CLI `argv` or child `envp` exposure):

- **Variables**: `OBLITERATE_ABLATION_DIR` (`= OBLITERATE_MODULE_DIR`), `OBLITERATE_MODE` (`live-host` | `sandbox`), `OBLITERATE_SANDBOX_ROOT`, `OBLITERATE_DRY_RUN` (`1` | `0`), `OBLITERATE_TIER` (`live-surgical` | `crypto-obliterate`), `OBLITERATE_ARTIFACT_DIGEST`, `TARGET_HOMES`.
- **Sub-File Surgical Helpers**:
  - `obliterate_sanitize_sqlite_db "<db_path>" 0`: Excises matching target rows under `PRAGMA secure_delete = ON`, runs `PRAGMA wal_checkpoint(TRUNCATE)`, switches `PRAGMA journal_mode = DELETE`, and executes `VACUUM`—preserving all co-resident benign rows with `freelist_count == 0` and zero residual `-wal`/`-shm` bytes.
  - `obliterate_ablate_bplist "<plist_path>" ["<label>"] [extra_tok ...]`: Parses binary (`bplist00`) or XML plists into an AST, prunes only matching keys, array elements, or nested binary plist blobs while preserving benign sibling/nested keys, and re-serializes a clean binary/XML string table.
  - `obliterate_ablate_structured_log "<log_or_gz_path>" ["<label>"] [extra_tok ...]`: Surgically compacts `.jsonl`, `.log`, and `.gz` compressed log segments—removing matching records while preserving benign records byte-exact.
  - `obliterate_remove_path "<path>" "<desc>"`, `obliterate_register_target_path "<path>"`, `obliterate_register_sqlite_token "<token>"`.

---

## 7. Reference Public Pack: `vault_ipc_ablation`

[`elective_packs/public/vault_ipc_ablation/`](../elective_packs/public/vault_ipc_ablation/) provides a complete, self-contained reference implementation modeling a **Multi-Tenant Local Key-Vault & IPC Staging Pipeline** across 8 surfaces:
1. Live vault daemon & UNIX domain IPC socket staging buffers (`P0` / `P1`)
2. Ephemeral staging payloads & extended attribute sidecars (`P1`)
3. Shared multi-tenant binary `bplist00` preferences with nested session blobs (`P1` via `obliterate_ablate_bplist`)
4. Active `.jsonl` and rotated `.gz` structured audit logs (`P1` via `obliterate_ablate_structured_log`)
5. Shared multi-tenant SQLite keystore/audit DB in `WAL` mode (`P2` via `obliterate_sanitize_sqlite_db`)
6. QuickLook rendered preview cache (`P2` / `P3`)
7. APFS local snapshots & CoW unallocated shadow extents (`P5` / `P6`)
8. Physical NVMe NAND wear-leveling pages & FileVault/SEP keys (`P7`)

Running `make verify` (or `make verify-ablation PACK=elective_packs/public/vault_ipc_ablation`) verifies all Lean 4 theorems, Z3 SMT remanence + precision proofs, LTL TOCTOU checks, and empirical confusion-matrix assertions (`TP = 100%, FP = 0%, TN = 100%, FN = 0%`).
