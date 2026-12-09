# Verification Architecture: How Comprehensive Erasure & Precision Are Proven

`obliterate-macos` aims to erase target data and every residual trace it leaves across macOS—without damaging surrounding user files or shared records. Because subtle corner cases in Copy-on-Write filesystems, SQLite write-ahead logs, and background OS daemons are easy for ad-hoc cleanup scripts to miss, this repository backs its cleanup workflow with four complementary verification layers: deductive proofs in **Lean 4**, **Z3 SMT** constraint solving, **temporal model checking**, and **raw-byte forensic scanning**.

---

## 1. Three-Pillar Verification Strategy

Single-method verification of storage sanitization protocols often leaves blind spots: deductive state machines can abstract away combinatorial artifact lists, static fault trees can miss temporal race conditions with OS daemons, and shell scripts can drift from paper specifications.

To close all three gaps simultaneously, this repository enforces **three independent formal verification pillars** plus an **adversarial empirical audit**:

```mermaid
flowchart TD
    Spec["Canonical 8-Phase Protocol (P0..P7) + ElectiveModule Contract"]
    Lean["Pillar 1: Lean 4 Deductive Kernel (lean/)"]
    SMT["Pillar 2: Z3 SMT-LIB2 & Ablation Engine (proofs/z3_verify.py)"]
    LTL["Pillar 3: Concurrent Daemon LTL/CTL Checker (proofs/ltl_model_checker.py)"]
    Manifest["Verified JSON & Command Manifest (--emit-json / --verify-module)"]
    Script["Hardened Execution Suite (scripts/obliterate.zsh --verify-lean)"]
    Audit["Pillar 4: Adversarial Forensic Sandbox Audit (tests/run_sandbox_simulation.py)"]

    Spec --> Lean
    Spec --> SMT
    Spec --> LTL
    Lean -->|"Zero sorry / Zero admit"| Manifest
    Manifest -->|"Schema & DAG Lock"| Script
    Script --> Audit
    SMT -->|"30+ Vector unsat + Necessity Ablations"| Audit
    LTL -->|"Exhaustive TOCTOU Freedom (AG ~recoverable)"| Audit
```

| Verification Pillar | Engine & Location | Mathematical Formalism | Primary Class of Bugs Eliminated |
| :--- | :--- | :--- | :--- |
| **1. Deductive & Compositional Soundness** | Lean 4 (`lean/Obliterate/*.lean`) | Dependent Type Theory (Calculus of Inductive Constructions) | Flawed CoW/SQLite/VEK state transitions, invalid module composition, script-vs-proof phase drift |
| **2. Combinatorial & Schedule Completeness** | Z3 SMT Solver (`proofs/smt/*.smt2`, `proofs/z3_verify.py`) | `QF_UF` / `QF_LIA` Propositional + Integer Linear Arithmetic + Graph Min-Cut | Forgotten macOS metadata vectors, redundant/dead steps, partial-order dependency bugs, incomplete keybag cuts |
| **3. Asynchronous Concurrency Safety** | Explicit-State Model Checker (`proofs/ltl_model_checker.py`) | Computation Tree Logic (`CTL`) & Linear Temporal Logic (`LTL`) over Kripke structures | Time-of-Check-to-Time-of-Use (TOCTOU) re-tainting races with `mds`, client daemons, `QuickLookSatellite`, `backupd`, `fseventsd` |
| **4. Empirical Byte-Level Conformance** | Red-Team Forensic Auditor (`auditor/forensic_audit.py`, `tests/`) | Raw binary SQLite B-tree/WAL/freelist, gzip FSEvents, plist & cache carving | Implementation bugs in SQLite `VACUUM`, flag handling, or residual file slack |

---

## 2. Pillar 1: Lean 4 Deductive Kernel (`lean/`)

All Lean 4 proofs reside under `lean/Obliterate/` and are checked directly by the Lean 4 typechecker with **zero `sorry`**, **zero `admit`**, **zero `unsafe`**, and **zero custom `axiom` declarations**.

### 2.1 System State Space (`lean/Obliterate/Model.lean`)

The formal machine state `SysState` models the cross-layer Cartesian product of host storage, volatile memory, background processes, pluggable client module state, and cryptographic keys:

$$\text{SysState} \triangleq \mathcal{D}_{\text{proc}} \times \mathcal{F}_{\text{active}} \times \mathcal{M}_{\text{client}} \times \mathcal{S}_{\text{sqlite}} \times \mathcal{C}_{\text{os}} \times \mathcal{L}_{\text{logs}} \times \mathcal{A}_{\text{apfs}} \times \mathcal{N}_{\text{nand}} \times \mathcal{V}_{\text{mem}} \times \mathcal{K}_{\text{sep}}$$

Where:
- $\mathcal{D}_{\text{proc}}$: Running status and open file descriptors (`vnode` references) of client processes, `mds` (Spotlight), `fseventsd`, `QuickLookSatellite`, and active network interfaces.
- $\mathcal{F}_{\text{active}}$: Live POSIX directory entries for primary payload and source descriptor files.
- $\mathcal{M}_{\text{client}}$: Abstract client persistence state (staging/partial buffers, archived session/resume state, client logs, configuration files, `cfprefsd` plist domains, URL/UI caches, and `savedState` windows), instantiated concretely via the `ElectiveModule` interface.
- $\mathcal{S}_{\text{sqlite}}$: Tri-layer SQLite state separating **live B-tree table rows**, **unallocated B-tree freelist / cell-slack pages**, and **Write-Ahead Log (`-wal` / `-shm`) frames** across `QuarantineEventsV2`, `knowledgeC.db`, QuickLook `index.sqlite`, and `sharedfilelist`.
- $\mathcal{C}_{\text{os}} \times \mathcal{L}_{\text{logs}}$: Spotlight `.Spotlight-V100`, QuickLook `thumbnails.data` bitmap cache, `.DS_Store`, `.sfl2`/`.sfl3`, `Biome`, Cocoa Autosave, dynamic keyboard lexicon, shell histories, Trash bins, Unified Logs (`tracev3`), and `.fseventsd` gzipped event streams.
- $\mathcal{A}_{\text{apfs}}$: APFS Copy-on-Write (`omap`) unallocated physical extents, pinned local snapshots (`com.apple.TimeMachine.*.local`), and the `nx_superblock_t` checkpoint descriptor ring.
- $\mathcal{N}_{\text{nand}} \times \mathcal{V}_{\text{mem}}$: Physical SSD wear-leveled / over-provisioned NAND flash pages outside host LBA space, `/var/vm/swapfile*`, `/var/vm/sleepimage`, pasteboard RAM, and volatile DRAM.
- $\mathcal{K}_{\text{sep}}$: FileVault + Secure Enclave key state (`vekIntact`, `sepMediaKeyIntact`, plus external-boundary assumptions).

### 2.2 Formal Adversary Predicates (`lean/Obliterate/Model.lean`)

1. **Unlocked APFS Container Examiner (`RecoverableContainer : SysState -> Prop`)**:
   Holds whenever *any* logical file, open FD, elective client module artifact, SQLite row/freelist/WAL frame, OS index/cache, Unified Log/FSEvent stream, pinned APFS snapshot, unallocated APFS CoW extent, `nx_superblock` historical checkpoint, pasteboard buffer, or VM swap/sleepimage retains secret-derived data.
2. **Physical NAND Chip-Off + Lab Examiner (`RecoverablePhysicalNAND : SysState -> Prop`)**:
   Extends `RecoverableContainer` with volatile DRAM inspection and raw physical NAND chip-off over wear-leveled / over-provisioned flash pages:
   $$\text{RecoverablePhysicalNAND}(s) \iff \text{RecoverableContainer}(s) \lor s.\text{dramTainted} \lor \bigl(s.\text{nandWearLevelTainted} \land s.\text{vekIntact} \land s.\text{sepMediaKeyIntact}\bigr) \lor s.\text{externalLeak}$$
   Raw NAND ciphertext pages are recoverable if and only if *both* the APFS Volume Encryption Key (VEK) and the Secure Enclave Media Key path remain cryptographically intact (or volatile DRAM still holds unwrapped keys).

### 2.3 Operational Semantics (`lean/Obliterate/Semantics.lean`)

Primitive commands `PrimCmd` transform `SysState` via deterministic transition semantics `step : PrimCmd -> SysState -> SysState`, lifted to command sequences via `runPlan : List PrimCmd -> SysState -> SysState`. The transition semantics explicitly encode real-world macOS forensic traps:
- **APFS Copy-on-Write Trap**: Executing an in-place overwrite (`shred` / `srm`) clears the active directory entry's current logical view but *deposits* historical plaintext blocks into `apfsCowUnallocatedExtents`, `apfsLocalSnapshots` (if any snapshot is active), and `nandWearLevelTainted`.
- **SQLite WAL/Freelist Trap**: Executing SQL `DELETE` without `PRAGMA secure_delete = ON`, `wal_checkpoint(TRUNCATE)`, and `VACUUM` clears live rows while leaving `sqliteFreelist` and `sqliteWal` tainted—and `VACUUM` itself allocates fresh APFS extents while releasing prior database pages into `apfsCowUnallocatedExtents`.
- **Snapshot Pinning Trap**: Reclaiming/zeroing APFS free space while `apfsLocalSnapshots` is true fails to clear extents pinned by snapshots.
- **Daemon Re-Tainting Trap**: Clearing client artifacts, Spotlight, QuickLook, or FSEvents while client processes, `mds`, or `QuickLookSatellite` remain active allows subsequent transitions to re-taint cleaned stores.

### 2.4 Negative / Impossibility Theorems (`lean/Obliterate/NegativeTheorems.lean`)

| Theorem Name | Formal Statement Summary | Forensic Significance |
| :--- | :--- | :--- |
| `posix_rm_insufficient` | $\exists s,\; \text{RecoverableContainer}(\text{step}\;\text{UnlinkPayload}\;s)$ | Standard `rm` leaves APFS CoW extents, snapshots, client state, SQLite WAL/rows, Spotlight, QuickLook, and `.fseventsd` recoverable. |
| `cow_shred_insufficient` | $\exists s,\; \text{RecoverableContainer}(\text{step}\;\text{InPlaceOverwrite}\;s)$ | `shred` / `srm` on APFS allocates new physical extents and strands prior plaintext blocks in unallocated space and snapshots. |
| `gutmann_multipass_cow_overwrite_insufficient` | $k$-pass overwrite on APFS CoW leaves original secret extent unallocated/pinned | Multi-pass overwrite standards fail identically to 1-pass overwrite on redirect-on-write filesystems. |
| `sqlite_delete_without_vacuum_insufficient` | $\exists s,\; \text{RecoverableContainer}(\text{step}\;\text{SqliteNaiveDelete}\;s)$ | SQL `DELETE` without `wal_checkpoint(TRUNCATE)` + `VACUUM` leaves forensic remnants in `-wal` frames and B-tree freelist pages. |
| `out_of_order_daemon_reinfection` | Purging caches/configs prior to `P0_QuiesceAndIsolate` leaves `RecoverableContainer` true | Live client / `mds` / `QuickLookSatellite` processes flush cached state back to disk after premature deletion. |
| `snapshot_before_unlink_insufficient` | Deleting snapshots (`P5`) before unlinking/vacuuming (`P1..P4`) or reclaiming free space (`P6`) before `P5` fails | Newly unlinked CoW extents remain unzeroed in container free space, or snapshot-pinned extents ignore free-space reclamation. |
| `blunt_wipe_violates_ablation_precision` | Whole-store deletion destroys co-resident benign records (`¬ BenignStatePreserved`) | Blunt `rm` on shared multi-tenant SQLite DBs, `bplist00` preferences, or structured logs violates collateral-free precision. |

### 2.5 Positive Soundness & Surgical Ablation Precision Theorems (`lean/Obliterate/Soundness.lean`)

Alongside taint tracking, `SysState` models co-resident benign state (`benignSqliteRowsIntact`, `benignPlistKeysIntact`, `benignLogEntriesIntact`) summarized by `BenignStatePreserved (s : SysState) : Prop`.

| Theorem Name | Formal Guarantee |
| :--- | :--- |
| `verifiedLivePlan_valid_dag` / `verifiedCryptoPlan_valid_dag` | Every phase in `verifiedLivePlan` (`P0..P6`) and `verifiedCryptoPlan` (`P0..P7`) executes strictly after all phases declared in its `depends_on` set. |
| `verifiedLivePlan_no_reinfection` | Monotonicity invariant: once a subsystem component is sanitized along `verifiedLivePlan`, no subsequent step re-introduces taint into that component. |
| `verifiedLivePlan_container_unrecoverable` | $\forall s : \text{SysState},\; \text{HostBoundaryPreconditions}(s) \implies \neg \text{RecoverableContainer}(\text{runPlan}\;\text{verifiedLivePlan}\;s)$ |
| `live_plan_alone_nand_caveat` | $\exists s : \text{SysState},\; \neg \text{RecoverableContainer}(\text{runPlan}\;\text{verifiedLivePlan}\;s) \land \text{RecoverablePhysicalNAND}(\text{runPlan}\;\text{verifiedLivePlan}\;s)$ — proving why `P0..P6` alone cannot defeat physical NAND chip-off if VEK + SEP Media Key survive. |
| `verifiedCryptoPlan_nand_unrecoverable` | $\forall s : \text{SysState},\; \text{HostBoundaryPreconditions}(s) \implies \neg \text{RecoverableContainer}(\text{runPlan}\;\text{verifiedCryptoPlan}\;s) \land \neg \text{RecoverablePhysicalNAND}(\text{runPlan}\;\text{verifiedCryptoPlan}\;s)$ |
| `surgical_ablation_sound_and_precise` | **Compositional Soundness + Collateral-Free Precision**: For any `pack : AblationPack M` satisfying `ValidAblationPack pack` (`ElectiveModule` / `ValidElectiveModule` aliases), splicing `pack` into `verifiedLivePlan` and `verifiedCryptoPlan` simultaneously achieves **total target non-recoverability** (`¬ CompositeRecoverableContainer` / `¬ CompositeRecoverablePhysicalNAND`) **AND** **100% benign state preservation** (`BenignStatePreserved`). |
| `verifiedNoP7ControlFlow_preserves_disk_and_keys` | **Compile-Time `EXCLUDE_P7` Host-Disk Safety**: Executing the `P7`-excluded control flow (`verifiedLivePlan` `P0..P6`, with any `ValidAblationPack`) establishes `¬ RecoverableContainer s'` while **strictly preserving** `s'.keys.wrappedVekPresent = s.keys.wrappedVekPresent ∧ s'.keys.sepMediaKeyPresent = s.keys.sepMediaKeyPresent ∧ BenignStatePreserved s'`. |
| `elective_module_preserves_unrecoverability` | Backwards-compatible compositional unrecoverability theorem over `ElectiveModule` (`AblationPack` alias). |

### 2.6 Compile-Time `excludeP7` Profile & Manifest Compiler (`lean/lakefile.lean`)

> [!CAUTION]
> **Whole-Disk Destruction Blast Radius (`P7`) vs. Compile-Time Exclusion (`EXCLUDE_P7=1`)**: Executing `P7_CryptographicKeyDestruction` via EACAS or DFU on the boot volume permanently destroys the keys wrapping the **entire `Macintosh HD - Data` volume / internal SSD**. To provide a compile-time structural guarantee that `P7` cannot be dispatched on workstations whose host OS and FileVault keys must survive, `lean/lakefile.lean` exposes `-R -K excludeP7=true` (`make build-no-p7`):
> 1. `P7_CryptographicKeyDestruction` and `verifiedCryptoPlan` are **physically omitted from the compiled control-flow sequence** (`compiledSequence = PhaseId.liveSequence`, `P0..P6` only).
> 2. `.lake/build/bin/obliterate-lean --emit-json` emits `"compile_time_exclude_p7": true`, `"phases"` containing only the 7 phases `P0..P6`, and `"tiers": ["live-surgical"]`.
> 3. `.lake/build/bin/obliterate-lean --emit-commands` emits only `P0..P6` for `live-surgical` and **hard-rejects `crypto-obliterate` (`exit 64`)**.
> 4. `.lake/build/bin/obliterate-lean --verify` reports `Compile-Time Profile: EXCLUDE_P7` and validates `verifiedNoP7ControlFlow_preserves_disk_and_keys`.

In default builds (`lake --dir lean build`), Lake produces **both** `.lake/build/bin/obliterate-lean` (full 8-phase `P0..P7` CLI supporting `--verify`, `--emit-json`, `--verify-ablation <manifest_or_dir>`, and `--emit-commands <live-surgical|crypto-obliterate>`) **and** `.lake/build/bin/obliterate-lean-no-p7` (standalone 7-phase `P7`-excluded binary compiled from `MainNoP7`).

---

## 3. Pillar 2: Z3 SMT-LIB2 Attack-Tree, Schedule & Min-Cut Proofs (`proofs/`)

All SMT-LIB2 files in `proofs/smt/` are pure SMT-LIB 2.6 scripts verified directly via `/opt/homebrew/bin/z3` and orchestrated by `proofs/z3_verify.py` (supporting optional `--module <pack_dir>` composition).

### 3.1 Non-Vacuity Proof Discipline

Every proof file in `proofs/smt/` (and every elective pack's `<pack_dir>/proofs/*.smt2`) eliminates vacuous `unsat` bugs via a strict two-step `(push)`/`(pop)` protocol:
1. **Base Consistency Gate (`sat`)**: Assert all system dynamics, initial taint facts, and protocol transition rules $\Phi$, then run `(check-sat)` and require **`sat`**, proving $\Phi$ is logically consistent.
2. **Negated Security Property (`unsat`)**: Inside a `(push 1)` scope, assert `adversary_can_recover` and require **`unsat`**, establishing $\Phi \models \neg \text{adversary\_can\_recover}$.

### 3.2 Core SMT Proof Modules

1. **`proofs/smt/attack_tree_container.smt2` (30+ Vector Container Fault Tree)**:
   - Encodes every host and client-slot forensic vector (`payload_file`, `client_module_*` slots, `sqlite_quarantine_row`, `sqlite_quarantine_wal`, `sqlite_quarantine_freelist`, `sqlite_knowledgec_row`, `sqlite_knowledgec_wal`, `sqlite_quicklook_index`, `spotlight_store_v2`, `quicklook_thumbnails_data`, `finder_ds_store`, `sharedfilelist_sfl3`, `biome_stream`, `cocoa_autosave`, `dynamic_lexicon`, `shell_history_sessions`, `trash_bins`, `unified_logs_tracev3`, `fseventsd_gzip`, `apfs_local_snapshots`, `apfs_cow_unallocated_extents`, `apfs_superblock_checkpoint_ring`, `vm_swap_sleepimage`, `pasteboard_ram`) and cross-layer causal coupling rules.
   - Proves `P0..P6` (`live-surgical`) renders container recovery **`unsat`**.
   - Proves **Leave-One-Out Counterexamples (`sat`)**: Individually omitting SQLite `VACUUM`, `.fseventsd` purge, client session/metadata purge, QuickLook `thumbnails.data` wipe, APFS snapshot deletion, or container free-space/checkpoint purge flips the solver result to **`sat`** with a concrete witness.

2. **`proofs/smt/attack_tree_physical_nand.smt2` (Physical NAND Chip-Off & SEP Model)**:
   - Models SSD FTL wear-leveling pools, over-provisioned physical flash pages, bad-block spare remapping tables, volatile DRAM, and the Apple Silicon / T2 FileVault + Secure Enclave key hierarchy.
   - Proves `P0..P6` alone against a physical chip-off adversary with an intact VEK yields **`sat`**.
   - Proves `P0..P7` (`crypto-obliterate`: destroying VEK or SEP Media Key + cold power-off) yields **`unsat`** across all physical NAND pages and DRAM.

3. **`proofs/smt/schedule_ordering.smt2` (`QF_LIA` Topological Schedule Soundness)**:
   - Assigns integer execution timestamps $t(p) \in \mathbb{Z}$ to every protocol action and proves out-of-order violations admit **`sat`** failure models while every topological extension satisfying `P0 < P1 < P2 < P3 < P4 < P5 < P6 < P7` yields **`unsat`**.

4. **`proofs/smt/key_hierarchy_mincut.smt2` (Cryptographic Key-Wrapping Cut-Set Proof)**:
   - Formalizes the FileVault + Secure Enclave key derivation and wrapping DAG:
     $$\text{Passphrase / Recovery Key} + \text{SEP UID} + \text{SEP Media Key} \longrightarrow \text{KEK} \longrightarrow \text{Wrapped VEK} \longrightarrow \text{VEK} \longrightarrow \text{Per-Extent XTS-AES Keys} \longrightarrow \text{NAND Ciphertext}$$
   - Proves via SMT reachability that destroying either the **Secure Enclave Media Key** (EACAS / DFU) or the **Wrapped/Unwrapped VEK** + clearing DRAM cuts 100% of decryption paths (`unsat`).

5. **Surgical Ablation Precision & Programmatic Necessity (`proofs/smt/ablation_precision.smt2` & `proofs/z3_verify.py`)**:
   - Proves **dual `unsat` obligations** for surgical ablation across shared multi-tenant SQLite stores, `bplist00` preference trees, and structured logs:
     1. Target secret survival after surgical ablation + `P0..P6` is **`unsat`** (`FN = 0`).
     2. Collateral loss of co-resident benign tenant records under surgical ablation is **`unsat`** (`FP = 0`), whereas blunt whole-file deletion yields **`sat`** for collateral loss.
   - Dynamically mutates the SMT encoding to disable each of the 30+ sanitization steps one at a time, confirming 100% minimal necessity (`unsat` $\to$ `sat`), and when invoked with `--ablation-pack <pack_dir>` *(alias: `--module <pack_dir>`)*, verifies all `<pack_dir>/proofs/*.smt2` theories (such as `elective_packs/public/vault_ipc_ablation/proofs/vault_ipc_ablation.smt2`) under the same `:produce-unsat-cores` non-vacuity discipline.

---

## 4. Pillar 3: Concurrent Daemon `LTL`/`CTL` Model Checking (`proofs/ltl_model_checker.py`)

Sequential proofs assume atomic execution of phases. On a live macOS workstation, background XPC/launchd daemons execute asynchronously on multi-core Apple Silicon CPUs and interleave nondeterministically between shell commands.

### 4.1 Asynchronous Interleaving Model

`proofs/ltl_model_checker.py` constructs an explicit finite-state Kripke structure $\mathcal{M} = (S, S_0, \Delta, L)$ over concurrent transitions of operator actions and background daemons (`client_daemon`, `mds`, `QuickLookSatellite`, `fseventsd`, `logd`, `backupd_snapshot`, `apfs_reaper`, plus any elective daemon rules loaded via `--module <pack_dir>` from `<pack_dir>/proofs/ltl_module.json`).

### 4.2 Temporal Properties Verified

1. **Concrete TOCTOU Race Discovery on Naive Deletion**:
   Against an unquiesced deletion script, Breadth-First Search (BFS) witnesses:
   $$\mathcal{M}_{\text{naive}} \models \mathbf{EF}\bigl(\text{operator\_done} \land \text{recoverable\_container}\bigr)$$
   and emits minimal counterexample traces illustrating exact daemon interleaving attacks (e.g., active client flushing session state after file removal, `QuickLookSatellite` writing `thumbnails.data` mid-unlink, or `backupd_snapshot` capturing a snapshot prior to free-space reclamation).

2. **Global Safety, Persistence & `excludeP7` Key-Preservation Invariants**:
   Exhaustive state-space exploration and Strongly Connected Component (SCC) analysis verify across 100% of reachable states:
   $$\mathcal{M}_{\text{verified}} \models \mathbf{AG}\bigl(\text{live\_protocol\_complete} \implies \mathbf{AG}\,\neg \text{recoverable\_container}\bigr)$$
   $$\mathcal{M}_{\text{verified}} \models \mathbf{AG}\bigl(\text{crypto\_protocol\_complete} \implies \mathbf{AG}\,\neg \text{recoverable\_nand}\bigr)$$
   When invoked with `--exclude-p7` (`make verify-no-p7`), both `z3_verify.py --exclude-p7` and `ltl_model_checker.py --exclude-p7` additionally prove that host disk cryptographic bricking (`vek_destroyed` / `sep_media_key_destroyed`) is unreachable:
   $$\mathcal{M}_{\text{no\_p7}} \models \mathbf{AG}\bigl(\text{vek\_intact} \land \text{sep\_media\_key\_intact} \land \text{benign\_state\_preserved}\bigr)$$

---

## 5. Formal Trust & Soundness Envelope

| Layer | Status | Basis / Assumption |
| :--- | :--- | :--- |
| **Phase Ordering & Re-tainting Freedom** | **Unconditionally Proved** | Lean 4 kernel (`Soundness.lean`), Z3 (`schedule_ordering.smt2`), LTL/CTL (`ltl_model_checker.py`) |
| **Compositional Elective Module Preservation** | **Unconditionally Proved** | `elective_module_preserves_unrecoverability` + `--verify-module` + per-pack Lean/Z3/LTL checks |
| **Completeness Over Modeled Host Vectors** | **Unconditionally Proved** | Lean 4 `SysState` + Z3 `attack_tree_*.smt2` + 100% single-step ablation checks |
| **SQLite / FSEvents / CoW Sandbox Byte Cleanliness** | **Empirically Verified** | `tests/run_sandbox_simulation.py` + `auditor/forensic_audit.py` raw binary page carving |
| **Ciphertext Indistinguishability After `P7`** | **Cryptographic Assumption** | Standard IND-CPA / XTS-AES-128 & RFC 3394 AES-256 Key Wrap security (NIST SP 800-88 Rev. 1) |
| **Hardware SEP Media Key Effacement** | **Hardware TCB Assumption** | Apple Silicon / T2 Secure Enclave hardware effaceable storage specification (`EraseAssistant` / DFU) |
| **Pre-`P0` Network / Cloud Sync Boundary** | **Explicit Out-of-Scope Boundary** | Bytes already transmitted over WAN/iCloud prior to `P0` network cutoff require key/fund rotation |
