# Forensic Obliteration & Surgical Ablation for macOS

`obliterate-macos` (**Alpha** — `v0.1.0-alpha.1`, [MIT License](LICENSE)) is a general-purpose tool for **ablating and permanently erasing consequential sensitive data on macOS in a provably comprehensive manner**.

Deleting a file on macOS with `rm` or **Empty Trash** does not actually remove it from the machine. Within moments of a file arriving on disk, macOS copies fragments of its contents, filename, and history into Spotlight search indexes, QuickLook preview bitmaps, SQLite activity databases, compressed filesystem event journals, local Time Machine snapshots, and unallocated Apple File System (`APFS`) Copy-on-Write blocks.

`obliterate-macos` removes both the consequential target data and every residual trace it leaves across the operating system—without damaging surrounding user files:

- **Comprehensive Host Erasure (`P0`..`P6` — `live-surgical`)**: Eliminates target files and their metadata traces across 30+ macOS indexes, caches, logs, snapshots, virtual memory swap files, and unallocated APFS disk blocks **while keeping your macOS installation and unrelated files intact**.
- **Surgical Sub-File Ablation (`--ablation-pack`)**: Excises specific sensitive entries from shared SQLite databases, binary `.plist` preferences, structured logs, and local IPC buffers while preserving co-resident user or multi-tenant records byte-for-byte (`Precision = 1.000`, `Recall = 1.000`, `Accuracy = 1.000`).
- **Hardware Cryptographic Erasure (`P7` — `crypto-obliterate`)**: Optionally destroys `FileVault` / `Secure Enclave` encryption keys when decommissioning hardware or defending against physical SSD chip-off laboratories—or **physically compiles `P7` out of the binary (`make build-no-p7` / `EXCLUDE_P7=1`)** when preserving the host disk is mandatory.
- **Provably Comprehensive Execution**: Every cleanup phase, ordering dependency, background-daemon race condition, and key-destruction step is mechanically verified using **Lean 4**, **Z3 SMT-LIB2**, **concurrent `CTL`/`LTL` model checking**, and an **adversarial raw-byte forensic scanner**.

---

## Example Obliteration & Ablation Targets

Because `obliterate-macos` operates on underlying macOS storage, indexing, and database layers, it applies to any consequential file or record spill on a Mac:

- **Credentials & Cryptographic Material**: SSH/PGP/TLS private keys, API tokens, `.env` secrets, cloud credentials, hardware/software keystores, and cryptocurrency private keys or recovery phrases.
- **Confidential Legal, Financial & Corporate Records**: Privileged legal filings, M&A documents, board materials, unreleased financials, and proprietary source code or engineering designs.
- **Regulated & Personal Data Spills (`PII` / `PHI`)**: Customer exports, medical records, or HR spreadsheets accidentally downloaded, previewed in Finder, or indexed on an analyst or developer workstation.
- **Investigative, Journalistic & Research Material**: Consequential source documents, interview transcripts, archives, and local staging files on shared or travel machines.
- **Application & Database Spill Remediation**: Surgically excising accidental data spills or specific records from shared SQLite histories, binary `.plist` preferences, structured logs, or transfer clients via drop-in `elective_packs/`.

---

## Alpha Status & Tolerated Application Dysfunction

`obliterate-macos` is currently **Alpha** (`0.1.0-alpha.1`) software and should be operated with clear awareness of its blast-radius tradeoffs:

- **Potential Application Dysfunction & Reinstall Requirement**: Aggressive host-wide and client-level ablation sweeps purge shared application logs, caches, preferences, saved window states, and local runtime metadata—and sub-file surgical excision across complex third-party desktop apps carries inherent Alpha edge-case risks. Desktop services and background applications such as **Keybase** or desktop transfer and sync clients may fail startup health checks, lose local session state, or require re-authentication or reinstallation after an aggressive sweep.
- **Why This Tradeoff Is Tolerable**: When consequential data has spilled onto a macOS workstation, the uncompromising baseline alternatives for high-assurance remediation are whole-volume `FileVault` cryptographic erasure (`Erase All Content and Settings` / DFU wipe of the entire operating system and all user data) or physical destruction of the storage media/device. Having to repair or reinstall user-space applications like Keybase or a transfer/sync client is a modest, recoverable inconvenience compared to losing the entire workstation installation or hardware.
- **Recommended Precaution**: Always preview planned actions in default `--dry-run` mode first, use `--exclude-p7` (`make build-no-p7` / `obliterate-lean-no-p7`) whenever preserving the host OS and `FileVault` keys is mandatory, and prefer targeted `--target-path-fd` / `--prompt-stdin` surgical mode over broad client sweeps when neighboring app state must stay intact.

> [!CAUTION]
> **Whole-Disk Destruction Warning (`P7_CryptographicKeyDestruction`) & `EXCLUDE_P7=1` Safety Profile**
> - **Does `P7` destroy the entire hard disk of the machine? YES on the boot/Data volume (`/System/Volumes/Data`).** Executing `P7` via Apple Silicon / T2 **Erase All Content and Settings (EACAS)** effaces the Secure Enclave Media Key wrapping the **entire `Macintosh HD - Data` volume**—permanently rendering **all user files, applications, accounts, and settings on the machine unrecoverable**. Executing **DFU IPSW Restore** wipes and repartitions the **entire internal SSD**. *Only* when sensitive data was strictly confined from creation inside a separate, secondary encrypted APFS volume does `diskutil apfs deleteVolume <secondaryVol>` destroy solely that secondary volume.
> - **Compile-Time `P7` Exclusion (`obliterate-lean-no-p7` & `make build-no-p7` / `EXCLUDE_P7=1`)**: A standard `make lean` / `make verify` produces **both** `lean/.lake/build/bin/obliterate-lean` (full `P0..P7`) and `lean/.lake/build/bin/obliterate-lean-no-p7` (`P0..P6` only, `P7` physically absent from compiled control flow)—and `make build-no-p7` (`lake --dir lean -R -K excludeP7=true build`) compiles `obliterate-lean` itself without `P7`, hard-rejecting `--tier crypto-obliterate` (`exit 64`) and checking `verifiedNoP7ControlFlow_preserves_disk_and_keys`. Passing `--exclude-p7` at runtime works cleanly against either binary (`--verify-lean lean/.lake/build/bin/obliterate-lean` or `obliterate-lean-no-p7`).

---

## Why Naive Deletion & Blunt Wipes Both Fail on macOS

1. **APFS Copy-on-Write (`omap`) & Snapshot Pinning**: APFS never overwrites file extents in place. Overwriting a file (`shred`, `srm`, `dd conv=notrunc`) allocates *new* physical blocks under a new transaction ID (`xid`) while stranding the **original plaintext extents** in unallocated container space (`spaceman`), `nx_superblock_t` checkpoint rings, and read-only local snapshots (`com.apple.TimeMachine.*.local`).
2. **NVMe Flash Translation Layer (FTL) & Over-Provisioning**: Apple Silicon and T2 SSD controllers remap Logical Block Addresses out-of-place across 7%–28% over-provisioned physical NAND reserve blocks. Host-level zero writes cannot deterministically overwrite retired/unmapped physical NAND pages—requiring hardware cryptographic key destruction (`P7`) when defending against physical NAND chip-off laboratories.
3. **Sub-File Remanence vs. Blunt Collateral Loss**:
   - **Naive Record Deletion Fails Forensics (`FN > 0`)**: SQL `DELETE` without `PRAGMA secure_delete = ON` + `wal_checkpoint(TRUNCATE)` + `VACUUM` leaves deleted content inside 4 KiB SQLite page slack, freelist pages, and `-wal` frames; uncompacted `bplist00` updates and rotated `.gz` logs retain orphaned strings.
   - **Blunt File Deletion Destroys Co-Resident State (`FP > 0`)**: Deleting entire shared SQLite databases, preference plists, or audit logs destroys benign co-resident user or tenant data (`blunt_wipe_violates_ablation_precision`).
4. **Asynchronous OS & IPC Metadata Fan-Out (30+ Vectors)**: Within milliseconds of file creation or preview, `fseventsd` writes gzipped path journals to `.fseventsd/`; Spotlight (`mds`) indexes document text into `.Spotlight-V100`; and **QuickLook (`QuickLookSatellite`) renders persistent pixel thumbnails of document contents inside `thumbnails.data`**. Unquiesced deletion triggers Time-of-Check-to-Time-of-Use (TOCTOU) re-tainting as live background daemons flush cached state back to disk.

---

## Canonical 8-Phase Sanitization Protocol (`P0`..`P7`)

Every execution script (`scripts/obliterate.zsh --verify-lean`), surgical ablation pack (`elective_packs/<public|private>/<name>/`), and proof module follows the same 8-phase topological DAG (`P0`..`P6` in `EXCLUDE_P7=1` builds; `P0`..`P7` in full builds):

```mermaid
flowchart TD
    P0["P0_QuiesceAndIsolate: Lock shell, clear pasteboard, cut network, quiesce client/IPC & QuickLook FDs, disable mds"]
    P1["P1_PurgeClientArtifacts: Unlink target/staging files & run surgical ablation_p1_purge (bplist00 & log compaction)"]
    P2["P2_SanitizeSQLiteStores: QuarantineEventsV2, knowledgeC.db, QuickLook index.sqlite + ablation_p2_sqlite (VACUUM)"]
    P3["P3_PurgeOSIndexesAndCaches: Erase .Spotlight-V100, QuickLook thumbnails.data, .DS_Store, .sfl3, Biome, Autosave, Trash"]
    P4["P4_PurgeSystemLogsAndFSEvents: Erase Unified Logs (tracev3), DiagnosticReports & gzipped .fseventsd journals"]
    P5["P5_DeleteAPFSSnapshots: Delete all APFS local snapshots & wait for kernel snapshot extent reaper"]
    P6["P6_ReclaimSwapAndFreeSpace: Purge sleepimage/swap, zero/reclaim unallocated APFS CoW extents & roll nx_superblock ring"]
    P7["P7_CryptographicKeyDestruction [Excluded when EXCLUDE_P7=1]: Destroy VEK / SEP Media Key (EACAS / DFU) + Cold Off"]

    P0 --> P1
    P1 --> P2
    P1 --> P3
    P2 --> P3
    P1 --> P4
    P2 --> P4
    P3 --> P4
    P1 --> P5
    P2 --> P5
    P3 --> P5
    P4 --> P5
    P5 --> P6
    P6 -->|"Tier 1 / EXCLUDE_P7=1 Terminal State: Host OS, VEK & Benign State Intact"| P7
    P7 -->|"Tier 2 Complete (Whole-Disk Wipe on Boot Volume): Defeats NAND Chip-Off Lab"| Done["Zero Physical NAND Remanence"]
```

### Apple Silicon / T2 Cryptographic Key Hierarchy & `P7` Cut-Set

```mermaid
flowchart LR
    Cred["User Passphrase / Recovery Key"] --> KEK["Key Encryption Key (KEK)"]
    UID["SEP Silicon UID"] --> KEK
    MediaKey["SEP Media Key (Effaceable Storage)"] -->|"Cut-Set A: EACAS / DFU (Wipes Entire Data Volume)"| KEK
    KEK --> WrappedVEK["APFS Keybag Wrapped VEK"]
    WrappedVEK -->|"Cut-Set B: deleteVolume (Secondary Volume Only)"| VEK["Unwrapped Volume Encryption Key (VEK)"]
    VEK --> ExtentKeys["Per-Extent / Per-File XTS-AES-128 Keys"]
    ExtentKeys --> Container["Active & Unallocated APFS Extents"]
    ExtentKeys --> NAND["SSD Over-Provisioned & Wear-Leveled NAND Pages"]
```

---

## How Guarantees Are Proven (6 Verification Pillars)

| Pillar | Directory / Tool | Functional & Mathematical Guarantee |
| :--- | :--- | :--- |
| **1. Lean 4 Deductive Kernel** | [`lean/`](lean/) | Machine-checked `SysState` semantics, negative counterexamples (`NegativeTheorems.lean`), positive container/NAND non-recoverability, `surgical_ablation_sound_and_precise`, and `verifiedNoP7ControlFlow_preserves_disk_and_keys` (`Soundness.lean`, **zero `sorry` / zero `admit`**). |
| **2. Z3 SMT-LIB2 Proofs** | [`proofs/`](proofs/) (`z3_verify.py`) | Non-vacuous `sat` -> `unsat` proofs across 36+ host/NAND vectors, dual `unsat` surgical precision (`ablation_precision.smt2`: zero target survival + zero benign collateral loss), `QF_LIA` schedule orderings, SEP/VEK min-cut, and `--exclude-p7` key-preservation proofs. |
| **3. Concurrent `CTL`/`LTL` Checker** | [`proofs/ltl_model_checker.py`](proofs/ltl_model_checker.py) | Explicit-state BFS/SCC model checker over asynchronous client/service daemons, `mds`, `QuickLookSatellite`, `fseventsd`, `logd`, `backupd_snapshot`, and `apfs_reaper`—proving TOCTOU race freedom and `AG (vek_intact & sep_media_key_intact & benign_state_preserved)` under `--exclude-p7`. |
| **4. Adversarial Forensic Carver** | [`auditor/`](auditor/), [`scripts/`](scripts/), [`tests/`](tests/) | Raw binary carver (`forensic_audit.py`) inspecting SQLite 4 KiB pages/freelists/WALs, gzipped `.fseventsd`, `bplist00` string tables, structured logs, QuickLook caches, snapshots, and CoW pools; zero-`argv` sub-file helpers (`obliterate_ablate_bplist`, `obliterate_ablate_structured_log`, `obliterate_sanitize_sqlite_db`). |
| **5. Public Vault-IPC Ablation Pack** | [`elective_packs/public/vault_ipc_ablation/`](elective_packs/public/vault_ipc_ablation/) | Multi-Tenant Local Vault & IPC Staging benchmark proving **Scope** (8 surfaces), **Depth** (sub-file SQLite/bplist00/JSONL/gzip/CoW excision), **Precision**, and **Accuracy** (`TP=100%, FP=0%, TN=100%, FN=0%`). |
| **6. Compile-Time `EXCLUDE_P7=1` Gate** | `make build-no-p7` / `make verify-no-p7` | Physically omits `P7` from compiled Lean dispatch and manifests, rejects `--tier crypto-obliterate` (`exit 64`), and verifies `.apfs_keybag` and `.sep_effaceable_storage` remain untouched. |

---

## Repository Structure

```text
obliterate-macos/
├── Makefile                        # Build & verification targets (verify, build-no-p7, verify-no-p7, verify-ablation)
├── README.md                       # Overview, example targets, blast-radius controls & quickstart
├── .gitignore                      # Excludes elective_packs/private/, .lake/, caches & temp files
├── .github/                        # macOS CI workflow (verify.yml), SECURITY.md, CONTRIBUTING.md & templates
├── lean/                           # Lean 4 deductive engine & compile-time profile manifest compiler
│   ├── lakefile.lean               # Lake build config supporting -R -K excludeP7=true
│   └── Obliterate/                 # Model, Semantics, NegativeTheorems, Soundness & Manifest modules
├── proofs/                         # Z3 SMT-LIB2 theories & concurrent daemon CTL/LTL model checker
│   ├── z3_verify.py                # Z3 runner, ablations, --ablation-pack & --exclude-p7 verifier
│   ├── ltl_model_checker.py        # Explicit-state daemon interleaving & key-preservation checker
│   └── smt/                        # Container, physical NAND, schedule, min-cut & precision theories
├── scripts/                        # OpSec-hardened zsh inspection, sub-file ablation helpers & executor
│   ├── preflight_check.zsh         # Non-destructive FileVault, snapshot, CloudDocs & pack audit
│   ├── obliterate.zsh              # Safe-by-default (--dry-run) executor with --verify-lean & --exclude-p7
│   ├── sanitize_helpers.py         # Zero-argv SQLite, bplist00 AST & structured log/gzip surgical helpers
│   └── verify_lean_manifest.py     # Lean 8-phase (full) & 7-phase (excludeP7) manifest validator
├── auditor/                        # Adversarial raw binary forensic carver (forensic_audit.py)
├── tests/                          # End-to-end sandbox simulations (full, surgical ablation & no-P7)
├── docs/                           # Technical documentation (THREAT_MODEL, FORMAL_PROOFS, ABLATION_SDK, RUNBOOK)
└── elective_packs/
    ├── public/vault_ipc_ablation/  # [tracked on main] Multi-Tenant Vault & IPC Surgical Ablation Pack
    └── private/                    # [git-ignored] Isolated environment/operation-specific packs
```

---

## Quickstart: Build & Run Verification

Prerequisites on macOS: Lean 4 (`elan` / `lake`), Z3 (`/opt/homebrew/bin/z3`), Python 3, `sqlite3`, and `zsh`.

```zsh
# Run all 6 verification stages (Full P0..P7 + Z3 + LTL + Sandbox + vault_ipc_ablation + EXCLUDE_P7=1 profile)
make verify

# Compile a host-disk-safe binary that physically excludes P7_CryptographicKeyDestruction (P0..P6 only)
make build-no-p7

# Verify only the EXCLUDE_P7=1 compile-time profile end-to-end
make verify-no-p7

# Verify any public or private surgical ablation pack
make verify-ablation PACK=elective_packs/public/vault_ipc_ablation
make verify-ablation PACK=elective_packs/private/<pack-name>
```

---

## Safe Operational Workflow

> [!WARNING]
> **Strict OpSec Invariant**: Never pass sensitive content, secrets, or private filenames as command-line `argv` arguments (`ps`, `eslogger`, Unified Logs, and `~/.zsh_history` capture `argv`). `scripts/obliterate.zsh` defaults safely to `--dry-run`, rejects secret CLI flags (`exit 64`), and reads target path/token indicators exclusively via unlogged file descriptors (`--target-path-fd`) or NUL-delimited `stdin`.

1. **Isolate & Lock Shell**: Disconnect network interfaces immediately if isolating an active spill; run `unset HISTFILE; ulimit -c 0`.
2. **Choose Build Profile**: Standard `make verify` / `make lean` builds both `lean/.lake/build/bin/obliterate-lean` and the physically `P7`-free `lean/.lake/build/bin/obliterate-lean-no-p7` (or run `make build-no-p7` to compile `obliterate-lean` itself without `P7`). Pass `--exclude-p7` to `scripts/obliterate.zsh` whenever preserving the host macOS disk and FileVault keys is required.
3. **Preflight Audit**: Run `zsh scripts/preflight_check.zsh` (adding `--ablation-pack <dir>` if applicable) to inspect FileVault status, local snapshots, external Time Machine targets, iCloud `CloudDocs` exposure, and open daemon file descriptors.
4. **Preview First (`DRY-RUN` Is Always the Default)**:
   > **Note**: `scripts/obliterate.zsh` defaults to safe preview mode—**simply omitting `--dry-run` will still preview without modifying any files or databases**. `TARGET_PATH` accepts `~/...` paths, quoted paths, or Finder drag-and-drop (`\ `-escaped) paths.
   ```zsh
   printf "Target path: " && read -rs TARGET_PATH && printf "\n"
   zsh scripts/obliterate.zsh \
     --tier live-surgical \
     --exclude-p7 \
     --verify-lean lean/.lake/build/bin/obliterate-lean \
     --ablation-pack elective_packs/public/vault_ipc_ablation \
     --target-path-fd 3 3<<<"${TARGET_PATH}"
   ```
5. **Live Execution (`--execute --confirm-host-obliterate OBLITERATE-LIVE-HOST`) & Audit**:
   To actually perform removal on your Mac, pass `--execute --confirm-host-obliterate OBLITERATE-LIVE-HOST` and prefix with `sudo` (which automatically resolves your `SUDO_USER` home directory for `~/Library` cleanup while unlocking root-only Spotlight, Unified Log, `.fseventsd`, APFS snapshot, and swap/free-space phases; add `--skip-freespace-erase` for a fast metadata/file pass without full container free-space zero-fill):
   ```zsh
   sudo zsh scripts/obliterate.zsh \
     --execute \
     --confirm-host-obliterate OBLITERATE-LIVE-HOST \
     --tier live-surgical \
     --exclude-p7 \
     --verify-lean lean/.lake/build/bin/obliterate-lean \
     --ablation-pack elective_packs/public/vault_ipc_ablation \
     --target-path-fd 3 3<<<"${TARGET_PATH}"
   unset TARGET_PATH
   ```
   After execution, verify zero residual findings with `python3 auditor/forensic_audit.py`. (Only omit `--exclude-p7` and run full `P0..P7` `EACAS` / `DFU` + cold shutdown when intentionally wiping the entire machine.)

### Out-of-Host Boundary Summary
Host sanitization guarantees **non-recoverability from the macOS machine**. It cannot retroactively erase copies transmitted outside the machine *before* `P0` network cutoff—such as external network/peer observations, pre-cutoff iCloud Drive (`CloudDocs`) uploads, or external Time Machine backup drives. Whenever sensitive credentials or keys may have crossed an untrusted network boundary prior to isolation, **rotate or revoke the exposed credentials immediately**.

---

## Documentation

- [**macOS Forensic Remanence & Threat Model (`docs/THREAT_MODEL.md`)**](docs/THREAT_MODEL.md)
- [**Operational Runbook & Blast-Radius Controls (`docs/RUNBOOK.md`)**](docs/RUNBOOK.md)
- [**Surgical Forensic Ablation SDK (`docs/ABLATION_SDK.md`)**](docs/ABLATION_SDK.md)
- [**Verification Architecture & Proofs (`docs/FORMAL_PROOFS.md`)**](docs/FORMAL_PROOFS.md)
