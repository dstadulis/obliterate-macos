# Shared Workspace, Database & IPC Surgical Ablation Pack (`vault_ipc_ablation`)

**Path**: `elective_packs/public/vault_ipc_ablation/` (tracked on `main`)  
**Reference Scenario**: Shared Local Agent, Database, Preferences & Audit-Log Pipeline (`com.acme.vault-agent`)

`vault_ipc_ablation` is the public reference pack showing how `obliterate-macos` removes **consequential sensitive data** from a macOS workstation **without wiping the surrounding application or other users' records**.

On a real machine, consequential material—whether an API token, SSH/TLS credential, confidential document excerpt, customer export, or recovery key—rarely lives in a standalone file that you can simply drag to the Trash. Local apps and background services copy traces into **shared SQLite databases, binary `.plist` preference files, compressed audit logs, and local IPC buffers** that also hold day-to-day data you need to keep.

- **Naive `rm` leaves hidden copies behind**: Deleting only the staged file leaves recoverable records inside SQLite Write-Ahead Logs (`-wal`) and freelist pages, binary `.plist` string tables, rotated `.gz` logs, and APFS Copy-on-Write blocks.
- **Blunt `rm -rf` breaks everything else**: Deleting the entire application folder or database wipes out legitimate profiles, settings, and neighboring tenant/project records.
- **Surgical ablation removes only what you target**: This pack reaches *inside* shared databases, `.plist` files, and compressed logs to strip every trace of the target session (`Recall = 1.000`, `0` surviving bytes) while keeping every surrounding benign record intact (`Precision = 1.000`, `0` collateral loss).

> [!CAUTION]
> **Whole-Disk Key Destruction (`P7`) vs. Keeping Your Mac Intact (`EXCLUDE_P7=1`)**
> - **Tier 2 (`crypto-obliterate`, includes `P7_CryptographicKeyDestruction`)**: Running `P7` on your primary boot/Data volume via **Erase All Content and Settings (EACAS)** destroys the hardware-bound encryption keys for the **entire `Macintosh HD - Data` volume** (permanently erasing *all* files, apps, and accounts on the Mac), and **DFU Restore** wipes the **entire internal SSD**. Only when sensitive files were strictly confined from creation inside a separate secondary encrypted APFS volume does `diskutil apfs deleteVolume <secondaryVol>` erase just that volume.
> - **Host-Safe Mode (`EXCLUDE_P7=1` / `live-surgical`, `P0`–`P6`)**: When you want to erase target data while keeping your Mac, FileVault keys, and surrounding files completely intact, build with **`make build-no-p7` (`EXCLUDE_P7=1`)**. That compile-time flag physically removes `P7` from the compiled binary's control flow and runs only `P0`–`P6`.

---

## 1. What This Pack Cleans (and What It Preserves)

| Pillar | What Happens on Disk | Measured Result |
| :--- | :--- | :--- |
| **Scope** | Coordinates cleanup across **8 locations**: running `vault-agentd` process, local UNIX IPC sockets, staged `.keybundle` files, `.xattr` metadata sidecars, binary `.plist` preferences, active `.jsonl` + rotated `.jsonl.gz` logs, shared SQLite tables, and APFS snapshots/free space. | `8 / 8` locations cleaned |
| **Depth** | Rebuilds internal file structures instead of just unlinking files: prunes matching `.plist` keys and rewrites a clean binary string table; filters `.jsonl` and `.jsonl.gz` streams; deletes matching SQLite rows with `secure_delete = ON`, `wal_checkpoint(TRUNCATE)`, and `VACUUM` (`freelist_count = 0`). | `0` leftover slack, WAL, or freelist bytes |
| **Precision** | Neighboring production records (`vault-sess-benign-prod-0001`) stored inside the **exact same** SQLite tables, `.plist` file, `.jsonl`/`.gz` logs, and `staging/` folder remain untouched and bit-verified. | `FP = 0`, `Precision = 1.000` |
| **Accuracy** | Verified by an independent raw-byte forensic carver and confusion-matrix check across both target and benign records. | `Recall = 1.000`, `Accuracy = 1.000` |

---

## 2. Files in This Pack

Each operational script is paired with automated tests and mathematical proofs (Lean 4, Z3 SMT, and temporal model checking) verifying that no hidden traces survive and no benign records are lost:

| File | Role |
| :--- | :--- |
| [`ablation.zsh`](ablation.zsh) & [`vault_ipc_helpers.py`](vault_ipc_helpers.py) | Shell hooks (`P0`, `P1`, `P2`) and target-session resolver. Pipes target tokens strictly over `stdin` (never exposing sensitive strings on command-line `argv`) and invokes `obliterate_ablate_bplist`, `obliterate_ablate_structured_log`, and `obliterate_sanitize_sqlite_db`. |
| [`manifest.json`](manifest.json) | Pack manifest declaring metadata, target locations, and upstream phase hooks (`P0`, `P1`, `P2`). |
| [`audit_plugin.py`](audit_plugin.py) | Red-team binary carver inspecting raw `.plist` string tables, raw SQLite pages/freelists/WALs, `.jsonl.gz` streams, and APFS CoW blocks, plus confusion-matrix scoring (`TP`, `FP`, `TN`, `FN`). |
| [`test_vault_ipc_ablation.py`](test_vault_ipc_ablation.py) | 6-stage sandbox test comparing naive `rm` (`Recall = 0.000`), blunt `rm -rf` (`FP = 6` collateral loss), shallow SQL `DELETE` without `VACUUM`, full surgical ablation (`TP = 8, FP = 0, TN = 6, FN = 0`), and `EXCLUDE_P7` host-key preservation. |
| [`lean/VaultIpcAblation.lean`](lean/VaultIpcAblation.lean) | Lean 4 proof (`0` unproven obligations, `0` custom `axiom`) proving both comprehensive target removal and preservation of co-resident benign data (`vault_ipc_ablation_sound_and_precise` & `vault_ipc_no_p7_preserves_disk_and_keys`). |
| [`proofs/vault_ipc_ablation.smt2`](proofs/vault_ipc_ablation.smt2) | Z3 SMT-LIB2 proof (`13` obligations) checking target non-recoverability (`unsat`), zero collateral loss (`unsat`), `EXCLUDE_P7` key safety (`unsat`), and leave-one-out counterexamples (`sat`). |
| [`proofs/ltl_module.json`](proofs/ltl_module.json) | Concurrent daemon specification checked by `proofs/ltl_model_checker.py` to rule out background write-back races during cleanup. |

---

## 3. Running & Verifying

```zsh
# Inspect workspace surface without modifying any files (redacts sensitive filenames):
zsh scripts/preflight_check.zsh --ablation-pack elective_packs/public/vault_ipc_ablation

# Preview surgical cleanup in safe dry-run mode (host-preserving P0..P6 profile):
zsh scripts/obliterate.zsh --ablation-pack elective_packs/public/vault_ipc_ablation --exclude-p7 --dry-run

# Run standalone pack verification or the full repository suite:
make verify-ablation PACK=elective_packs/public/vault_ipc_ablation
make verify
```
