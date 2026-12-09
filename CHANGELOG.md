# Changelog

All notable changes to `obliterate-macos` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0-alpha.1] - 2026-12-08

### Added
- **8-Phase macOS Sanitization & Surgical Ablation Engine (`P0`..`P7`)**: Coordinated erasure of consequential sensitive files and residual metadata across Spotlight (`.Spotlight-V100`), QuickLook (`thumbnails.data` / `index.sqlite`), LaunchServices (`QuarantineEventsV2`), CoreDuet (`knowledgeC.db`), `Biome`, `.DS_Store`, `.sfl3`, Unified Logs (`tracev3`), `.fseventsd`, local APFS snapshots, VM swap/sleepimage, and unallocated APFS Copy-on-Write extents.
- **Compile-Time `EXCLUDE_P7=1` Host-Disk-Safe Profile (`make build-no-p7`)**: Dual Lean 4 executable targets (`obliterate-lean` and `obliterate-lean-no-p7`) physically excluding `P7_CryptographicKeyDestruction` from compiled control flow when preserving host `FileVault` and `Secure Enclave` keys is mandatory.
- **Sub-File Surgical Ablation Helpers & Public Reference Pack (`vault_ipc_ablation`)**: O(1)-AST-depth SQLite UDF row excision + `wal_checkpoint(TRUNCATE)` + `VACUUM`, `bplist00` AST key pruning + binary string-table rebuild, and `.jsonl` / `.log` / `.gz` compaction preserving co-resident benign records (`Precision = 1.000`, `Recall = 1.000`) as well as original file `uid:gid` ownership and permissions under `sudo`.
- **Multi-Pillar Formal & Empirical Verification (`make verify`)**: Lean 4 (`v4.36.0`) deductive proofs, Z3 SMT-LIB2 non-vacuous remanence/precision/min-cut proofs, explicit-state concurrent daemon `CTL`/`LTL` model checking, and an adversarial raw-byte forensic auditor (`auditor/forensic_audit.py`).

### Known Limitations (Alpha)
- Aggressive host-wide and client-level sweeps of shared runtime caches, preferences, saved states, and log stores can leave desktop services and applications (such as Keybase or desktop transfer and sync clients) in a degraded state requiring re-authentication or reinstallation.
