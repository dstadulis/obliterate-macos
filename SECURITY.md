# Security & Operational Blast-Radius Policy

## Scope of Security Guarantees

`obliterate-macos` is a general-purpose tool for ablating and permanently erasing consequential sensitive data on macOS—removing target files alongside residual traces across apps, shared databases, caches, logs, snapshots, and disk storage without damaging surrounding user data. Security-relevant issues include:

1. **Forensic Remanence Bypass (`FN > 0`)**: Any host-resident macOS, APFS, SQLite (`-wal` / freelist / cell slack), `bplist00`, QuickLook, Spotlight, `.fseventsd`, Unified Log, snapshot, or swap vector where consequential target bytes remain recoverable within the claimed adversary tier (`Tier 1: live-surgical` or `Tier 2: crypto-obliterate`) after protocol completion.
2. **Surgical Precision Collateral Loss (`FP > 0`)**: Any bug in sub-file surgical helpers (`obliterate_sanitize_sqlite_db`, `obliterate_ablate_bplist`, `obliterate_ablate_structured_log`) that corrupts co-resident benign records or fails to preserve original file `uid:gid` ownership and permissions under `sudo`.
3. **Process / Shell OpSec Leakage**: Any execution path in `scripts/`, `auditor/`, or `lean/` that accepts sensitive tokens via CLI `argv`, exports secrets in child process `envp`, writes unredacted filenames to stdout by default, or fails to disable shell history and core dumps.
4. **Compile-Time `EXCLUDE_P7=1` Escape**: Any path under `EXCLUDE_P7=1` (`make build-no-p7` / `obliterate-lean-no-p7`) where `P7_CryptographicKeyDestruction` remains reachable or `FileVault` VEK / `Secure Enclave` Media Keys can be altered.
5. **Soundness Bugs in Verification Artifacts**: Vacuous `unsat` axioms in `proofs/smt/*.smt2`, missing daemon interleaving transitions in `proofs/ltl_model_checker.py`, or unfaithful semantics in `lean/Obliterate/*.lean`.

---

## Alpha Status & Tolerated Application Dysfunction

`obliterate-macos` is currently **Alpha** (`0.1.0-alpha.1`) software. Aggressive host-wide and client-level ablation sweeps—removing shared application caches, logs, saved window states, preferences, or runtime metadata—can cause collateral application dysfunction. In particular, desktop services and applications such as **Keybase** or desktop transfer and sync clients may fail startup checks, lose local session state, or require reinstallation after a sweep.

This operational risk is explicitly tolerated during Alpha because the alternative high-assurance remedies for consequential data spills on macOS are uncompromising whole-volume `FileVault` cryptographic erasure (`Erase All Content and Settings` / DFU wipe of the entire OS and user account) or physical destruction of the hardware. Reinstalling affected user-space applications is a recoverable inconvenience compared to losing the entire host installation or device.

---

## Reporting a Vulnerability

Please report forensic remanence gaps, OpSec leaks, or proof soundness issues privately using **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> Report a vulnerability`) rather than opening a public issue if the report exposes an unmitigated forensic leak vector.

Include:
- macOS version, hardware architecture (Apple Silicon M-series or Intel T2), and APFS encryption configuration.
- Affected phase (`P0_QuiesceAndIsolate` .. `P7_CryptographicKeyDestruction`) or surgical helper.
- Minimal reproduction inside an isolated `--sandbox-root` directory (using synthetic test vectors only—never include real keys or private operational data).

---

## Whole-Disk Blast-Radius Policy (`P7` vs. `EXCLUDE_P7=1`)

> [!CAUTION]
> **`P7_CryptographicKeyDestruction` Whole-Disk Blast Radius**
> - Executing `P7` via Apple Silicon / T2 **Erase All Content and Settings (EACAS)** effaces the Secure Enclave Media Key wrapping the **entire `Macintosh HD - Data` volume**, permanently rendering **100% of user files, applications, accounts, and settings on the host machine unrecoverable**.
> - Executing **DFU IPSW Restore** wipes and repartitions the **entire internal NVMe SSD**.
> - `diskutil apfs deleteVolume <secondaryVol>` restricts cryptographic erasure to a single volume **only** when the consequential data was strictly confined from creation inside a dedicated, secondary encrypted APFS volume.

Operators who require a structural guarantee that host `FileVault` keys and unrelated disk contents cannot be destroyed must use `lean/.lake/build/bin/obliterate-lean-no-p7` or compile with `make build-no-p7` (`lake --dir lean -R -K excludeP7=true build`) and pass `--exclude-p7` to `scripts/obliterate.zsh`.
