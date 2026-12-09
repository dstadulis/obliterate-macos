# Contributing Guide

`obliterate-macos` helps users ablate and permanently erase consequential sensitive data on macOS—cleaning up target files and their traces across apps, shared databases, caches, logs, snapshots, and disk storage without harming surrounding user data. Contributions to core macOS cleanup primitives, sub-file surgical ablation helpers, proof models, and public ablation packs are welcome.

---

## 1. Public vs. Private Surgical Ablation Packs

`elective_packs/` is partitioned into two strict namespaces:

- **`elective_packs/public/<pack_name>/` (Tracked on `main`)**:
  Domain-general, upload-safe surgical ablation packs (such as `elective_packs/public/vault_ipc_ablation/`). Public packs must use exclusively synthetic test fixtures (e.g., standard BIP-39 test vector `"abandon abandon ... art"`) and contain zero organization-specific, personal, or restricted operational identifiers.
- **`elective_packs/private/<pack_name>/` (Gitignored & Never Committed to `main`)**:
  Environment-specific or restricted client remediation packs. Keep all private packs inside `elective_packs/private/` (which is ignored by `.gitignore` and blocked by `.git/hooks/pre-commit` and `pre-push`), using an isolated nested `.git` repository inside the private pack directory if version control is needed locally.

---

## 2. Authoring a Public Surgical Ablation Pack

Every pack under `elective_packs/public/<pack_name>/` must provide complete functional implementation and machine-checked proofs across all layers (see [`docs/ABLATION_SDK.md`](docs/ABLATION_SDK.md)):

1. **`manifest.json`**: Declares `name`, `version`, `schema_version`, and upstream phase hooks (`P0_QuiesceAndIsolate`, `P1_PurgeClientArtifacts`, `P2_SanitizeSQLiteStores` only).
2. **`ablation.zsh`**: Implements `ablation_preflight`, `ablation_p0_quiesce`, `ablation_p1_purge`, and `ablation_p2_sqlite` with `# SPDX-License-Identifier: MIT`. Must support `--dry-run`, `--sandbox-root`, and both full (`P0..P7`) and `EXCLUDE_P7=1` (`P0..P6`) profiles, using zero-`argv` helpers (`obliterate_sanitize_sqlite_db`, `obliterate_ablate_bplist`, `obliterate_ablate_structured_log`).
3. **`lean/<PackName>.lean`**: Instantiates `AblationPack` / `ValidAblationPack` and proves both target non-recoverability and benign state preservation (`surgical_ablation_sound_and_precise`) with zero unproven stubs and zero custom `axiom` declarations.
4. **`proofs/<pack_name>.smt2` & `proofs/ltl_module.json`**:
   - Every Z3 `.smt2` proof must pass an in-scope **`sat` base consistency gate** prior to asserting negated recovery or collateral-loss queries (`unsat`), preventing vacuous `unsat` cores.
   - Must prove dual `unsat` obligations: zero surviving target traces (`FN = 0`) and zero collateral loss of co-resident benign records (`FP = 0`), plus leave-one-out `sat` necessity checks.
5. **`audit_plugin.py` & `test_<pack_name>.py`**:
   - Raw binary carver inspecting sub-file structures (SQLite pages/WAL/freelists, `bplist00` string tables, compressed/plain logs, sidecars, IPC buffers).
   - Automated sandbox benchmark demonstrating naive `rm` fails (`FN > 0`), blunt wipe destroys benign neighbors (`FP > 0`), and surgical ablation achieves **`TP = 100%, FP = 0%, TN = 100%, FN = 0%`** (`Precision = 1.000, Recall = 1.000, Accuracy = 1.000`).
6. **`README.md`**: Lead with functional purpose in clear, human-readable prose (what storage/IPC surfaces are sanitized and what co-resident state is preserved), followed by proof obligations and boundary disclosures.

---

## 3. OpSec, SPDX & Shell Hygiene Rules

- **SPDX Headers**: Include `# SPDX-License-Identifier: MIT` at the top of all `.zsh`, `.sh`, `.py`, and `Makefile` files (and `; SPDX-License-Identifier: MIT` in `.smt2` files).
- **Zero CLI `argv` Secrets**: Never pass or accept sensitive paths, tokens, or phrases via CLI `argv` or child environment variables; pipe tokens strictly over NUL-delimited `stdin` or file descriptors.
- **Zsh Arithmetic Safety**: Never expand unsanitized strings inside `(( ... ))` arithmetic contexts (use `[[ "${ARR[(Ie)$val]}" == "0" ]]` string comparisons). Always invoke `zsh -n` on one file per invocation.

---

## 4. Pre-Submission Verification

All pull requests must pass the complete 6-pillar verification suite cleanly on macOS:

```zsh
make verify
make verify-ablation PACK=elective_packs/public/<pack_name>
make verify-ablation PACK=elective_packs/public/<pack_name> EXCLUDE_P7=1
```
