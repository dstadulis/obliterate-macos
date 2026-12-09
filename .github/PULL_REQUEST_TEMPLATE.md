## Summary

<!-- Describe what macOS data-erasure behavior, shared-file surgical ablation helpers, or proof checks this change adds or updates in clear, general terms. -->

## Scope, Depth & Precision Impact

- **Storage / IPC Surfaces Covered**:
- **Sub-File Excision Depth (`SQLite` / `bplist00` / `Log` / `CoW`)**:
- **Co-Resident Benign State Preserved (`FP = 0`)**:
- **`P7` Blast-Radius / `EXCLUDE_P7=1` Impact**:

## Verification Checklist

- [ ] `make verify` passes cleanly (`lean`, `smt`, `ltl`, `test`, `vault_ipc_ablation`, and `verify-no-p7`)
- [ ] `make build-no-p7` compiles cleanly with `P7_CryptographicKeyDestruction` absent from `--emit-json` and `--emit-commands`
- [ ] Zero `sorry`, zero `admit`, zero `unsafe`, and zero custom `axiom` declarations across all `.lean` files
- [ ] Every Z3 `.smt2` refutation query (`unsat`) is preceded by an in-scope `sat` consistency check (non-vacuous)
- [ ] Confusion-matrix assertions confirm `FP = 0` and `FN = 0` (`Precision = 1.000`, `Recall = 1.000`) in `--sandbox-root` tests
- [ ] Zero sensitive tokens or paths accepted on CLI `argv` or exported in child `envp`
- [ ] `elective_packs/private/` remains untracked and zero restricted strings appear in the diff
