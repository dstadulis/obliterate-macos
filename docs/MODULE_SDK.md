# Elective Module SDK (Alias for Surgical Forensic Ablation SDK)

`obliterate-macos` supports plug-in packs for removing sensitive application records and traces without harming surrounding user data. The original Elective Module interface (`ElectiveModule` / `--module <pack_dir>` / `make verify-module MODULE=<pack_dir>`) has been generalized into the **Surgical Forensic Ablation SDK** (`AblationPack` / `--ablation-pack <pack_dir>` / `make verify-ablation PACK=<pack_dir>`), with full backwards compatibility for all `module_*` hooks, `module.zsh` plugins, and `--module` flags.

See [**`docs/ABLATION_SDK.md`**](ABLATION_SDK.md) for the complete specification covering:
- Public (`elective_packs/public/`) vs. Private (`elective_packs/private/`) pack architecture
- Scope, Depth, Precision (`FP = 0`), and Accuracy (`FN = 0`) formal contracts
- Lean 4 `ValidAblationPack` & `surgical_ablation_sound_and_precise` proofs
- Z3 SMT-LIB2 dual `unsat` remanence & benign-preservation obligations
- Sub-file surgical helpers (`obliterate_sanitize_sqlite_db`, `obliterate_ablate_bplist`, `obliterate_ablate_structured_log`)
- Reference public pack: `elective_packs/public/vault_ipc_ablation/`
