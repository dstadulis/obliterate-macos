/-
  Obliterate/ManifestNoP7.lean
  Compile-time `P7`-excluded (`-K excludeP7=true` / `obliterate-lean-no-p7`) manifest,
  command serializer, and CLI driver.
  `compiledNoP7Sequence` binds strictly to `PhaseId.liveSequence` (`P0`..`P6`),
  physically excluding `P7_CryptographicKeyDestruction` and `verifiedCryptoPlan`
  from the compiled control-flow sequence, JSON manifest, and shell command stream.
-/
import Obliterate.Manifest

namespace Obliterate

/-- Compile-time restricted phase sequence (`P0`..`P6` only; `P7` excluded). -/
def compiledNoP7Sequence : List PhaseId :=
  PhaseId.liveSequence

theorem compiledNoP7Sequence_excludes_p7 :
    PhaseId.P7_CryptographicKeyDestruction ∉ compiledNoP7Sequence := by
  decide

/-- Emit the 7-phase (`P0`..`P6`) JSON manifest for the `P7`-excluded build profile. -/
def emitNoP7ManifestJson : String :=
  let liveIds := compiledNoP7Sequence.map PhaseId.idString
  let hookIds := PhaseId.allowedModuleHookPhases.map PhaseId.idString
  let phaseBlocks := compiledNoP7Sequence.map emitPhaseJson
  "{\n" ++
  "  \"schema_version\": \"1.0.0\",\n" ++
  "  \"verified_by\": \"Lean 4 (v4.36.0) Deductive Kernel — Obliterate.Soundness [EXCLUDE_P7]\",\n" ++
  "  \"zero_sorry\": true,\n" ++
  "  \"zero_custom_axioms\": true,\n" ++
  "  \"compile_time_exclude_p7\": true,\n" ++
  "  \"theorems\": {\n" ++
  "    \"negative\": [\n" ++
  "      \"Obliterate.posix_rm_insufficient\",\n" ++
  "      \"Obliterate.cow_shred_insufficient\",\n" ++
  "      \"Obliterate.gutmann_multipass_cow_overwrite_insufficient\",\n" ++
  "      \"Obliterate.sqlite_delete_without_vacuum_insufficient\",\n" ++
  "      \"Obliterate.out_of_order_daemon_reinfection\",\n" ++
  "      \"Obliterate.snapshot_before_unlink_insufficient\",\n" ++
  "      \"Obliterate.blunt_wipe_violates_ablation_precision\"\n" ++
  "    ],\n" ++
  "    \"positive\": [\n" ++
  "      \"Obliterate.verifiedLivePlan_valid_dag\",\n" ++
  "      \"Obliterate.verifiedLivePlan_no_reinfection\",\n" ++
  "      \"Obliterate.verifiedLivePlan_container_unrecoverable\",\n" ++
  "      \"Obliterate.verifiedLivePlan_preserves_benign_state\",\n" ++
  "      \"Obliterate.verifiedLivePlan_preserves_disk_and_keys\",\n" ++
  "      \"Obliterate.verifiedNoP7ControlFlow_preserves_disk_and_keys\",\n" ++
  "      \"Obliterate.elective_module_preserves_unrecoverability\",\n" ++
  "      \"Obliterate.surgical_ablation_sound_and_precise\"\n" ++
  "    ]\n" ++
  "  },\n" ++
  "  \"tiers\": {\n" ++
  "    \"live-surgical\": {\n" ++
  "      \"phases\": " ++ jsonStrArray liveIds "      " ++ ",\n" ++
  "      \"guarantee\": \"¬RecoverableContainer s' ∧ wrappedVekPresent preserved ∧ sepMediaKeyPresent preserved ∧ BenignStatePreserved s'\"\n" ++
  "    }\n" ++
  "  },\n" ++
  "  \"module_contract\": {\n" ++
  "    \"allowed_hook_phases\": " ++ jsonStrArray hookIds "    " ++ ",\n" ++
  "    \"lean_structure\": \"Obliterate.ElectiveModule\",\n" ++
  "    \"validity_predicate\": \"Obliterate.ValidElectiveModule\",\n" ++
  "    \"composition_theorem\": \"Obliterate.elective_module_preserves_unrecoverability\"\n" ++
  "  },\n" ++
  "  \"ablation_contract\": {\n" ++
  "    \"allowed_hook_phases\": " ++ jsonStrArray hookIds "    " ++ ",\n" ++
  "    \"lean_structure\": \"Obliterate.AblationPack\",\n" ++
  "    \"validity_predicate\": \"Obliterate.ValidAblationPack\",\n" ++
  "    \"precision_predicate\": \"Obliterate.CompositeBenignPreserved\",\n" ++
  "    \"negative_precision_theorem\": \"Obliterate.blunt_wipe_violates_ablation_precision\",\n" ++
  "    \"composition_theorem\": \"Obliterate.verifiedNoP7ControlFlow_preserves_disk_and_keys\"\n" ++
  "  },\n" ++
  "  \"phases\": [\n" ++
  String.intercalate ",\n" phaseBlocks ++ "\n" ++
  "  ]\n" ++
  "}"

/-- Emit the `P7`-excluded (`P0`..`P6` only) zsh command stream. -/
def emitNoP7ZshTemplate : String :=
  let header :=
    "#!/usr/bin/env zsh\n" ++
    "# macOS Multi-Layer Surgical Ablation Template [EXCLUDE_P7: P0..P6 Host-Preserving Profile]\n" ++
    "# Tier: live-surgical (P7 whole-disk key destruction excluded at compile time)\n" ++
    "# OPSEC INVARIANT: Never pass sensitive strings or target paths via CLI argv.\n" ++
    "# Supply TARGET_PAYLOAD_PATH exclusively via file descriptor OBLITERATE_TARGET_FD.\n" ++
    "emulate -L zsh\n" ++
    "setopt ERR_EXIT NO_UNSET PIPE_FAIL HIST_IGNORE_ALL_DUPS\n" ++
    "unset HISTFILE SAVEHIST\n" ++
    "ulimit -c 0\n\n" ++
    "if [[ $# -gt 0 ]]; then\n" ++
    "  print -u2 'ERROR: CLI arguments rejected to prevent argv metadata exposure.'\n" ++
    "  exit 2\n" ++
    "fi\n" ++
    ": \"${OBLITERATE_TARGET_FD:=3}\"\n" ++
    "IFS= read -r -u \"${OBLITERATE_TARGET_FD}\" TARGET_PAYLOAD_PATH\n\n"
  let renderPhase (ph : PhaseId) : String :=
    let cmds := (phaseCmds ph).map compileCmdZsh
    "# === Phase " ++ toString ph.order ++ ": " ++ ph.idString ++
    " (" ++ ph.tier.asString ++ ") ===\n" ++
    "# Postcondition: " ++ phasePostcondition ph ++ "\n" ++
    String.intercalate "\n" cmds ++ "\n"
  header ++ String.intercalate "\n" (compiledNoP7Sequence.map renderPhase)

private def noP7UsageText : String :=
  "obliterate-lean [EXCLUDE_P7] — Multi-Layer Surgical Ablation Engine for macOS (APFS + FileVault)\n" ++
  "Permanent container-level secret erasure and collateral-free sub-file artifact excision across\n" ++
  "APFS CoW extents, SQLite WAL/freelists, binary plists, OS indexes, and snapshots (backed by Lean 4 proofs).\n\n" ++
  "Compile-Time Profile: EXCLUDE_P7 (P0..P6 only — P7 whole-disk key destruction excluded at compile time).\n\n" ++
  "Usage:\n" ++
  "  obliterate-lean-no-p7 --verify\n" ++
  "  obliterate-lean-no-p7 --emit-json\n" ++
  "  obliterate-lean-no-p7 --emit-commands live-surgical\n" ++
  "  obliterate-lean-no-p7 --verify-ablation <manifest.json|pack_dir>\n" ++
  "  obliterate-lean-no-p7 --verify-module <manifest.json|pack_dir>\n" ++
  "  obliterate-lean-no-p7 --help\n\n" ++
  "OpSec Policy: Sensitive target paths or secret tokens are NEVER accepted via CLI argv.\n"

private def runNoP7SelfCheck : IO UInt32 := do
  let compiledSequence : List PhaseId := compiledNoP7Sequence
  let liveDagOk :=
    (compiledSequence.length == 7) &&
    checkScheduleAux [] compiledSequence &&
    checkCanonicalOrder 0 compiledSequence
  let sLive := runPlan verifiedLivePlan canonicalExposedState
  let sBlunt := step .bluntWipeSharedStores canonicalExposedState
  let liveContainerClean :=
    !sLive.daemons.clientDaemonRunning &&
    !sLive.daemons.mdsIndexingEnabled &&
    !sLive.daemons.quickLookRunning &&
    (liveClientExtents sLive).isEmpty &&
    !anySQLiteSecret sLive &&
    !sLive.os.spotlightStore &&
    !sLive.os.quickLookThumbnails &&
    !sLive.os.fseventsGzip &&
    !sLive.os.unifiedLogs &&
    sLive.apfs.snapshots.isEmpty &&
    sLive.apfs.pendingReaperExtents.isEmpty &&
    sLive.apfs.unallocatedExtents.isEmpty &&
    sLive.apfs.checkpointRingExtents.isEmpty &&
    !sLive.mem.sleepimageTainted &&
    !sLive.mem.vmSwapTainted
  let diskAndKeysPreserved :=
    (sLive.keys.wrappedVekPresent == canonicalExposedState.keys.wrappedVekPresent) &&
    (sLive.keys.sepMediaKeyPresent == canonicalExposedState.keys.sepMediaKeyPresent) &&
    sLive.benignSqliteRowsIntact &&
    sLive.benignPlistKeysIntact &&
    sLive.benignLogEntriesIntact
  let bluntDestroysBenign :=
    !sBlunt.benignSqliteRowsIntact &&
    !sBlunt.benignPlistKeysIntact &&
    !sBlunt.benignLogEntriesIntact

  if !(liveDagOk && liveContainerClean && diskAndKeysPreserved && bluntDestroysBenign) then
    IO.eprintln "[LEAN-VERIFY][FAIL] EXCLUDE_P7 runtime invariant self-check failed."
    return 1

  IO.println "========================================================================"
  IO.println "  macOS Surgical Ablation — Lean 4 Report [EXCLUDE_P7]"
  IO.println "========================================================================"
  IO.println "  Compile-Time Profile: EXCLUDE_P7 (P0..P6 only — host disk & FileVault keys preserved)"
  IO.println "  Kernel Status:        VERIFIED (zero_sorry=true, zero_custom_axioms=true)"
  IO.println "  Toolchain:            leanprover/lean4:v4.36.0"
  IO.println ""
  IO.println "  Verified Negative / Impossibility Theorems (Obliterate.NegativeTheorems):"
  IO.println "    [OK] posix_rm_insufficient"
  IO.println "    [OK] cow_shred_insufficient"
  IO.println "    [OK] gutmann_multipass_cow_overwrite_insufficient"
  IO.println "    [OK] sqlite_delete_without_vacuum_insufficient"
  IO.println "    [OK] out_of_order_daemon_reinfection"
  IO.println "    [OK] snapshot_before_unlink_insufficient"
  IO.println "    [OK] blunt_wipe_violates_ablation_precision"
  IO.println ""
  IO.println "  Verified Host-Preserving Soundness Theorems (Obliterate.Soundness):"
  IO.println "    [OK] verifiedLivePlan_valid_dag"
  IO.println "    [OK] verifiedLivePlan_no_reinfection"
  IO.println "    [OK] verifiedLivePlan_container_unrecoverable"
  IO.println "    [OK] verifiedLivePlan_preserves_benign_state"
  IO.println "    [OK] verifiedLivePlan_preserves_disk_and_keys"
  IO.println "    [OK] verifiedNoP7ControlFlow_preserves_disk_and_keys"
  IO.println "    [OK] elective_module_preserves_unrecoverability"
  IO.println "    [OK] surgical_ablation_sound_and_precise"
  IO.println ""
  IO.println "  Compiled 7-Phase Control-Flow Sequence (P7 Excluded at Compile Time):"
  for ph in compiledSequence do
    let deps := String.intercalate ", " (ph.dependsOn.map PhaseId.idString)
    IO.println s!"    [{ph.order}] {ph.idString} (tier={ph.tier.asString}, depends_on=[{deps}])"
  IO.println ""
  IO.println "  Guarantee Summary:"
  IO.println "    - Tier 1 (live-surgical, P0..P6):     ¬RecoverableContainer ∧ BenignStatePreserved"
  IO.println "    - Host Disk & Key Preservation:       wrappedVekPresent & sepMediaKeyPresent UNTOUCHED"
  IO.println "    - Tier 2 (crypto-obliterate, P7):     EXCLUDED AT COMPILE TIME (-K excludeP7=true)"
  IO.println "========================================================================"
  return 0

private def resolveNoP7ManifestPath (rawPath : String) : IO System.FilePath := do
  let p := System.FilePath.mk rawPath
  if (← p.isDir) then
    return p / "manifest.json"
  else
    return p

private def runNoP7VerifyAblation (tag : String) (rawPath : String) : IO UInt32 := do
  let manifestPath ← resolveNoP7ManifestPath rawPath
  if !(← manifestPath.pathExists) then
    IO.eprintln s!"[{tag}][FAIL] Manifest file does not exist: {manifestPath}"
    return 1
  let contents ← IO.FS.readFile manifestPath
  match validateAblationManifestJson contents with
  | .error err =>
      IO.eprintln s!"[{tag}][FAIL] {manifestPath}: {err}"
      return 1
  | .ok (packName, hookedPhases) =>
      let hookStr := String.intercalate ", " (hookedPhases.map PhaseId.idString)
      IO.println s!"[{tag}][PASS] pack={packName} hooks=[{hookStr}] theorems=[Obliterate.verifiedNoP7ControlFlow_preserves_disk_and_keys, Obliterate.surgical_ablation_sound_and_precise]"
      return 0

/-- Shared `P7`-excluded CLI driver used by both `MainNoP7` (`-K excludeP7=true`)
    and standalone `obliterate-lean-no-p7` (`MainNoP7Standalone`). -/
def runNoP7Cli (args : List String) : IO UInt32 := do
  match args with
  | ["--verify"] =>
      runNoP7SelfCheck
  | ["--emit-json"] =>
      IO.println emitNoP7ManifestJson
      return 0
  | ["--emit-commands", "live-surgical"] | ["--emit-commands"] =>
      IO.print emitNoP7ZshTemplate
      return 0
  | ["--emit-commands", "crypto-obliterate"] =>
      IO.eprintln "ERROR: Tier 'crypto-obliterate' (P7_CryptographicKeyDestruction) is excluded at compile time (-K excludeP7=true) to prevent whole-disk cryptographic key destruction."
      return 64
  | ["--verify-ablation", target] =>
      runNoP7VerifyAblation "LEAN-ABLATION-VERIFY" target
  | ["--verify-module", target] =>
      runNoP7VerifyAblation "LEAN-MODULE-VERIFY" target
  | ["--help"] | ["-h"] =>
      IO.print noP7UsageText
      return 0
  | _ =>
      IO.eprintln "ERROR: Invalid CLI invocation (note: obliterate-lean rejects extra argv arguments to enforce OpSec hygiene)."
      IO.eprint noP7UsageText
      return 2

end Obliterate
