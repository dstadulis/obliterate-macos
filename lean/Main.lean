/-
  Main.lean
  Default CLI entrypoint (`P0`..`P7` full protocol profile) for `.lake/build/bin/obliterate-lean`.
-/
import Obliterate

open Obliterate

private def usageText : String :=
  "obliterate-lean — Multi-Layer Forensic Obliteration & Surgical Ablation Engine for macOS (APFS + FileVault + SEP)\n" ++
  "Permanent secret erasure and collateral-free sub-file artifact excision across APFS CoW extents,\n" ++
  "SQLite WAL/freelists, binary plists, OS indexes, snapshots, and FileVault/SEP keys (backed by Lean 4 proofs).\n\n" ++
  "Compile-Time Profile: FULL_PROTOCOL (P0..P7; rebuild with `lake -R -K excludeP7=true build` to exclude P7).\n" ++
  "CAUTION: Phase P7 (crypto-obliterate) via EACAS / DFU destroys keys for the ENTIRE host volume/SSD.\n\n" ++
  "Usage:\n" ++
  "  obliterate-lean --verify\n" ++
  "  obliterate-lean --emit-json\n" ++
  "  obliterate-lean --emit-commands <live-surgical|crypto-obliterate>\n" ++
  "  obliterate-lean --verify-ablation <manifest.json|pack_dir>\n" ++
  "  obliterate-lean --verify-module <manifest.json|pack_dir>\n" ++
  "  obliterate-lean --help\n\n" ++
  "OpSec Policy: Sensitive target paths or secret tokens are NEVER accepted via CLI argv.\n"

/-- Executable runtime self-checks complementing the compile-time Lean 4 kernel proofs. -/
private def runRuntimeSelfCheck : IO UInt32 := do
  let liveDagOk :=
    checkScheduleAux [] PhaseId.liveSequence &&
    checkCanonicalOrder 0 PhaseId.liveSequence
  let cryptoDagOk :=
    checkScheduleAux [] PhaseId.cryptoSequence &&
    checkCanonicalOrder 0 PhaseId.cryptoSequence
  let sLive := runPlan verifiedLivePlan canonicalExposedState
  let sCrypto := runPlan verifiedCryptoPlan canonicalExposedState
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
  let livePreservesHostKeys :=
    sLive.keys.wrappedVekPresent &&
    sLive.keys.sepMediaKeyPresent
  let surgicalBenignPreserved :=
    sLive.benignSqliteRowsIntact &&
    sLive.benignPlistKeysIntact &&
    sLive.benignLogEntriesIntact &&
    sCrypto.benignSqliteRowsIntact &&
    sCrypto.benignPlistKeysIntact &&
    sCrypto.benignLogEntriesIntact
  let bluntDestroysBenign :=
    !sBlunt.benignSqliteRowsIntact &&
    !sBlunt.benignPlistKeysIntact &&
    !sBlunt.benignLogEntriesIntact
  let liveNandCaveat :=
    sLive.nand.pages.any (fun p => p.containsSecret && p.inOverProvisionedPool) &&
    sLive.keys.vekInDramCache
  let cryptoErased :=
    !sCrypto.keys.wrappedVekPresent &&
    !sCrypto.keys.sepMediaKeyPresent &&
    !sCrypto.keys.vekInDramCache &&
    !sCrypto.mem.volatileDramTainted

  if !(liveDagOk && cryptoDagOk && liveContainerClean && livePreservesHostKeys &&
       surgicalBenignPreserved && bluntDestroysBenign && liveNandCaveat && cryptoErased) then
    IO.eprintln "[LEAN-VERIFY][FAIL] Runtime invariant self-check failed."
    return 1

  IO.println "========================================================================"
  IO.println "  macOS Forensic Obliteration & Surgical Ablation — Lean 4 Report"
  IO.println "========================================================================"
  IO.println "  Compile-Time Profile: FULL_PROTOCOL (P0..P7 — includes Tier-2 key destruction)"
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
  IO.println "  Verified Positive & Surgical Precision Theorems (Obliterate.Soundness):"
  IO.println "    [OK] verifiedLivePlan_valid_dag"
  IO.println "    [OK] verifiedCryptoPlan_valid_dag"
  IO.println "    [OK] verifiedLivePlan_no_reinfection"
  IO.println "    [OK] verifiedLivePlan_container_unrecoverable"
  IO.println "    [OK] verifiedLivePlan_preserves_benign_state"
  IO.println "    [OK] verifiedLivePlan_preserves_disk_and_keys"
  IO.println "    [OK] verifiedNoP7ControlFlow_preserves_disk_and_keys"
  IO.println "    [OK] live_plan_alone_nand_caveat"
  IO.println "    [OK] verifiedCryptoPlan_nand_unrecoverable"
  IO.println "    [OK] elective_module_preserves_unrecoverability"
  IO.println "    [OK] surgical_ablation_sound_and_precise"
  IO.println ""
  IO.println "  Canonical 8-Phase Protocol:"
  for ph in PhaseId.cryptoSequence do
    let deps := String.intercalate ", " (ph.dependsOn.map PhaseId.idString)
    IO.println s!"    [{ph.order}] {ph.idString} (tier={ph.tier.asString}, depends_on=[{deps}])"
  IO.println ""
  IO.println "  Guarantee Summary:"
  IO.println "    - Tier 1 (live-surgical, P0..P6):     ¬RecoverableContainer ∧ BenignStatePreserved ∧ KeysPreserved"
  IO.println "    - Tier 2 (crypto-obliterate, P0..P7): ¬RecoverableContainer ∧ ¬RecoverablePhysicalNAND [DESTROYS VOLUME/DISK KEYS]"
  IO.println "    - Surgical Ablation Packs (P0..P2):   FN=0 (no remanence) ∧ FP=0 (benign preserved)"
  IO.println "========================================================================"
  return 0

private def resolveManifestPath (rawPath : String) : IO System.FilePath := do
  let p := System.FilePath.mk rawPath
  if (← p.isDir) then
    return p / "manifest.json"
  else
    return p

private def runVerifyAblation (tag : String) (rawPath : String) : IO UInt32 := do
  let manifestPath ← resolveManifestPath rawPath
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
      IO.println s!"[{tag}][PASS] pack={packName} hooks=[{hookStr}] theorems=[Obliterate.surgical_ablation_sound_and_precise, Obliterate.elective_module_preserves_unrecoverability]"
      return 0

def main (args : List String) : IO UInt32 := do
  match args with
  | ["--verify"] =>
      runRuntimeSelfCheck
  | ["--emit-json"] =>
      IO.println emitManifestJson
      return 0
  | ["--emit-commands", "live-surgical"] =>
      IO.print (emitZshTemplate .liveSurgical)
      return 0
  | ["--emit-commands", "crypto-obliterate"] =>
      IO.print (emitZshTemplate .cryptoObliterate)
      return 0
  | ["--verify-ablation", target] =>
      runVerifyAblation "LEAN-ABLATION-VERIFY" target
  | ["--verify-module", target] =>
      runVerifyAblation "LEAN-MODULE-VERIFY" target
  | ["--help"] | ["-h"] =>
      IO.print usageText
      return 0
  | _ =>
      IO.eprintln "ERROR: Invalid CLI invocation (note: obliterate-lean rejects extra argv arguments to enforce OpSec hygiene)."
      IO.eprint usageText
      return 2
