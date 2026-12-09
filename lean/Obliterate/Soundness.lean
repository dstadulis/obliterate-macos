/-
  Obliterate/Soundness.lean
  Machine-checked positive soundness theorems for the 8-phase sanitization protocol:
  1. `verifiedLivePlan_valid_dag`
  2. `verifiedLivePlan_no_reinfection`
  3. `verifiedLivePlan_container_unrecoverable`
  4. `live_plan_alone_nand_caveat`
  5. `verifiedCryptoPlan_nand_unrecoverable`
  6. `elective_module_preserves_unrecoverability`
-/
import Obliterate.NegativeTheorems

namespace Obliterate

/-! ### 1. Topological Phase-DAG Specification & Soundness -/

/-- Check that every phase in `remaining` only depends on phases already present in `executed`,
    and that no phase is executed twice. -/
def checkScheduleAux (executed : List PhaseId) : List PhaseId → Bool
  | [] => true
  | ph :: rest =>
      !(executed.contains ph) &&
      (ph.dependsOn.all (fun dep => executed.contains dep)) &&
      checkScheduleAux (ph :: executed) rest

/-- Check that phase indices strictly match `[0, 1, ..., n - 1]`. -/
def checkCanonicalOrder : Nat → List PhaseId → Bool
  | _, [] => true
  | idx, ph :: rest => (ph.order == idx) && checkCanonicalOrder (idx + 1) rest

/-- Proposition asserting that a phase sequence forms a duplicate-free, canonical-order
    topological sort of the causal `PhaseId.dependsOn` DAG. -/
def ValidPhaseDAG (phases : List PhaseId) : Prop :=
  phases ≠ [] ∧
  checkScheduleAux [] phases = true ∧
  checkCanonicalOrder 0 phases = true

/-- **`verifiedLivePlan_valid_dag`**:
    The Tier-1 phase sequence (`P0`..`P6`) satisfies all topological dependency and ordering invariants,
    and compiles directly to `verifiedLivePlan`. -/
theorem verifiedLivePlan_valid_dag :
    ValidPhaseDAG PhaseId.liveSequence ∧
    verifiedLivePlan =
      PhaseId.liveSequence.foldr (fun ph acc => phaseCmds ph ++ acc) [] := by
  exact ⟨⟨by decide, by decide, by decide⟩, rfl⟩

/-- **`verifiedCryptoPlan_valid_dag`**:
    The Tier-2 phase sequence (`P0`..`P7`) satisfies all topological dependency and ordering invariants,
    and compiles directly to `verifiedCryptoPlan`. -/
theorem verifiedCryptoPlan_valid_dag :
    ValidPhaseDAG PhaseId.cryptoSequence ∧
    verifiedCryptoPlan =
      PhaseId.cryptoSequence.foldr (fun ph acc => phaseCmds ph ++ acc) [] := by
  exact ⟨⟨by decide, by decide, by decide⟩, rfl⟩

/-! ### 2. Subsystem Cleanliness Invariants & Bridge Theorem -/

/-- Enumeration of the seven host container subsystems sanitized by `P0`..`P6`. -/
inductive Subsystem where
  | daemonsQuiesced         -- Established by P0
  | clientArtifactsClean    -- Established by P1
  | sqliteStoresClean       -- Established by P2
  | osIndexesCachesClean    -- Established by P3
  | systemLogsFSEventsClean -- Established by P4
  | apfsSnapshotsClean      -- Established by P5
  | swapAndFreeSpaceClean   -- Established by P6
  deriving DecidableEq, Repr, Inhabited

def Subsystem.phaseIndex : Subsystem → Nat
  | .daemonsQuiesced => 0
  | .clientArtifactsClean => 1
  | .sqliteStoresClean => 2
  | .osIndexesCachesClean => 3
  | .systemLogsFSEventsClean => 4
  | .apfsSnapshotsClean => 5
  | .swapAndFreeSpaceClean => 6

def DaemonsQuiesced (s : SysState) : Prop :=
  s.daemons.clientDaemonRunning = false ∧
  s.daemons.quickLookRunning = false ∧
  s.daemons.mdsIndexingEnabled = false ∧
  s.daemons.shellHistoryEnabled = false ∧
  s.daemons.coreDumpsEnabled = false ∧
  s.daemons.networkOnline = false ∧
  (∀ d : DaemonId, s.daemons.openSecretFDs d = []) ∧
  s.apfs.orphanOpenExtents = [] ∧
  s.mem.pasteboardTainted = false

def ClientArtifactsClean (s : SysState) : Prop :=
  ∀ a : ClientArtifact, s.dirEntries a = none

def SQLiteStoresClean (s : SysState) : Prop :=
  ∀ db : SQLiteStoreId, SQLiteStoreClean (s.sqlite db)

def OSIndexesCachesClean (s : SysState) : Prop :=
  s.os.spotlightStore = false ∧
  s.os.quickLookThumbnails = false ∧
  s.os.finderDSStore = false ∧
  s.os.recentItemsSfl = false ∧
  s.os.biomeStreams = false ∧
  s.os.cocoaAutosave = false ∧
  s.os.dynamicLexicon = false ∧
  s.os.shellHistories = false ∧
  s.os.trashBins = false

def SystemLogsFSEventsClean (s : SysState) : Prop :=
  s.os.unifiedLogs = false ∧
  s.os.fseventsGzip = false

def ApfsSnapshotsClean (s : SysState) : Prop :=
  s.apfs.snapshots = [] ∧
  s.apfs.pendingReaperExtents = []

def SwapAndFreeSpaceClean (s : SysState) : Prop :=
  s.mem.sleepimageTainted = false ∧
  s.mem.vmSwapTainted = false ∧
  s.apfs.unallocatedExtents = [] ∧
  s.apfs.checkpointRingExtents = []

def SubsystemClean : Subsystem → SysState → Prop
  | .daemonsQuiesced, s => DaemonsQuiesced s
  | .clientArtifactsClean, s => ClientArtifactsClean s
  | .sqliteStoresClean, s => SQLiteStoresClean s
  | .osIndexesCachesClean, s => OSIndexesCachesClean s
  | .systemLogsFSEventsClean, s => SystemLogsFSEventsClean s
  | .apfsSnapshotsClean, s => ApfsSnapshotsClean s
  | .swapAndFreeSpaceClean, s => SwapAndFreeSpaceClean s

/-- Composite invariant holding when all seven container subsystems are clean. -/
def AllContainerSubsystemsClean (s : SysState) : Prop :=
  DaemonsQuiesced s ∧
  ClientArtifactsClean s ∧
  SQLiteStoresClean s ∧
  OSIndexesCachesClean s ∧
  SystemLogsFSEventsClean s ∧
  ApfsSnapshotsClean s ∧
  SwapAndFreeSpaceClean s

/-- Bridge theorem: when all seven container subsystems satisfy their cleanliness predicates,
    every clause of `RecoverableContainer` is refuted. -/
theorem all_clean_imp_not_recoverableContainer (s : SysState)
    (hClean : AllContainerSubsystemsClean s) :
    ¬ RecoverableContainer s := by
  rcases hClean with ⟨hP0, hP1, hP2, hP3, hP4, hP5, hP6⟩
  rcases hP0 with ⟨_, _, _, _, _, _, hFDs, hOrph, hPaste⟩
  rcases hP3 with ⟨hSpot, hQl, hDs, hSfl, hBio, hAuto, hLex, hHist, hTrash⟩
  rcases hP4 with ⟨hUlog, hFse⟩
  rcases hP5 with ⟨hSnaps, hReap⟩
  rcases hP6 with ⟨hSleep, hSwap, hUnalloc, hRing⟩
  intro hRec
  rcases hRec with hAct | hFD | hSql | hOS | hApfs | hMem
  · rcases hAct with ⟨a, ext, hDir, _⟩
    rw [hP1 a] at hDir
    cases hDir
  · rcases hFD with ⟨d, ext, hMem, _⟩ | ⟨ext, hMem, _⟩
    · rw [hFDs d] at hMem; cases hMem
    · rw [hOrph] at hMem; cases hMem
  · rcases hSql with ⟨db, hDbRec⟩
    have ⟨cAct, cFree, cWal, cShm, cExt⟩ := hP2 db
    rcases hDbRec with h | h | h | h | h
    · rw [cAct] at h; cases h
    · rw [cFree] at h; cases h
    · rw [cWal] at h; cases h
    · rw [cShm] at h; cases h
    · rw [cExt] at h; cases h
  · rcases hOS with h | h | h | h | h | h | h | h | h | h | h
    · rw [hSpot] at h; cases h
    · rw [hQl] at h; cases h
    · rw [hDs] at h; cases h
    · rw [hSfl] at h; cases h
    · rw [hBio] at h; cases h
    · rw [hAuto] at h; cases h
    · rw [hLex] at h; cases h
    · rw [hHist] at h; cases h
    · rw [hTrash] at h; cases h
    · rw [hUlog] at h; cases h
    · rw [hFse] at h; cases h
  · rcases hApfs with ⟨sn, hSn, _⟩ | ⟨ext, hRe, _⟩ | ⟨ext, hUn, _⟩ | ⟨ext, hRi, _⟩
    · rw [hSnaps] at hSn; cases hSn
    · rw [hReap] at hRe; cases hRe
    · rw [hUnalloc] at hUn; cases hUn
    · rw [hRing] at hRi; cases hRi
  · rcases hMem with h | h | h
    · rw [hPaste] at h; cases h
    · rw [hSleep] at h; cases h
    · rw [hSwap] at h; cases h

/-! ### 3. Preservation of Host-Boundary Preconditions & Over-Provisioned NAND Pages -/

theorem step_preserves_operatorHasRoot (cmd : PrimCmd) (s : SysState) :
    (step cmd s).operatorHasRoot = s.operatorHasRoot := by
  cases cmd with
  | posixUnlink t | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t <;> rfl
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> rfl
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> rfl
  | eraseUnifiedLogs | purgeFSEvents | deleteAllLocalSnapshots | waitSnapshotReaper
  | purgeSleepAndSwap | reclaimZeroTrimFreeSpace | rollCheckpointRing =>
      dsimp [step]
      split <;> rfl
  | _ => rfl

theorem runPlan_preserves_operatorHasRoot (cmds : List PrimCmd) (s : SysState) :
    (runPlan cmds s).operatorHasRoot = s.operatorHasRoot := by
  induction cmds generalizing s with
  | nil => rfl
  | cons c cs ih => exact (ih (step c s)).trans (step_preserves_operatorHasRoot c s)

theorem step_preserves_external (cmd : PrimCmd) (s : SysState) :
    (step cmd s).external = s.external := by
  cases cmd with
  | posixUnlink t | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t <;> rfl
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> rfl
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> rfl
  | eraseUnifiedLogs | purgeFSEvents | deleteAllLocalSnapshots | waitSnapshotReaper
  | purgeSleepAndSwap | reclaimZeroTrimFreeSpace | rollCheckpointRing =>
      dsimp [step]
      split <;> rfl
  | _ => rfl

theorem runPlan_preserves_external (cmds : List PrimCmd) (s : SysState) :
    (runPlan cmds s).external = s.external := by
  induction cmds generalizing s with
  | nil => rfl
  | cons c cs ih => exact (ih (step c s)).trans (step_preserves_external c s)

theorem step_preserves_fileVaultInception (cmd : PrimCmd) (s : SysState)
    (hFV : FileVaultEncryptedFromInception s) :
    FileVaultEncryptedFromInception (step cmd s) := by
  rcases hFV with ⟨hAct, hPages⟩
  cases cmd with
  | posixUnlink t =>
      dsimp [step]
      cases s.dirEntries t <;> exact ⟨hAct, hPages⟩
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> exact ⟨hAct, hPages⟩
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> exact ⟨hAct, hPages⟩
  | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t with
      | none => exact ⟨hAct, hPages⟩
      | some oldExt =>
          refine ⟨hAct, ?_⟩
          intro p hp hSec
          cases hp with
          | head => exact hAct
          | tail _ hpTail => exact hPages p hpTail hSec
  | reclaimZeroTrimFreeSpace =>
      dsimp [step]
      split
      · refine ⟨hAct, ?_⟩
        intro p hp hSec
        have hpMem : p ∈ s.nand.pages := (List.mem_filter.mp hp).1
        exact hPages p hpMem hSec
      · exact ⟨hAct, hPages⟩
  | eraseUnifiedLogs | purgeFSEvents | deleteAllLocalSnapshots | waitSnapshotReaper
  | purgeSleepAndSwap | rollCheckpointRing =>
      dsimp [step]
      split <;> exact ⟨hAct, hPages⟩
  | _ => exact ⟨hAct, hPages⟩

theorem runPlan_preserves_fileVaultInception (cmds : List PrimCmd) (s : SysState)
    (hFV : FileVaultEncryptedFromInception s) :
    FileVaultEncryptedFromInception (runPlan cmds s) := by
  induction cmds generalizing s with
  | nil => exact hFV
  | cons c cs ih => exact ih (step c s) (step_preserves_fileVaultInception c s hFV)

theorem runPlan_preserves_hostPreconditions (cmds : List PrimCmd) (s : SysState)
    (hPre : HostBoundaryPreconditions s) :
    HostBoundaryPreconditions (runPlan cmds s) := by
  rcases hPre with ⟨hRoot, hFV, hExt⟩
  refine ⟨?_, runPlan_preserves_fileVaultInception cmds s hFV, ?_⟩
  · rw [runPlan_preserves_operatorHasRoot]; exact hRoot
  · rw [runPlan_preserves_external]; exact hExt

/-- Every surgical (non-blunt) primitive command preserves co-resident benign SQLite rows,
    binary `.plist` keys, and structured log entries (`s.benign`). -/
theorem step_nonBlunt_preserves_benign (cmd : PrimCmd) (s : SysState)
    (hNotBlunt : cmd ≠ .bluntWipeSharedStores) :
    (step cmd s).benign = s.benign := by
  cases cmd with
  | bluntWipeSharedStores => exact absurd rfl hNotBlunt
  | posixUnlink t | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t <;> rfl
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> rfl
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> rfl
  | eraseUnifiedLogs | purgeFSEvents | deleteAllLocalSnapshots | waitSnapshotReaper
  | purgeSleepAndSwap | reclaimZeroTrimFreeSpace | rollCheckpointRing =>
      dsimp [step]
      split <;> rfl
  | _ => rfl

theorem runPlan_nonBlunt_preserves_benign (cmds : List PrimCmd) (s : SysState)
    (hAll : ∀ c ∈ cmds, c ≠ .bluntWipeSharedStores) :
    (runPlan cmds s).benign = s.benign := by
  induction cmds generalizing s with
  | nil => rfl
  | cons c cs ih =>
      exact (ih (step c s) (fun x hx => hAll x (List.Mem.tail _ hx))).trans
        (step_nonBlunt_preserves_benign c s (hAll c (List.Mem.head _)))

/-- Every primitive command preserves over-provisioned physical NAND pages (`inOverProvisionedPool = true`),
    because host-level APFS operations and NVMe TRIM cannot overwrite FTL-isolated reserve pages. -/
theorem step_preserves_overProvisioned_page (cmd : PrimCmd) (s : SysState)
    (p : NandPage) (hp : p ∈ s.nand.pages) (hOP : p.inOverProvisionedPool = true) :
    p ∈ (step cmd s).nand.pages := by
  cases cmd with
  | posixUnlink t =>
      dsimp [step]
      cases s.dirEntries t <;> exact hp
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> exact hp
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> exact hp
  | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t with
      | none => exact hp
      | some _ => exact List.Mem.tail _ hp
  | reclaimZeroTrimFreeSpace =>
      dsimp [step]
      split
      · exact List.mem_filter.mpr ⟨hp, hOP⟩
      · exact hp
  | eraseUnifiedLogs | purgeFSEvents | deleteAllLocalSnapshots | waitSnapshotReaper
  | purgeSleepAndSwap | rollCheckpointRing =>
      dsimp [step]
      split <;> exact hp
  | _ => exact hp

theorem runPlan_preserves_overProvisioned_page (cmds : List PrimCmd) (s : SysState)
    (p : NandPage) (hp : p ∈ s.nand.pages) (hOP : p.inOverProvisionedPool = true) :
    p ∈ (runPlan cmds s).nand.pages := by
  induction cmds generalizing s with
  | nil => exact hp
  | cons c cs ih =>
      exact ih (step c s) (step_preserves_overProvisioned_page c s p hp hOP)

theorem step_nonP7_preserves_keys (cmd : PrimCmd) (s : SysState)
    (h1 : cmd ≠ .destroyEncryptionKeys) (h2 : cmd ≠ .coldPowerOff) :
    (step cmd s).keys = s.keys := by
  cases cmd with
  | destroyEncryptionKeys => exact absurd rfl h1
  | coldPowerOff => exact absurd rfl h2
  | posixUnlink t | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t <;> rfl
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> rfl
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> rfl
  | eraseUnifiedLogs | purgeFSEvents | deleteAllLocalSnapshots | waitSnapshotReaper
  | purgeSleepAndSwap | reclaimZeroTrimFreeSpace | rollCheckpointRing =>
      dsimp [step]
      split <;> rfl
  | _ => rfl

theorem runPlan_nonP7_preserves_keys (cmds : List PrimCmd) (s : SysState)
    (hAll : ∀ c ∈ cmds, c ≠ .destroyEncryptionKeys ∧ c ≠ .coldPowerOff) :
    (runPlan cmds s).keys = s.keys := by
  induction cmds generalizing s with
  | nil => rfl
  | cons c cs ih =>
      have ⟨h1, h2⟩ := hAll c (List.Mem.head _)
      exact (ih (step c s) (fun x hx => hAll x (List.Mem.tail _ hx))).trans
        (step_nonP7_preserves_keys c s h1 h2)

/-! ### 4. Phase-by-Phase Inductive Soundness Ladder (`P0` .. `P7`) -/

/-- **`P0` Soundness**: `p0Cmds` unconditionally establishes `DaemonsQuiesced`. -/
theorem p0_establishes (s : SysState) :
    DaemonsQuiesced (runPlan p0Cmds s) := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, rfl, rfl⟩
  intro _
  rfl

/-- Module hook side effects preserve `DaemonsQuiesced` and `HostBoundaryPreconditions`. -/
theorem applyModuleHookEffect_preserves_p0 {M : Type} (eff : ModuleHookEffect M) (s : SysState)
    (hPre : HostBoundaryPreconditions s) (h0 : DaemonsQuiesced s) :
    HostBoundaryPreconditions (applyModuleHookEffect eff s).2 ∧
    DaemonsQuiesced (applyModuleHookEffect eff s).2 :=
  ⟨hPre, h0⟩

private theorem posixUnlink_quiesced_step (target : ClientArtifact) (s : SysState)
    (h0 : DaemonsQuiesced s) :
    DaemonsQuiesced (step (.posixUnlink target) s) ∧
    (step (.posixUnlink target) s).dirEntries target = none ∧
    (∀ a : ClientArtifact, a ≠ target →
      (step (.posixUnlink target) s).dirEntries a = s.dirEntries a) := by
  rcases h0 with ⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩
  have hNoFD : hasAnyOpenFD s.daemons.openSecretFDs = false :=
    hasAnyOpenFD_false_of_empty _ hFDs
  dsimp [step]
  cases hEntry : s.dirEntries target with
  | none =>
      dsimp only [daemonInterference, maybeAutoSnapshot]
      rw [hCl]
      refine ⟨⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩, hEntry, ?_⟩
      intro _ _
      rfl
  | some _ =>
      dsimp only [daemonInterference, maybeAutoSnapshot]
      rw [hNoFD, hCl]
      refine ⟨⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩, ?_, ?_⟩
      · simp
      · intro a hNe
        simp [beq_false_of_ne hNe]

private theorem unlinkList_establishes (targets : List ClientArtifact) (s : SysState)
    (h0 : DaemonsQuiesced s) :
    DaemonsQuiesced (runPlan (targets.map PrimCmd.posixUnlink) s) ∧
    (∀ a : ClientArtifact,
      if a ∈ targets then
        (runPlan (targets.map PrimCmd.posixUnlink) s).dirEntries a = none
      else
        (runPlan (targets.map PrimCmd.posixUnlink) s).dirEntries a = s.dirEntries a) := by
  induction targets generalizing s with
  | nil =>
      refine ⟨h0, ?_⟩
      intro a
      simp
  | cons t ts ih =>
      simp only [List.map, runPlan_cons]
      have ⟨h0', hSelf, hOther⟩ := posixUnlink_quiesced_step t s h0
      have ⟨h0Final, hMap⟩ := ih (step (.posixUnlink t) s) h0'
      refine ⟨h0Final, ?_⟩
      intro a
      have hA := hMap a
      by_cases hInTs : a ∈ ts
      · simp [hInTs] at hA ⊢
        exact hA
      · simp [hInTs] at hA
        by_cases hEq : a = t
        · subst hEq
          simp [hInTs, hA, hSelf]
        · simp [hEq, hInTs, hA, hOther a hEq]

/-- **`P1` Soundness**: Under `DaemonsQuiesced`, `p1Cmds` preserves `DaemonsQuiesced`
    and establishes `ClientArtifactsClean`. -/
theorem p1_establishes (s : SysState) (h0 : DaemonsQuiesced s) :
    DaemonsQuiesced (runPlan p1Cmds s) ∧
    ClientArtifactsClean (runPlan p1Cmds s) := by
  have ⟨h0', hAll⟩ := unlinkList_establishes ClientArtifact.all s h0
  refine ⟨h0', ?_⟩
  intro a
  have hMem : a ∈ ClientArtifact.all := ClientArtifact.mem_all a
  have hA := hAll a
  simp [hMem] at hA
  exact hA

theorem applyModuleHookEffect_preserves_p1 {M : Type} (eff : ModuleHookEffect M) (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s) :
    HostBoundaryPreconditions (applyModuleHookEffect eff s).2 ∧
    DaemonsQuiesced (applyModuleHookEffect eff s).2 ∧
    ClientArtifactsClean (applyModuleHookEffect eff s).2 := by
  have hCl : s.daemons.clientDaemonRunning = false := h0.1
  refine ⟨hPre, h0, ?_⟩
  intro a
  dsimp [applyModuleHookEffect, daemonInterference, maybeAutoSnapshot]
  rw [hCl]
  exact h1 a

private theorem sanitizeSingleSQLite_sound (store : SQLiteStoreId) (s : SysState)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s) :
    DaemonsQuiesced (runPlan (sanitizeSQLiteStoreCmds store) s) ∧
    ClientArtifactsClean (runPlan (sanitizeSQLiteStoreCmds store) s) ∧
    SQLiteStoreClean ((runPlan (sanitizeSQLiteStoreCmds store) s).sqlite store) ∧
    (∀ other : SQLiteStoreId, other ≠ store →
      (runPlan (sanitizeSQLiteStoreCmds store) s).sqlite other = s.sqlite other) := by
  have hCl : s.daemons.clientDaemonRunning = false := h0.1
  dsimp [sanitizeSQLiteStoreCmds, runPlan, step, daemonInterference, maybeAutoSnapshot]
  simp only [hCl]
  refine ⟨h0, h1, ?_, ?_⟩
  · simp [SQLiteStoreClean]
    split <;> simp_all
  · intro other hNe
    have hBeq : (other == store) = false := beq_false_of_ne hNe
    simp [hBeq]

/-- **`P2` Soundness**: Under `P0` and `P1` invariants, `p2Cmds` preserves `P0`/`P1`
    and establishes `SQLiteStoresClean` across all four SQLite stores. -/
theorem p2_establishes (s : SysState)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s) :
    DaemonsQuiesced (runPlan p2Cmds s) ∧
    ClientArtifactsClean (runPlan p2Cmds s) ∧
    SQLiteStoresClean (runPlan p2Cmds s) := by
  dsimp [p2Cmds]
  rw [runPlan_append, runPlan_append, runPlan_append]
  have ⟨h0_a, h1_a, hCl_a, _⟩ := sanitizeSingleSQLite_sound .quarantineEventsV2 s h0 h1
  generalize hsa : runPlan (sanitizeSQLiteStoreCmds .quarantineEventsV2) s = sa
  rw [hsa] at h0_a h1_a hCl_a
  have ⟨h0_b, h1_b, hCl_b, hOth_b⟩ := sanitizeSingleSQLite_sound .knowledgeC sa h0_a h1_a
  generalize hsb : runPlan (sanitizeSQLiteStoreCmds .knowledgeC) sa = sb
  rw [hsb] at h0_b h1_b hCl_b hOth_b
  have hCl_a_b : SQLiteStoreClean (sb.sqlite .quarantineEventsV2) := by
    rw [hOth_b .quarantineEventsV2 (by decide)]; exact hCl_a
  have ⟨h0_c, h1_c, hCl_c, hOth_c⟩ := sanitizeSingleSQLite_sound .quickLookIndex sb h0_b h1_b
  generalize hsc : runPlan (sanitizeSQLiteStoreCmds .quickLookIndex) sb = sc
  rw [hsc] at h0_c h1_c hCl_c hOth_c
  have hCl_a_c : SQLiteStoreClean (sc.sqlite .quarantineEventsV2) := by
    rw [hOth_c .quarantineEventsV2 (by decide)]; exact hCl_a_b
  have hCl_b_c : SQLiteStoreClean (sc.sqlite .knowledgeC) := by
    rw [hOth_c .knowledgeC (by decide)]; exact hCl_b
  have ⟨h0_d, h1_d, hCl_d, hOth_d⟩ := sanitizeSingleSQLite_sound .sharedFileList sc h0_c h1_c
  generalize hsd : runPlan (sanitizeSQLiteStoreCmds .sharedFileList) sc = sd
  rw [hsd] at h0_d h1_d hCl_d hOth_d
  refine ⟨h0_d, h1_d, ?_⟩
  intro db
  cases db with
  | quarantineEventsV2 => rw [hOth_d .quarantineEventsV2 (by decide)]; exact hCl_a_c
  | knowledgeC => rw [hOth_d .knowledgeC (by decide)]; exact hCl_b_c
  | quickLookIndex => rw [hOth_d .quickLookIndex (by decide)]; exact hCl_c
  | sharedFileList => exact hCl_d

theorem applyModuleHookEffect_preserves_p2 {M : Type} (eff : ModuleHookEffect M) (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s) (h2 : SQLiteStoresClean s) :
    HostBoundaryPreconditions (applyModuleHookEffect eff s).2 ∧
    DaemonsQuiesced (applyModuleHookEffect eff s).2 ∧
    ClientArtifactsClean (applyModuleHookEffect eff s).2 ∧
    SQLiteStoresClean (applyModuleHookEffect eff s).2 := by
  have ⟨hPre', h0', h1'⟩ := applyModuleHookEffect_preserves_p1 eff s hPre h0 h1
  exact ⟨hPre', h0', h1', h2⟩

/-- **`P3` Soundness**: Under `P0`..`P2` invariants, `p3Cmds` preserves `P0`..`P2`
    and establishes `OSIndexesCachesClean`. -/
theorem p3_establishes (s : SysState)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s) (h2 : SQLiteStoresClean s) :
    DaemonsQuiesced (runPlan p3Cmds s) ∧
    ClientArtifactsClean (runPlan p3Cmds s) ∧
    SQLiteStoresClean (runPlan p3Cmds s) ∧
    OSIndexesCachesClean (runPlan p3Cmds s) := by
  rcases h0 with ⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩
  dsimp [p3Cmds, runPlan, step, daemonInterference]
  simp only [hCl, hQl, hMds, hSh, Bool.false_and]
  exact ⟨⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩,
         h1, h2, ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩⟩

/-- **`P4` Soundness**: Under `operatorHasRoot = true` and `P0`..`P3` invariants, `p4Cmds`
    preserves `P0`..`P3` and establishes `SystemLogsFSEventsClean`. -/
theorem p4_establishes (s : SysState) (hRoot : s.operatorHasRoot = true)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s)
    (h2 : SQLiteStoresClean s) (h3 : OSIndexesCachesClean s) :
    DaemonsQuiesced (runPlan p4Cmds s) ∧
    ClientArtifactsClean (runPlan p4Cmds s) ∧
    SQLiteStoresClean (runPlan p4Cmds s) ∧
    OSIndexesCachesClean (runPlan p4Cmds s) ∧
    SystemLogsFSEventsClean (runPlan p4Cmds s) := by
  rcases h0 with ⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩
  rcases h3 with ⟨c1, c2, c3, c4, c5, c6, c7, c8, c9⟩
  dsimp [p4Cmds, runPlan, step, daemonInterference]
  simp only [hRoot, hCl, hQl, hMds, Bool.false_and, ite_true]
  exact ⟨⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩,
         h1, h2, ⟨c1, c2, c3, c4, c5, c6, c7, c8, c9⟩, ⟨rfl, rfl⟩⟩

/-- **`P5` Soundness**: Under `operatorHasRoot = true` and `P0`..`P4` invariants, `p5Cmds`
    preserves `P0`..`P4` and establishes `ApfsSnapshotsClean`. -/
theorem p5_establishes (s : SysState) (hRoot : s.operatorHasRoot = true)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s)
    (h2 : SQLiteStoresClean s) (h3 : OSIndexesCachesClean s)
    (h4 : SystemLogsFSEventsClean s) :
    DaemonsQuiesced (runPlan p5Cmds s) ∧
    ClientArtifactsClean (runPlan p5Cmds s) ∧
    SQLiteStoresClean (runPlan p5Cmds s) ∧
    OSIndexesCachesClean (runPlan p5Cmds s) ∧
    SystemLogsFSEventsClean (runPlan p5Cmds s) ∧
    ApfsSnapshotsClean (runPlan p5Cmds s) := by
  rcases h0 with ⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩
  rcases h3 with ⟨c1, c2, c3, c4, c5, c6, c7, c8, c9⟩
  rcases h4 with ⟨u1, u2⟩
  dsimp [p5Cmds, runPlan, step, daemonInterference]
  simp only [hRoot, hCl, hQl, hMds, Bool.false_and, ite_true]
  exact ⟨⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩,
         h1, h2, ⟨c1, c2, c3, c4, c5, c6, c7, c8, c9⟩, ⟨u1, u2⟩, ⟨rfl, rfl⟩⟩

/-- **`P6` Soundness**: Under `operatorHasRoot = true` and `P0`..`P5` invariants, `p6Cmds`
    preserves `P0`..`P5` and establishes `SwapAndFreeSpaceClean` (`AllContainerSubsystemsClean`). -/
theorem p6_establishes (s : SysState) (hRoot : s.operatorHasRoot = true)
    (h0 : DaemonsQuiesced s) (h1 : ClientArtifactsClean s)
    (h2 : SQLiteStoresClean s) (h3 : OSIndexesCachesClean s)
    (h4 : SystemLogsFSEventsClean s) (h5 : ApfsSnapshotsClean s) :
    AllContainerSubsystemsClean (runPlan p6Cmds s) := by
  rcases h0 with ⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩
  rcases h3 with ⟨c1, c2, c3, c4, c5, c6, c7, c8, c9⟩
  rcases h4 with ⟨u1, u2⟩
  rcases h5 with ⟨sn1, sn2⟩
  dsimp [p6Cmds, runPlan, step, daemonInterference]
  simp only [hRoot, hCl, hQl, hMds, Bool.false_and, ite_true]
  exact ⟨⟨hCl, hQl, hMds, hSh, hCore, hNet, hFDs, hOrph, hPaste⟩,
         h1, h2, ⟨c1, c2, c3, c4, c5, c6, c7, c8, c9⟩, ⟨u1, u2⟩, ⟨sn1, sn2⟩,
         ⟨rfl, rfl, rfl, rfl⟩⟩

/-- **`P7` Soundness**: `p7Cmds` preserves `AllContainerSubsystemsClean`, clears volatile DRAM,
    and destroys both the Wrapped VEK + SEP Media Key path and the cached DRAM VEK. -/
theorem p7_establishes (s : SysState) (hClean : AllContainerSubsystemsClean s) :
    let s7 := runPlan p7Cmds s
    AllContainerSubsystemsClean s7 ∧
    ¬ VEKRecoverable s7.keys ∧
    s7.mem.volatileDramTainted = false := by
  rcases hClean with ⟨h0, h1, h2, h3, h4, h5, h6⟩
  rcases h0 with ⟨_, _, _, hSh, hCore, _, hFDs, hOrph, _⟩
  rcases h6 with ⟨hSleep, hSwap, hUnalloc, hRing⟩
  dsimp [p7Cmds, runPlan, step]
  refine ⟨⟨⟨rfl, rfl, rfl, hSh, hCore, rfl, hFDs, hOrph, rfl⟩,
          h1, h2, h3, h4, h5, ⟨hSleep, hSwap, hUnalloc, hRing⟩⟩, ?_, rfl⟩
  intro hVek
  rcases hVek with hDram | ⟨hWrap, _, _⟩
  · cases hDram
  · cases hWrap

/-! ### 5. Top-Level Positive Soundness Theorems -/

/-- **`verifiedLivePlan_no_reinfection`**:
    Monotonicity / non-reinfection along `verifiedLivePlan`: once a subsystem `sub` is
    sanitized by its canonical phase `sub.phaseIndex`, `SubsystemClean sub` holds at that
    phase boundary and remains invariant across *every* subsequent phase `m ≥ sub.phaseIndex`
    in `PhaseId.liveSequence`. -/
theorem verifiedLivePlan_no_reinfection (s : SysState) (hPre : HostBoundaryPreconditions s)
    (sub : Subsystem) (m : Nat)
    (hAfter : sub.phaseIndex ≤ m) (hBound : m < PhaseId.liveSequence.length) :
    SubsystemClean sub (runPhases (PhaseId.liveSequence.take (m + 1)) s) := by
  have hRoot : s.operatorHasRoot = true := hPre.1
  -- Establish cumulative states s0..s6 cleanly
  have h0 := p0_establishes s
  generalize hs0 : runPlan p0Cmds s = s0
  rw [hs0] at h0
  have hRoot0 : s0.operatorHasRoot = true := by
    rw [← hs0, runPlan_preserves_operatorHasRoot]; exact hRoot
  have ⟨h0_1, h1_1⟩ := p1_establishes s0 h0
  generalize hs1 : runPlan p1Cmds s0 = s1
  rw [hs1] at h0_1 h1_1
  have hRoot1 : s1.operatorHasRoot = true := by
    rw [← hs1, runPlan_preserves_operatorHasRoot]; exact hRoot0
  have ⟨h0_2, h1_2, h2_2⟩ := p2_establishes s1 h0_1 h1_1
  generalize hs2 : runPlan p2Cmds s1 = s2
  rw [hs2] at h0_2 h1_2 h2_2
  have hRoot2 : s2.operatorHasRoot = true := by
    rw [← hs2, runPlan_preserves_operatorHasRoot]; exact hRoot1
  have ⟨h0_3, h1_3, h2_3, h3_3⟩ := p3_establishes s2 h0_2 h1_2 h2_2
  generalize hs3 : runPlan p3Cmds s2 = s3
  rw [hs3] at h0_3 h1_3 h2_3 h3_3
  have hRoot3 : s3.operatorHasRoot = true := by
    rw [← hs3, runPlan_preserves_operatorHasRoot]; exact hRoot2
  have ⟨h0_4, h1_4, h2_4, h3_4, h4_4⟩ := p4_establishes s3 hRoot3 h0_3 h1_3 h2_3 h3_3
  generalize hs4 : runPlan p4Cmds s3 = s4
  rw [hs4] at h0_4 h1_4 h2_4 h3_4 h4_4
  have hRoot4 : s4.operatorHasRoot = true := by
    rw [← hs4, runPlan_preserves_operatorHasRoot]; exact hRoot3
  have ⟨h0_5, h1_5, h2_5, h3_5, h4_5, h5_5⟩ :=
    p5_establishes s4 hRoot4 h0_4 h1_4 h2_4 h3_4 h4_4
  generalize hs5 : runPlan p5Cmds s4 = s5
  rw [hs5] at h0_5 h1_5 h2_5 h3_5 h4_5 h5_5
  have hRoot5 : s5.operatorHasRoot = true := by
    rw [← hs5, runPlan_preserves_operatorHasRoot]; exact hRoot4
  have h6_all := p6_establishes s5 hRoot5 h0_5 h1_5 h2_5 h3_5 h4_5 h5_5
  generalize hs6 : runPlan p6Cmds s5 = s6
  rw [hs6] at h6_all
  rcases h6_all with ⟨h0_6, h1_6, h2_6, h3_6, h4_6, h5_6, h6_6⟩
  -- Enumerate bounded m ∈ {0, 1, 2, 3, 4, 5, 6}
  have hLen : PhaseId.liveSequence.length = 7 := rfl
  rw [hLen] at hBound
  match m with
  | 0 =>
      simp only [PhaseId.liveSequence, List.take, runPhases, phaseCmds, hs0]
      cases sub <;> simp [Subsystem.phaseIndex] at hAfter
      exact h0
  | 1 =>
      simp only [PhaseId.liveSequence, List.take, runPhases, phaseCmds, hs0, hs1]
      cases sub <;> simp [Subsystem.phaseIndex] at hAfter
      · exact h0_1
      · exact h1_1
  | 2 =>
      simp only [PhaseId.liveSequence, List.take, runPhases, phaseCmds, hs0, hs1, hs2]
      cases sub <;> simp [Subsystem.phaseIndex] at hAfter
      · exact h0_2
      · exact h1_2
      · exact h2_2
  | 3 =>
      simp only [PhaseId.liveSequence, List.take, runPhases, phaseCmds, hs0, hs1, hs2, hs3]
      cases sub <;> simp [Subsystem.phaseIndex] at hAfter
      · exact h0_3
      · exact h1_3
      · exact h2_3
      · exact h3_3
  | 4 =>
      simp only [PhaseId.liveSequence, List.take, runPhases, phaseCmds, hs0, hs1, hs2, hs3, hs4]
      cases sub <;> simp [Subsystem.phaseIndex] at hAfter
      · exact h0_4
      · exact h1_4
      · exact h2_4
      · exact h3_4
      · exact h4_4
  | 5 =>
      simp only [PhaseId.liveSequence, List.take, runPhases, phaseCmds, hs0, hs1, hs2, hs3, hs4, hs5]
      cases sub <;> simp [Subsystem.phaseIndex] at hAfter
      · exact h0_5
      · exact h1_5
      · exact h2_5
      · exact h3_5
      · exact h4_5
      · exact h5_5
  | 6 =>
      simp only [PhaseId.liveSequence, List.take, runPhases, phaseCmds, hs0, hs1, hs2, hs3, hs4, hs5, hs6]
      cases sub <;> simp [Subsystem.phaseIndex] at hAfter
      · exact h0_6
      · exact h1_6
      · exact h2_6
      · exact h3_6
      · exact h4_6
      · exact h5_6
      · exact h6_6
  | n + 7 => omega

/-- Core lemma establishing `AllContainerSubsystemsClean` after `verifiedLivePlan`. -/
theorem verifiedLivePlan_all_clean (s : SysState) (hPre : HostBoundaryPreconditions s) :
    AllContainerSubsystemsClean (runPlan verifiedLivePlan s) := by
  have hRoot : s.operatorHasRoot = true := hPre.1
  dsimp [verifiedLivePlan]
  rw [runPlan_append, runPlan_append, runPlan_append, runPlan_append, runPlan_append, runPlan_append]
  have h0 := p0_establishes s
  generalize hs0 : runPlan p0Cmds s = s0
  rw [hs0] at h0
  have ⟨h0_1, h1_1⟩ := p1_establishes s0 h0
  generalize hs1 : runPlan p1Cmds s0 = s1
  rw [hs1] at h0_1 h1_1
  have ⟨h0_2, h1_2, h2_2⟩ := p2_establishes s1 h0_1 h1_1
  generalize hs2 : runPlan p2Cmds s1 = s2
  rw [hs2] at h0_2 h1_2 h2_2
  have ⟨h0_3, h1_3, h2_3, h3_3⟩ := p3_establishes s2 h0_2 h1_2 h2_2
  generalize hs3 : runPlan p3Cmds s2 = s3
  rw [hs3] at h0_3 h1_3 h2_3 h3_3
  have hRoot3 : s3.operatorHasRoot = true := by
    rw [← hs3, runPlan_preserves_operatorHasRoot, ← hs2, runPlan_preserves_operatorHasRoot,
        ← hs1, runPlan_preserves_operatorHasRoot, ← hs0, runPlan_preserves_operatorHasRoot]
    exact hRoot
  have ⟨h0_4, h1_4, h2_4, h3_4, h4_4⟩ := p4_establishes s3 hRoot3 h0_3 h1_3 h2_3 h3_3
  generalize hs4 : runPlan p4Cmds s3 = s4
  rw [hs4] at h0_4 h1_4 h2_4 h3_4 h4_4
  have hRoot4 : s4.operatorHasRoot = true := by
    rw [← hs4, runPlan_preserves_operatorHasRoot]; exact hRoot3
  have ⟨h0_5, h1_5, h2_5, h3_5, h4_5, h5_5⟩ :=
    p5_establishes s4 hRoot4 h0_4 h1_4 h2_4 h3_4 h4_4
  generalize hs5 : runPlan p5Cmds s4 = s5
  rw [hs5] at h0_5 h1_5 h2_5 h3_5 h4_5 h5_5
  have hRoot5 : s5.operatorHasRoot = true := by
    rw [← hs5, runPlan_preserves_operatorHasRoot]; exact hRoot4
  exact p6_establishes s5 hRoot5 h0_5 h1_5 h2_5 h3_5 h4_5 h5_5

/-- **`verifiedLivePlan_container_unrecoverable`**:
    For *every* initial state `s` satisfying `HostBoundaryPreconditions`, executing
    `verifiedLivePlan` (`P0`..`P6`) eliminates all logical and raw APFS container
    data remanence (`¬ RecoverableContainer`). -/
theorem verifiedLivePlan_container_unrecoverable
    (s : SysState) (hPre : HostBoundaryPreconditions s) :
    ¬ RecoverableContainer (runPlan verifiedLivePlan s) :=
  all_clean_imp_not_recoverableContainer _ (verifiedLivePlan_all_clean s hPre)

private theorem verifiedLivePlan_no_p7 :
    ∀ c ∈ verifiedLivePlan, c ≠ .destroyEncryptionKeys ∧ c ≠ .coldPowerOff := by
  simp [verifiedLivePlan, p0Cmds, p1Cmds, p2Cmds, sanitizeSQLiteStoreCmds,
        p3Cmds, p4Cmds, p5Cmds, p6Cmds, ClientArtifact.all]

/-- **`live_plan_alone_nand_caveat`**:
    Executing `verifiedLivePlan` (`P0`..`P6`) *without* `P7_CryptographicKeyDestruction`
    eliminates `RecoverableContainer`, yet *still permits* `RecoverablePhysicalNAND` whenever
    at least one secret-bearing page resides in the SSD's over-provisioned wear-leveling pool
    and the Volume Encryption Key (`VEKRecoverable`) remains intact. -/
theorem live_plan_alone_nand_caveat (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (hOP : ∃ p ∈ s.nand.pages, p.containsSecret = true ∧ p.inOverProvisionedPool = true)
    (hVek : VEKRecoverable s.keys) :
    ¬ RecoverableContainer (runPlan verifiedLivePlan s) ∧
    RecoverablePhysicalNAND (runPlan verifiedLivePlan s) := by
  refine ⟨verifiedLivePlan_container_unrecoverable s hPre, ?_⟩
  rcases hOP with ⟨p, hpMem, hpSec, hpPool⟩
  have hpSurvives : p ∈ (runPlan verifiedLivePlan s).nand.pages :=
    runPlan_preserves_overProvisioned_page verifiedLivePlan s p hpMem hpPool
  have hKeysEq : (runPlan verifiedLivePlan s).keys = s.keys :=
    runPlan_nonP7_preserves_keys verifiedLivePlan s verifiedLivePlan_no_p7
  have hVek' : VEKRecoverable (runPlan verifiedLivePlan s).keys := by
    rw [hKeysEq]; exact hVek
  right; right; left
  exact ⟨p, hpSurvives, hpSec, Or.inr hVek'⟩

/-- Concrete non-vacuity witness for `live_plan_alone_nand_caveat` on `canonicalExposedState`. -/
theorem live_plan_alone_nand_caveat_witness :
    ∃ s : SysState,
      HostBoundaryPreconditions s ∧
      ¬ RecoverableContainer (runPlan verifiedLivePlan s) ∧
      RecoverablePhysicalNAND (runPlan verifiedLivePlan s) := by
  refine ⟨canonicalExposedState, canonicalExposedState_preconditions, ?_⟩
  apply live_plan_alone_nand_caveat canonicalExposedState canonicalExposedState_preconditions
  · exact ⟨{ pageId := 1, containsSecret := true, encryptedUnderVEK := true, inOverProvisionedPool := true },
      List.Mem.head _, rfl, rfl⟩
  · exact Or.inl rfl

/-- Helper: refute `RecoverablePhysicalNAND` from container cleanliness, destroyed VEK,
    cleared DRAM, XTS-AES inception encryption, and external boundary cleanliness. -/
theorem not_recoverablePhysicalNAND_of_crypto_erased (s : SysState)
    (hNotCont : ¬ RecoverableContainer s)
    (hNoVek : ¬ VEKRecoverable s.keys)
    (hNoDram : s.mem.volatileDramTainted = false)
    (hFV : FileVaultEncryptedFromInception s)
    (hExt : ExternalBoundaryClean s.external) :
    ¬ RecoverablePhysicalNAND s := by
  rcases hExt with ⟨e1, e2, e3⟩
  intro hNand
  rcases hNand with ⟨hCont, _⟩ | hDram | ⟨p, hpMem, hpSec, hpPlain | hpVek⟩ | hExtBad
  · exact hNotCont hCont
  · rw [hNoDram] at hDram; cases hDram
  · have hEnc : p.encryptedUnderVEK = true := hFV.2 p hpMem hpSec
    rw [hEnc] at hpPlain; cases hpPlain
  · exact hNoVek hpVek
  · rcases hExtBad with h | h | h
    · rw [e1] at h; cases h
    · rw [e2] at h; cases h
    · rw [e3] at h; cases h

/-- **`verifiedCryptoPlan_nand_unrecoverable`**:
    For *every* initial state `s` satisfying `HostBoundaryPreconditions`, executing
    `verifiedCryptoPlan` (`P0`..`P7`) achieves both logical/container non-recoverability
    (`¬ RecoverableContainer`) AND physical NAND flash / DRAM non-recoverability
    (`¬ RecoverablePhysicalNAND`). -/
theorem verifiedCryptoPlan_nand_unrecoverable
    (s : SysState) (hPre : HostBoundaryPreconditions s) :
    ¬ RecoverableContainer (runPlan verifiedCryptoPlan s) ∧
    ¬ RecoverablePhysicalNAND (runPlan verifiedCryptoPlan s) := by
  have hPre7 : HostBoundaryPreconditions (runPlan verifiedCryptoPlan s) :=
    runPlan_preserves_hostPreconditions verifiedCryptoPlan s hPre
  dsimp [verifiedCryptoPlan] at hPre7 ⊢
  rw [runPlan_append] at hPre7 ⊢
  have hClean6 := verifiedLivePlan_all_clean s hPre
  generalize hs6 : runPlan verifiedLivePlan s = s6
  rw [hs6] at hClean6 hPre7
  have ⟨hClean7, hNoVek7, hNoDram7⟩ := p7_establishes s6 hClean6
  have hNotCont7 : ¬ RecoverableContainer (runPlan p7Cmds s6) :=
    all_clean_imp_not_recoverableContainer _ hClean7
  refine ⟨hNotCont7, ?_⟩
  exact not_recoverablePhysicalNAND_of_crypto_erased
    (runPlan p7Cmds s6) hNotCont7 hNoVek7 hNoDram7 hPre7.2.1 hPre7.2.2

/-! ### 6. Compositional Soundness for Pluggable Elective Remediation Modules -/

/-- **`elective_module_preserves_unrecoverability`**:
    For *any* elective application remediation module `mod : ElectiveModule M` satisfying
    `ValidElectiveModule mod` (upstream hooks in `P0`..`P2`, `P0` quiescence, and `P1`/`P2`
    remanence elimination), composing `mod` with the core protocol eliminates module AND core
    remanence under both Tier-1 (`runLiveWithModule`) and Tier-2 (`runCryptoWithModule`). -/
theorem elective_module_preserves_unrecoverability
    {M : Type} (mod : ElectiveModule M) (hMod : ValidElectiveModule mod)
    (m : M) (s : SysState) (hPre : HostBoundaryPreconditions s) :
    ¬ CompositeRecoverableContainer mod (runLiveWithModule mod m s) ∧
    ¬ CompositeRecoverableContainer mod (runCryptoWithModule mod m s) ∧
    ¬ CompositeRecoverablePhysicalNAND mod (runCryptoWithModule mod m s) := by
  -- 1. Module state progression m -> m0 -> m1 -> m2
  have hm0 : mod.moduleQuiesced (mod.p0Quiesce m).nextModState :=
    hMod.p0_establishes_quiesced m
  have hm1 : mod.moduleQuiesced (mod.p1Purge (mod.p0Quiesce m).nextModState).nextModState :=
    hMod.p1_preserves_quiesced _ hm0
  have hNotModRec :
      ¬ mod.moduleRecoverable
          (mod.p2Sanitize (mod.p1Purge (mod.p0Quiesce m).nextModState).nextModState).nextModState :=
    hMod.p2_eliminates_remanence _ hm0
  -- Ensure hooks_upstream witness is referenced (zero unused structure fields)
  have _ := hMod.hooks_upstream
  -- 2. Core state progression with injected CoW extents & FSEvents from module P0, P1, P2
  dsimp [runCryptoWithModule, runLiveWithModule]
  have hPre0 := runPlan_preserves_hostPreconditions p0Cmds s hPre
  have h0 := p0_establishes s
  generalize hs0 : runPlan p0Cmds s = s0
  rw [hs0] at hPre0 h0
  have ⟨hPre0m, h0m⟩ := applyModuleHookEffect_preserves_p0 (mod.p0Quiesce m) s0 hPre0 h0
  generalize hs0m : (applyModuleHookEffect (mod.p0Quiesce m) s0).2 = s0m
  rw [hs0m] at hPre0m h0m
  have hPre1 := runPlan_preserves_hostPreconditions p1Cmds s0m hPre0m
  have ⟨h0_1, h1_1⟩ := p1_establishes s0m h0m
  generalize hs1 : runPlan p1Cmds s0m = s1
  rw [hs1] at hPre1 h0_1 h1_1
  have ⟨hPre1m, h0_1m, h1_1m⟩ :=
    applyModuleHookEffect_preserves_p1 (mod.p1Purge (mod.p0Quiesce m).nextModState) s1 hPre1 h0_1 h1_1
  generalize hs1m : (applyModuleHookEffect (mod.p1Purge (mod.p0Quiesce m).nextModState) s1).2 = s1m
  rw [hs1m] at hPre1m h0_1m h1_1m
  have hPre2 := runPlan_preserves_hostPreconditions p2Cmds s1m hPre1m
  have ⟨h0_2, h1_2, h2_2⟩ := p2_establishes s1m h0_1m h1_1m
  generalize hs2 : runPlan p2Cmds s1m = s2
  rw [hs2] at hPre2 h0_2 h1_2 h2_2
  have ⟨hPre2m, h0_2m, h1_2m, h2_2m⟩ :=
    applyModuleHookEffect_preserves_p2
      (mod.p2Sanitize (mod.p1Purge (mod.p0Quiesce m).nextModState).nextModState)
      s2 hPre2 h0_2 h1_2 h2_2
  generalize hs2m :
    (applyModuleHookEffect
      (mod.p2Sanitize (mod.p1Purge (mod.p0Quiesce m).nextModState).nextModState) s2).2 = s2m
  rw [hs2m] at hPre2m h0_2m h1_2m h2_2m
  -- 3. Downstream core phases P3..P6 sweep all module + core FSEvents, snapshots, and CoW extents
  rw [runPlan_append, runPlan_append, runPlan_append]
  have hPre3 := runPlan_preserves_hostPreconditions p3Cmds s2m hPre2m
  have ⟨h0_3, h1_3, h2_3, h3_3⟩ := p3_establishes s2m h0_2m h1_2m h2_2m
  generalize hs3 : runPlan p3Cmds s2m = s3
  rw [hs3] at hPre3 h0_3 h1_3 h2_3 h3_3
  have hPre4 := runPlan_preserves_hostPreconditions p4Cmds s3 hPre3
  have ⟨h0_4, h1_4, h2_4, h3_4, h4_4⟩ := p4_establishes s3 hPre3.1 h0_3 h1_3 h2_3 h3_3
  generalize hs4 : runPlan p4Cmds s3 = s4
  rw [hs4] at hPre4 h0_4 h1_4 h2_4 h3_4 h4_4
  have hPre5 := runPlan_preserves_hostPreconditions p5Cmds s4 hPre4
  have ⟨h0_5, h1_5, h2_5, h3_5, h4_5, h5_5⟩ :=
    p5_establishes s4 hPre4.1 h0_4 h1_4 h2_4 h3_4 h4_4
  generalize hs5 : runPlan p5Cmds s4 = s5
  rw [hs5] at hPre5 h0_5 h1_5 h2_5 h3_5 h4_5 h5_5
  have hPre6 := runPlan_preserves_hostPreconditions p6Cmds s5 hPre5
  have hClean6 := p6_establishes s5 hPre5.1 h0_5 h1_5 h2_5 h3_5 h4_5 h5_5
  generalize hs6 : runPlan p6Cmds s5 = s6
  rw [hs6] at hPre6 hClean6
  have hNotCont6 : ¬ RecoverableContainer s6 :=
    all_clean_imp_not_recoverableContainer s6 hClean6
  -- 4. Tier-2 P7 key destruction + cold power-off
  have hPre7 := runPlan_preserves_hostPreconditions p7Cmds s6 hPre6
  have ⟨hClean7, hNoVek7, hNoDram7⟩ := p7_establishes s6 hClean6
  have hNotCont7 : ¬ RecoverableContainer (runPlan p7Cmds s6) :=
    all_clean_imp_not_recoverableContainer _ hClean7
  have hNotNand7 : ¬ RecoverablePhysicalNAND (runPlan p7Cmds s6) :=
    not_recoverablePhysicalNAND_of_crypto_erased
      (runPlan p7Cmds s6) hNotCont7 hNoVek7 hNoDram7 hPre7.2.1 hPre7.2.2
  have _ := hm1
  refine ⟨?_, ?_, ?_⟩
  · intro hComp
    rcases hComp with hM | hC
    · exact hNotModRec hM
    · exact hNotCont6 hC
  · intro hComp
    rcases hComp with hM | hC
    · exact hNotModRec hM
    · exact hNotCont7 hC
  · intro hComp
    rcases hComp with ⟨hM, _⟩ | hN
    · exact hNotModRec hM
    · exact hNotNand7 hN

/-! ### 6b. Surgical Forensic Ablation Precision & Compositional Soundness -/

private theorem verifiedLivePlan_no_blunt :
    ∀ c ∈ verifiedLivePlan, c ≠ .bluntWipeSharedStores := by
  simp [verifiedLivePlan, p0Cmds, p1Cmds, p2Cmds, sanitizeSQLiteStoreCmds,
        p3Cmds, p4Cmds, p5Cmds, p6Cmds, ClientArtifact.all]

private theorem p0Cmds_no_blunt : ∀ c ∈ p0Cmds, c ≠ .bluntWipeSharedStores := by
  simp [p0Cmds]

private theorem p1Cmds_no_blunt : ∀ c ∈ p1Cmds, c ≠ .bluntWipeSharedStores := by
  simp [p1Cmds, ClientArtifact.all]

private theorem p2Cmds_no_blunt : ∀ c ∈ p2Cmds, c ≠ .bluntWipeSharedStores := by
  simp [p2Cmds, sanitizeSQLiteStoreCmds]

private theorem downstreamCmds_no_blunt :
    ∀ c ∈ (p3Cmds ++ p4Cmds ++ p5Cmds ++ p6Cmds), c ≠ .bluntWipeSharedStores := by
  simp [p3Cmds, p4Cmds, p5Cmds, p6Cmds]

private theorem p7Cmds_no_blunt : ∀ c ∈ p7Cmds, c ≠ .bluntWipeSharedStores := by
  simp [p7Cmds]

/-- Core surgical precision theorem (`FP = 0`): `verifiedLivePlan` preserves all co-resident
    benign SQLite rows, binary `.plist` keys, and structured log entries. -/
theorem verifiedLivePlan_preserves_benign_state (s : SysState)
    (hBenign : BenignStatePreserved s) :
    BenignStatePreserved (runPlan verifiedLivePlan s) := by
  unfold BenignStatePreserved at hBenign ⊢
  rw [runPlan_nonBlunt_preserves_benign verifiedLivePlan s verifiedLivePlan_no_blunt]
  exact hBenign

private theorem applyModuleHookEffect_benign {M : Type} (eff : ModuleHookEffect M) (s : SysState) :
    (applyModuleHookEffect eff s).2.benign = s.benign := rfl

private theorem runLiveWithModule_preserves_host_benign {M : Type}
    (mod : ElectiveModule M) (m : M) (s : SysState) :
    (runLiveWithModule mod m s).2.benign = s.benign := by
  dsimp [runLiveWithModule]
  have h0 := runPlan_nonBlunt_preserves_benign p0Cmds s p0Cmds_no_blunt
  generalize hs0 : runPlan p0Cmds s = s0
  rw [hs0] at h0
  generalize hs0m : (applyModuleHookEffect (mod.p0Quiesce m) s0).2 = s0m
  have h0m : s0m.benign = s.benign := by
    rw [← hs0m, applyModuleHookEffect_benign, h0]
  have h1 := runPlan_nonBlunt_preserves_benign p1Cmds s0m p1Cmds_no_blunt
  generalize hs1 : runPlan p1Cmds s0m = s1
  rw [hs1, h0m] at h1
  generalize hs1m : (applyModuleHookEffect (mod.p1Purge (mod.p0Quiesce m).nextModState) s1).2 = s1m
  have h1m : s1m.benign = s.benign := by
    rw [← hs1m, applyModuleHookEffect_benign, h1]
  have h2 := runPlan_nonBlunt_preserves_benign p2Cmds s1m p2Cmds_no_blunt
  generalize hs2 : runPlan p2Cmds s1m = s2
  rw [hs2, h1m] at h2
  generalize hs2m :
    (applyModuleHookEffect
      (mod.p2Sanitize (mod.p1Purge (mod.p0Quiesce m).nextModState).nextModState) s2).2 = s2m
  have h2m : s2m.benign = s.benign := by
    rw [← hs2m, applyModuleHookEffect_benign, h2]
  exact (runPlan_nonBlunt_preserves_benign _ s2m downstreamCmds_no_blunt).trans h2m

/-- **`surgical_ablation_sound_and_precise`**:
    For *every* `pack : AblationPack M` satisfying `ValidAblationPack pack`, and *every*
    initial state `(m, s)` satisfying `HostBoundaryPreconditions s` and initial benign
    integrity (`pack.packBenignIntact m ∧ BenignStatePreserved s`):
    1. **Tier-1 (`runLiveWithAblation`)**: achieves total container non-recoverability
       (`¬ CompositeAblationRecoverableContainer` — `FN = 0`) AND 100% preservation of
       pack + host co-resident benign records (`CompositeBenignPreserved` — `FP = 0`).
    2. **Tier-2 (`runCryptoWithAblation`)**: achieves both container and physical NAND
       non-recoverability (`¬ CompositeAblationRecoverableContainer ∧ ¬ CompositeAblationRecoverablePhysicalNAND`)
       while preserving pack + host benign state (`CompositeBenignPreserved`). -/
theorem surgical_ablation_sound_and_precise
    {M : Type} (pack : AblationPack M) (hValid : ValidAblationPack pack)
    (m : M) (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (hPackBenign : pack.packBenignIntact m)
    (hHostBenign : BenignStatePreserved s) :
    (¬ CompositeAblationRecoverableContainer pack (runLiveWithAblation pack m s) ∧
     CompositeBenignPreserved pack (runLiveWithAblation pack m s)) ∧
    (¬ CompositeAblationRecoverableContainer pack (runCryptoWithAblation pack m s) ∧
     ¬ CompositeAblationRecoverablePhysicalNAND pack (runCryptoWithAblation pack m s) ∧
     CompositeBenignPreserved pack (runCryptoWithAblation pack m s)) := by
  have ⟨hNotLive, hNotCryptoC, hNotCryptoN⟩ :=
    elective_module_preserves_unrecoverability pack.toElectiveModule hValid.toValidElectiveModule m s hPre
  -- Establish pack-level benign preservation across P0 -> P1 -> P2
  have hm0Q : pack.moduleQuiesced (pack.p0Quiesce m).nextModState :=
    hValid.p0_establishes_quiesced m
  have hm0B : pack.packBenignIntact (pack.p0Quiesce m).nextModState :=
    hValid.p0_preserves_benign m hPackBenign
  have hm1Q : pack.moduleQuiesced (pack.p1Purge (pack.p0Quiesce m).nextModState).nextModState :=
    hValid.p1_preserves_quiesced _ hm0Q
  have hm1B : pack.packBenignIntact (pack.p1Purge (pack.p0Quiesce m).nextModState).nextModState :=
    hValid.p1_preserves_benign _ hm0Q hm0B
  have hm2B :
      pack.packBenignIntact
        (pack.p2Sanitize (pack.p1Purge (pack.p0Quiesce m).nextModState).nextModState).nextModState :=
    hValid.p2_preserves_benign _ hm1Q hm1B
  -- Establish host-level benign preservation across P0..P6 and P7
  have hHostLive : BenignStatePreserved (runLiveWithAblation pack m s).2 := by
    unfold runLiveWithAblation
    unfold BenignStatePreserved at hHostBenign ⊢
    rw [runLiveWithModule_preserves_host_benign]
    exact hHostBenign
  have hHostCrypto : BenignStatePreserved (runCryptoWithAblation pack m s).2 := by
    unfold runCryptoWithAblation runCryptoWithModule
    dsimp only []
    change BenignStatePreserved (runPlan p7Cmds (runLiveWithAblation pack m s).2)
    unfold BenignStatePreserved at hHostLive ⊢
    rw [runPlan_nonBlunt_preserves_benign p7Cmds _ p7Cmds_no_blunt]
    exact hHostLive
  refine ⟨⟨hNotLive, ⟨hm2B, hHostLive⟩⟩, ⟨hNotCryptoC, hNotCryptoN, ⟨hm2B, hHostCrypto⟩⟩⟩

/-! ### 6c. Compile-Time `P7`-Excluded Control-Flow Non-Destruction Proofs -/

private theorem p0Cmds_no_p7 :
    ∀ c ∈ p0Cmds, c ≠ .destroyEncryptionKeys ∧ c ≠ .coldPowerOff := by
  simp [p0Cmds]

private theorem p1Cmds_no_p7 :
    ∀ c ∈ p1Cmds, c ≠ .destroyEncryptionKeys ∧ c ≠ .coldPowerOff := by
  simp [p1Cmds, ClientArtifact.all]

private theorem p2Cmds_no_p7 :
    ∀ c ∈ p2Cmds, c ≠ .destroyEncryptionKeys ∧ c ≠ .coldPowerOff := by
  simp [p2Cmds, sanitizeSQLiteStoreCmds]

private theorem downstreamCmds_no_p7 :
    ∀ c ∈ (p3Cmds ++ p4Cmds ++ p5Cmds ++ p6Cmds),
      c ≠ .destroyEncryptionKeys ∧ c ≠ .coldPowerOff := by
  simp [p3Cmds, p4Cmds, p5Cmds, p6Cmds]

private theorem applyModuleHookEffect_keys {M : Type} (eff : ModuleHookEffect M) (s : SysState) :
    (applyModuleHookEffect eff s).2.keys = s.keys := rfl

private theorem runLiveWithModule_preserves_keys {M : Type}
    (mod : ElectiveModule M) (m : M) (s : SysState) :
    (runLiveWithModule mod m s).2.keys = s.keys := by
  dsimp [runLiveWithModule]
  have h0 := runPlan_nonP7_preserves_keys p0Cmds s p0Cmds_no_p7
  generalize hs0 : runPlan p0Cmds s = s0
  rw [hs0] at h0
  generalize hs0m : (applyModuleHookEffect (mod.p0Quiesce m) s0).2 = s0m
  have h0m : s0m.keys = s.keys := by
    rw [← hs0m, applyModuleHookEffect_keys, h0]
  have h1 := runPlan_nonP7_preserves_keys p1Cmds s0m p1Cmds_no_p7
  generalize hs1 : runPlan p1Cmds s0m = s1
  rw [hs1, h0m] at h1
  generalize hs1m : (applyModuleHookEffect (mod.p1Purge (mod.p0Quiesce m).nextModState) s1).2 = s1m
  have h1m : s1m.keys = s.keys := by
    rw [← hs1m, applyModuleHookEffect_keys, h1]
  have h2 := runPlan_nonP7_preserves_keys p2Cmds s1m p2Cmds_no_p7
  generalize hs2 : runPlan p2Cmds s1m = s2
  rw [hs2, h1m] at h2
  generalize hs2m :
    (applyModuleHookEffect
      (mod.p2Sanitize (mod.p1Purge (mod.p0Quiesce m).nextModState).nextModState) s2).2 = s2m
  have h2m : s2m.keys = s.keys := by
    rw [← hs2m, applyModuleHookEffect_keys, h2]
  exact (runPlan_nonP7_preserves_keys _ s2m downstreamCmds_no_p7).trans h2m

/-- Core `P7`-excluded (`P0`..`P6`) non-destruction theorem:
    `verifiedLivePlan` eliminates `RecoverableContainer` while leaving `wrappedVekPresent`,
    `sepMediaKeyPresent`, and `BenignStatePreserved` completely intact (never bricking the host volume). -/
theorem verifiedLivePlan_preserves_disk_and_keys (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (hBenign : BenignStatePreserved s) :
    let s' := runPlan verifiedLivePlan s
    ¬ RecoverableContainer s' ∧
    s'.keys.wrappedVekPresent = s.keys.wrappedVekPresent ∧
    s'.keys.sepMediaKeyPresent = s.keys.sepMediaKeyPresent ∧
    BenignStatePreserved s' := by
  have hKeys : (runPlan verifiedLivePlan s).keys = s.keys :=
    runPlan_nonP7_preserves_keys verifiedLivePlan s verifiedLivePlan_no_p7
  refine ⟨verifiedLivePlan_container_unrecoverable s hPre, ?_, ?_,
          verifiedLivePlan_preserves_benign_state s hBenign⟩
  · rw [hKeys]
  · rw [hKeys]

/-- **`verifiedNoP7ControlFlow_preserves_disk_and_keys`**:
    Executing the compile-time `P7`-excluded control flow (`P0`..`P6` via `runLiveWithAblation`
    with any valid surgical ablation pack `pack`, omitting `P7_CryptographicKeyDestruction`):
    1. Eliminates both pack and core container remanence (`¬ CompositeAblationRecoverableContainer`
       and `¬ RecoverableContainer`),
    2. Provably preserves the host volume's FileVault Wrapped VEK (`wrappedVekPresent`) and
       Secure Enclave Media Key (`sepMediaKeyPresent`), preventing whole-disk cryptographic
       erasure of `/System/Volumes/Data`, and
    3. Preserves all co-resident pack and host benign state (`CompositeBenignPreserved`
       and `BenignStatePreserved`). -/
theorem verifiedNoP7ControlFlow_preserves_disk_and_keys
    {M : Type} (pack : AblationPack M) (hValid : ValidAblationPack pack)
    (m : M) (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (hPackBenign : pack.packBenignIntact m)
    (hHostBenign : BenignStatePreserved s) :
    let ms' := runLiveWithAblation pack m s
    ¬ CompositeAblationRecoverableContainer pack ms' ∧
    ¬ RecoverableContainer ms'.2 ∧
    ms'.2.keys.wrappedVekPresent = s.keys.wrappedVekPresent ∧
    ms'.2.keys.sepMediaKeyPresent = s.keys.sepMediaKeyPresent ∧
    CompositeBenignPreserved pack ms' ∧
    BenignStatePreserved ms'.2 := by
  have ⟨⟨hNotComp, hBenignComp⟩, _⟩ :=
    surgical_ablation_sound_and_precise pack hValid m s hPre hPackBenign hHostBenign
  have hNotCore : ¬ RecoverableContainer (runLiveWithAblation pack m s).2 := by
    intro hC
    exact hNotComp (Or.inr hC)
  have hKeys : (runLiveWithAblation pack m s).2.keys = s.keys :=
    runLiveWithModule_preserves_keys pack.toElectiveModule m s
  refine ⟨hNotComp, hNotCore, ?_, ?_, hBenignComp, hBenignComp.2⟩
  · rw [hKeys]
  · rw [hKeys]

/-! ### 7. Kernel Axiom Footprint Verification -/

#print axioms posix_rm_insufficient
#print axioms cow_shred_insufficient
#print axioms sqlite_delete_without_vacuum_insufficient
#print axioms out_of_order_daemon_reinfection
#print axioms snapshot_before_unlink_insufficient
#print axioms blunt_wipe_violates_ablation_precision
#print axioms verifiedLivePlan_valid_dag
#print axioms verifiedLivePlan_no_reinfection
#print axioms verifiedLivePlan_container_unrecoverable
#print axioms live_plan_alone_nand_caveat
#print axioms verifiedCryptoPlan_nand_unrecoverable
#print axioms elective_module_preserves_unrecoverability
#print axioms surgical_ablation_sound_and_precise
#print axioms verifiedNoP7ControlFlow_preserves_disk_and_keys

end Obliterate
