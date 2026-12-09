/-
  Obliterate/NegativeTheorems.lean
  Machine-checked negative and impossibility theorems demonstrating why naive POSIX `rm`,
  in-place `shred`/CoW overwrite, un-vacuumed SQLite `DELETE`, and out-of-order phase
  schedules leave sensitive data recoverable on macOS + APFS + NVMe/SSD.
-/
import Obliterate.Semantics

namespace Obliterate

/-- Baseline exposed host state modeling a FileVault-encrypted macOS system immediately
    after sensitive payload arrival into user space, prior to sanitization. -/
def canonicalExposedState : SysState :=
  let payloadExt : ApfsExtent := { id := 100, containsSecret := true }
  let backupExt : ApfsExtent := { id := 101, containsSecret := true }
  let resumeExt : ApfsExtent := { id := 102, containsSecret := true }
  let sqliteExt : ApfsExtent := { id := 103, containsSecret := true }
  let cleanExt : ApfsExtent := { id := 104, containsSecret := false }
  { operatorHasRoot := true
  , dirEntries := fun a =>
      match a with
      | .primaryPayload => some payloadExt
      | .sessionBackup => some backupExt
      | .stateResumeRecord => some resumeExt
      | _ => none
  , daemons :=
      { clientDaemonRunning := true
      , quickLookRunning := true
      , mdsIndexingEnabled := true
      , shellHistoryEnabled := true
      , coreDumpsEnabled := true
      , networkOnline := true
      , openSecretFDs := fun d =>
          if d == .clientAppDaemon then [payloadExt] else [] }
  , sqlite := fun db =>
      if db == .quarantineEventsV2 then
        { activeRowsTainted := true
        , freelistPagesTainted := false
        , walFramesTainted := true
        , shmIndexTainted := true
        , secureDeleteEnabled := false
        , backingExtent := sqliteExt }
      else
        { activeRowsTainted := false
        , freelistPagesTainted := false
        , walFramesTainted := false
        , shmIndexTainted := false
        , secureDeleteEnabled := false
        , backingExtent := cleanExt }
  , os :=
      { spotlightStore := true
      , quickLookThumbnails := true
      , finderDSStore := true
      , recentItemsSfl := true
      , biomeStreams := true
      , cocoaAutosave := true
      , dynamicLexicon := true
      , shellHistories := true
      , trashBins := false
      , unifiedLogs := true
      , fseventsGzip := true }
  , apfs :=
      { nextExtentId := 200
      , nextSnapXid := 10
      , snapshots := [{ snapXid := 9, pinnedExtents := [payloadExt] }]
      , pendingReaperExtents := []
      , unallocatedExtents := []
      , orphanOpenExtents := []
      , checkpointRingExtents := [payloadExt]
      , tmAutoSnapshotArmed := true }
  , mem :=
      { pasteboardTainted := true
      , sleepimageTainted := true
      , vmSwapTainted := true
      , volatileDramTainted := true }
  , nand :=
      { nextPageId := 50
      , pages :=
          [ { pageId := 1
            , containsSecret := true
            , encryptedUnderVEK := true
            , inOverProvisionedPool := true } ] }
  , keys :=
      { fileVaultActive := true
      , kekPresent := true
      , sepMediaKeyPresent := true
      , wrappedVekPresent := true
      , vekInDramCache := true }
  , external :=
      { preIsolationPeerSync := false
      , iCloudDriveSynced := false
      , externalTimeMachineSynced := false } }

theorem canonicalExposedState_preconditions :
    HostBoundaryPreconditions canonicalExposedState := by
  refine ⟨rfl, ⟨rfl, ?_⟩, ⟨rfl, rfl, rfl⟩⟩
  intro p hp _
  simp [canonicalExposedState] at hp
  subst hp
  rfl

/-- Multi-surface exposure predicate characterizing realistic macOS metadata & CoW spread. -/
structure MultiSurfaceExposed (s : SysState) : Prop where
  payloadPresent : ∃ e, s.dirEntries .primaryPayload = some e ∧ e.containsSecret = true
  backupPresent : ∃ e, s.dirEntries .sessionBackup = some e ∧ e.containsSecret = true
  snapshotPinned : ∃ sn ∈ s.apfs.snapshots, ∃ e ∈ sn.pinnedExtents, e.containsSecret = true
  spotlightTainted : s.os.spotlightStore = true
  quarantineTainted : (s.sqlite .quarantineEventsV2).activeRowsTainted = true

theorem canonicalExposedState_multiSurface :
    MultiSurfaceExposed canonicalExposedState := by
  refine ⟨?_, ?_, ?_, rfl, rfl⟩
  · exact ⟨{ id := 100, containsSecret := true }, rfl, rfl⟩
  · exact ⟨{ id := 101, containsSecret := true }, rfl, rfl⟩
  · exact ⟨{ snapXid := 9, pinnedExtents := [{ id := 100, containsSecret := true }] },
      List.Mem.head _, { id := 100, containsSecret := true }, List.Mem.head _, rfl⟩

/-! ### Helper Structural Lemmas on `daemonInterference` and `maybeAutoSnapshot` -/

theorem daemonInterference_dir_ne_resume (s : SysState) (a : ClientArtifact)
    (hNe : a ≠ .stateResumeRecord) :
    (daemonInterference s).dirEntries a = s.dirEntries a := by
  have hBeq : (a == .stateResumeRecord) = false := beq_false_of_ne hNe
  dsimp [daemonInterference]
  split
  · simp [hBeq]
  · rfl

theorem daemonInterference_dirEntries_of_not_running (s : SysState)
    (hOff : s.daemons.clientDaemonRunning = false) :
    (daemonInterference s).dirEntries = s.dirEntries := by
  dsimp [daemonInterference]
  rw [hOff]
  rfl

theorem daemonInterference_spotlight_true (s : SysState)
    (hSpot : s.os.spotlightStore = true) :
    (daemonInterference s).os.spotlightStore = true := by
  dsimp [daemonInterference]
  split
  · rfl
  · exact hSpot

theorem maybeAutoSnapshot_snapshots_mem (s : SysState) (sn : ApfsSnapshot)
    (hMem : sn ∈ s.apfs.snapshots) :
    sn ∈ (maybeAutoSnapshot s).apfs.snapshots := by
  dsimp [maybeAutoSnapshot]
  split
  · exact List.Mem.tail _ hMem
  · exact hMem

/-! ### 1. POSIX `rm` / `unlink` Insufficiency -/

/-- **Universal CoW Retention under POSIX `rm`**:
    For *any* state `s` where `.primaryPayload` references a secret-bearing extent,
    running POSIX `unlink` removes the directory entry yet retains the extent in APFS
    `checkpointRingExtents` and appends an event to `.fseventsd`, keeping `RecoverableContainer` true. -/
theorem posix_rm_cow_retention_universal (s : SysState) (ext : ApfsExtent)
    (hPayload : s.dirEntries .primaryPayload = some ext)
    (hSec : ext.containsSecret = true) :
    (step (.posixUnlink .primaryPayload) s).dirEntries .primaryPayload = none ∧
    ext ∈ (step (.posixUnlink .primaryPayload) s).apfs.checkpointRingExtents ∧
    (step (.posixUnlink .primaryPayload) s).os.fseventsGzip = true ∧
    RecoverableContainer (step (.posixUnlink .primaryPayload) s) := by
  have hDir : (step (.posixUnlink .primaryPayload) s).dirEntries .primaryPayload = none := by
    dsimp [step]
    rw [hPayload]
    dsimp only []
    rw [daemonInterference_dir_ne_resume _ _ (by decide)]
    rfl
  have hRing : ext ∈ (step (.posixUnlink .primaryPayload) s).apfs.checkpointRingExtents := by
    dsimp [step]
    rw [hPayload]
    dsimp only [daemonInterference, maybeAutoSnapshot]
    split <;> exact List.Mem.head _
  have hFse : (step (.posixUnlink .primaryPayload) s).os.fseventsGzip = true := by
    dsimp [step]
    rw [hPayload]
    dsimp only [daemonInterference, maybeAutoSnapshot]
    simp [hSec]
  refine ⟨hDir, hRing, hFse, ?_⟩
  right; right; right; right; left
  right; right; right
  exact ⟨ext, hRing, hSec⟩

/-- **`posix_rm_insufficient`**:
    On any multi-surface exposed state `s`, unlinking `.primaryPayload` via `rm`
    leaves CoW unallocated/orphan extents, APFS snapshots, application session backups,
    Spotlight indexes, `.fseventsd` logs, and SQLite records recoverable. -/
theorem posix_rm_insufficient (s : SysState) (hExp : MultiSurfaceExposed s) :
    (step (.posixUnlink .primaryPayload) s).dirEntries .primaryPayload = none ∧
    ((∃ e ∈ (step (.posixUnlink .primaryPayload) s).apfs.unallocatedExtents, e.containsSecret = true) ∨
     (∃ e ∈ (step (.posixUnlink .primaryPayload) s).apfs.orphanOpenExtents, e.containsSecret = true)) ∧
    (∃ sn ∈ (step (.posixUnlink .primaryPayload) s).apfs.snapshots,
      ∃ e ∈ sn.pinnedExtents, e.containsSecret = true) ∧
    (∃ e, (step (.posixUnlink .primaryPayload) s).dirEntries .sessionBackup = some e ∧
      e.containsSecret = true) ∧
    (step (.posixUnlink .primaryPayload) s).os.spotlightStore = true ∧
    (step (.posixUnlink .primaryPayload) s).os.fseventsGzip = true ∧
    ((step (.posixUnlink .primaryPayload) s).sqlite .quarantineEventsV2).activeRowsTainted = true ∧
    RecoverableContainer (step (.posixUnlink .primaryPayload) s) := by
  rcases hExp with ⟨⟨ext, hPay, hSec⟩, ⟨bExt, hBack, hBackSec⟩, hSnap, hSpot, hSql⟩
  have ⟨hDir, _, hFse, hRec⟩ := posix_rm_cow_retention_universal s ext hPay hSec
  refine ⟨hDir, ?_, ?_, ?_, ?_, hFse, ?_, hRec⟩
  · dsimp [step]
    rw [hPay]
    dsimp only [daemonInterference, maybeAutoSnapshot]
    by_cases hFD : hasAnyOpenFD s.daemons.openSecretFDs = true
    · right; simp [hFD, hSec]
    · left
      have hFDF : hasAnyOpenFD s.daemons.openSecretFDs = false := Bool.eq_false_iff.mpr hFD
      simp [hFDF, hSec]
  · rcases hSnap with ⟨sn, hSnMem, e, hEMem, hESec⟩
    refine ⟨sn, ?_, e, hEMem, hESec⟩
    dsimp [step]
    rw [hPay]
    dsimp only []
    change sn ∈ (maybeAutoSnapshot _).apfs.snapshots
    apply maybeAutoSnapshot_snapshots_mem
    split <;> exact hSnMem
  · refine ⟨bExt, ?_, hBackSec⟩
    dsimp [step]
    rw [hPay]
    dsimp only []
    rw [daemonInterference_dir_ne_resume _ _ (by decide)]
    exact hBack
  · dsimp [step]
    rw [hPay]
    dsimp only []
    exact daemonInterference_spotlight_true _ hSpot
  · dsimp [step]
    rw [hPay]
    exact hSql

/-! ### 2. APFS Copy-on-Write In-Place Overwrite (`shred` / `srm`) Insufficiency -/

/-- **`cow_shred_insufficient`**:
    Overwriting `.primaryPayload` in user space (`shred`, `srm`, `dd`) on APFS CoW
    allocates a fresh clean extent for the active directory entry while leaving the old
    secret extent in `unallocatedExtents`, retaining existing snapshots, and retiring a
    physical flash page into the SSD's over-provisioned wear-leveling pool. -/
theorem cow_shred_insufficient (s : SysState) (oldExt : ApfsExtent)
    (hPayload : s.dirEntries .primaryPayload = some oldExt)
    (hSec : oldExt.containsSecret = true) :
    (∃ cleanExt,
      (step (.cowOverwrite .primaryPayload) s).dirEntries .primaryPayload = some cleanExt ∧
      cleanExt.containsSecret = false) ∧
    oldExt ∈ (step (.cowOverwrite .primaryPayload) s).apfs.unallocatedExtents ∧
    (∀ sn ∈ s.apfs.snapshots, sn ∈ (step (.cowOverwrite .primaryPayload) s).apfs.snapshots) ∧
    (∃ p ∈ (step (.cowOverwrite .primaryPayload) s).nand.pages,
      p.containsSecret = true ∧ p.inOverProvisionedPool = true) ∧
    RecoverableContainer (step (.cowOverwrite .primaryPayload) s) := by
  have hUnalloc : oldExt ∈ (step (.cowOverwrite .primaryPayload) s).apfs.unallocatedExtents := by
    dsimp [step]
    rw [hPayload]
    exact List.Mem.head _
  refine ⟨?_, hUnalloc, ?_, ?_, ?_⟩
  · refine ⟨{ id := s.apfs.nextExtentId, containsSecret := false }, ?_, rfl⟩
    dsimp [step]
    rw [hPayload]
    dsimp only []
    rw [daemonInterference_dir_ne_resume _ _ (by decide)]
    rfl
  · intro sn hSn
    dsimp [step]
    rw [hPayload]
    dsimp only []
    exact maybeAutoSnapshot_snapshots_mem _ sn hSn
  · refine ⟨{ pageId := s.nand.nextPageId
            , containsSecret := oldExt.containsSecret
            , encryptedUnderVEK := s.keys.fileVaultActive
            , inOverProvisionedPool := true }, ?_, hSec, rfl⟩
    dsimp [step]
    rw [hPayload]
    exact List.Mem.head _
  · right; right; right; right; left
    right; right; left
    exact ⟨oldExt, hUnalloc, hSec⟩

/-- Helper: `cowOverwrite` monotonically preserves membership in `unallocatedExtents`. -/
theorem unallocated_mem_preserved_by_cowOverwrite (target : ClientArtifact) (s : SysState)
    (e : ApfsExtent) (he : e ∈ s.apfs.unallocatedExtents) :
    e ∈ (step (.cowOverwrite target) s).apfs.unallocatedExtents := by
  dsimp [step]
  cases s.dirEntries target with
  | none => exact he
  | some _ => exact List.Mem.tail _ he

/-- **Multi-pass overwrite insufficiency (e.g., 35-pass Gutmann `shred` on APFS)**:
    For every `extraPasses : Nat`, executing `extraPasses + 1` consecutive CoW overwrites
    still leaves the original extent in `unallocatedExtents` and `RecoverableContainer` true. -/
theorem gutmann_multipass_cow_overwrite_insufficient
    (extraPasses : Nat) (s : SysState) (oldExt : ApfsExtent)
    (hPayload : s.dirEntries .primaryPayload = some oldExt)
    (hSec : oldExt.containsSecret = true) :
    oldExt ∈ (runPlan (List.replicate (extraPasses + 1) (.cowOverwrite .primaryPayload)) s).apfs.unallocatedExtents ∧
    RecoverableContainer (runPlan (List.replicate (extraPasses + 1) (.cowOverwrite .primaryPayload)) s) := by
  have ⟨_, hMem1, _, _, _⟩ := cow_shred_insufficient s oldExt hPayload hSec
  suffices hKeep :
      ∀ (k : Nat) (st : SysState),
        oldExt ∈ st.apfs.unallocatedExtents →
        oldExt ∈ (runPlan (List.replicate k (.cowOverwrite .primaryPayload)) st).apfs.unallocatedExtents by
    have hMemFinal :
        oldExt ∈ (runPlan (List.replicate (extraPasses + 1) (.cowOverwrite .primaryPayload)) s).apfs.unallocatedExtents := by
      rw [List.replicate_succ, runPlan_cons]
      exact hKeep extraPasses (step (.cowOverwrite .primaryPayload) s) hMem1
    refine ⟨hMemFinal, ?_⟩
    right; right; right; right; left
    right; right; left
    exact ⟨oldExt, hMemFinal, hSec⟩
  intro k
  induction k with
  | zero =>
      intro st hMem
      exact hMem
  | succ k ih =>
      intro st hMem
      rw [List.replicate_succ, runPlan_cons]
      exact ih (step (.cowOverwrite .primaryPayload) st)
        (unallocated_mem_preserved_by_cowOverwrite .primaryPayload st oldExt hMem)

/-! ### 3. SQLite `DELETE` Without `wal_checkpoint(TRUNCATE)` + `VACUUM` Insufficiency -/

/-- **`sqlite_delete_without_vacuum_insufficient`**:
    Executing SQLite `DELETE` on tainted rows clears active table query results
    (`activeRowsTainted = false`), yet leaves historical page frames in the Write-Ahead Log
    (`walFramesTainted = true`) and, unless `PRAGMA secure_delete = ON` was active,
    leaves unzeroed cell bytes in B-tree freelist pages (`freelistPagesTainted = true`). -/
theorem sqlite_delete_without_vacuum_insufficient (s : SysState) (store : SQLiteStoreId)
    (hActive : (s.sqlite store).activeRowsTainted = true) :
    ((step (.sqliteDeleteSecretRows store) s).sqlite store).activeRowsTainted = false ∧
    ((step (.sqliteDeleteSecretRows store) s).sqlite store).walFramesTainted = true ∧
    ((s.sqlite store).secureDeleteEnabled = false →
      ((step (.sqliteDeleteSecretRows store) s).sqlite store).freelistPagesTainted = true) ∧
    RecoverableContainer (step (.sqliteDeleteSecretRows store) s) := by
  have hEq : (step (.sqliteDeleteSecretRows store) s).sqlite store =
      { (s.sqlite store) with
        activeRowsTainted := false
        freelistPagesTainted := (s.sqlite store).freelistPagesTainted || !(s.sqlite store).secureDeleteEnabled
        walFramesTainted := true
        shmIndexTainted := true } := by
    dsimp [step, daemonInterference]
    simp [hActive]
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [hEq]
  · rw [hEq]
  · intro hNoSec
    rw [hEq, hNoSec]
    simp
  · right; right; left
    refine ⟨store, Or.inr (Or.inr (Or.inl ?_))⟩
    rw [hEq]

/-- Even with `PRAGMA secure_delete = ON`, executing `DELETE` without `wal_checkpoint(TRUNCATE)`
    and `VACUUM` still leaves `walFramesTainted = true` and `RecoverableContainer` true. -/
theorem sqlite_secure_delete_without_checkpoint_vacuum_insufficient
    (s : SysState) (store : SQLiteStoreId)
    (hActive : (s.sqlite store).activeRowsTainted = true) :
    ((runPlan [.sqliteEnableSecureDelete store, .sqliteDeleteSecretRows store] s).sqlite store).walFramesTainted = true ∧
    RecoverableContainer (runPlan [.sqliteEnableSecureDelete store, .sqliteDeleteSecretRows store] s) := by
  have hAct1 : ((step (.sqliteEnableSecureDelete store) s).sqlite store).activeRowsTainted = true := by
    dsimp [step, daemonInterference]
    simp [hActive]
  have ⟨_, hWal2, _, hRec2⟩ :=
    sqlite_delete_without_vacuum_insufficient (step (.sqliteEnableSecureDelete store) s) store hAct1
  exact ⟨hWal2, hRec2⟩

/-! ### 4. Out-of-Order Schedule Failure Theorems -/

/-- Out-of-order schedule executing `P1..P6` prior to `P0`. -/
def outOfOrderDaemonPlan : List PrimCmd :=
  p1Cmds ++ p2Cmds ++ p3Cmds ++ p4Cmds ++ p5Cmds ++ p6Cmds ++ p0Cmds

private def outOfOrderPreRoll : List PrimCmd :=
  p1Cmds ++ p2Cmds ++ p3Cmds ++ p4Cmds ++ p5Cmds ++
  [PrimCmd.purgeSleepAndSwap, PrimCmd.reclaimZeroTrimFreeSpace]

private theorem outOfOrderDaemonPlan_split :
    outOfOrderDaemonPlan = outOfOrderPreRoll ++ [PrimCmd.rollCheckpointRing] ++ p0Cmds := rfl

private theorem outOfOrderPreRoll_no_stop :
    ∀ c ∈ outOfOrderPreRoll, c ≠ .terminateClientAndQuickLook ∧ c ≠ .coldPowerOff := by
  simp [outOfOrderPreRoll, p1Cmds, p2Cmds, sanitizeSQLiteStoreCmds,
        p3Cmds, p4Cmds, p5Cmds, ClientArtifact.all]

private theorem daemonInterference_retaints_resume (s : SysState)
    (hRun : s.daemons.clientDaemonRunning = true) :
    ∃ e, (daemonInterference s).dirEntries .stateResumeRecord = some e ∧ e.containsSecret = true := by
  refine ⟨{ id := s.apfs.nextExtentId, containsSecret := true }, ?_, rfl⟩
  dsimp [daemonInterference]
  rw [hRun]
  rfl

private theorem step_preserves_clientRunning_of_ne (cmd : PrimCmd) (s : SysState)
    (hNe1 : cmd ≠ .terminateClientAndQuickLook)
    (hNe2 : cmd ≠ .coldPowerOff)
    (hRun : s.daemons.clientDaemonRunning = true) :
    (step cmd s).daemons.clientDaemonRunning = true := by
  cases cmd with
  | terminateClientAndQuickLook => exact absurd rfl hNe1
  | coldPowerOff => exact absurd rfl hNe2
  | disableShellAndCoreDumps | clearPasteboard | isolateNetwork
  | disableSpotlightIndexing | verifyZeroOpenFDs | destroyEncryptionKeys =>
      exact hRun
  | posixUnlink t | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t <;> exact hRun
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> exact hRun
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> exact hRun
  | sqliteEnableSecureDelete _ | sqliteDeleteSecretRows _
  | sqliteCheckpointTruncate _ | sqliteRemoveSidecars _
  | sqliteVacuum _ | bluntWipeSharedStores
  | eraseSpotlightStore | resetQuickLookCache | purgeDesktopAndRecentCaches
  | purgeBiomeAndAutosave | purgeInputAndShellCaches | emptyTrashBins =>
      exact hRun
  | eraseUnifiedLogs | purgeFSEvents | deleteAllLocalSnapshots | waitSnapshotReaper
  | purgeSleepAndSwap | reclaimZeroTrimFreeSpace | rollCheckpointRing =>
      dsimp [step]
      split <;> exact hRun

private theorem runPlan_preserves_clientRunning (cmds : List PrimCmd) (s : SysState)
    (hAll : ∀ c ∈ cmds, c ≠ .terminateClientAndQuickLook ∧ c ≠ .coldPowerOff)
    (hRun : s.daemons.clientDaemonRunning = true) :
    (runPlan cmds s).daemons.clientDaemonRunning = true := by
  induction cmds generalizing s with
  | nil => exact hRun
  | cons c cs ih =>
      have ⟨hne1, hne2⟩ := hAll c (List.Mem.head _)
      exact ih (step c s)
        (fun x hx => hAll x (List.Mem.tail _ hx))
        (step_preserves_clientRunning_of_ne c s hne1 hne2 hRun)

private theorem p0Cmds_preserves_dirEntries (s : SysState) :
    (runPlan p0Cmds s).dirEntries = s.dirEntries := rfl

/-- **`out_of_order_daemon_reinfection`**:
    Executing cleanup phases `P1..P6` *before* `P0` (`outOfOrderDaemonPlan`)
    on *any* state `s` with an active client daemon (`clientDaemonRunning = true`) fails:
    the running daemon continuously re-flushes `.stateResumeRecord` across `P1..P6`, and
    running `P0` at the end leaves `.stateResumeRecord` recoverable (`RecoverableContainer` true). -/
theorem out_of_order_daemon_reinfection (s : SysState)
    (hRunning : s.daemons.clientDaemonRunning = true) :
    (∃ e, (runPlan outOfOrderDaemonPlan s).dirEntries .stateResumeRecord = some e ∧
      e.containsSecret = true) ∧
    RecoverableContainer (runPlan outOfOrderDaemonPlan s) := by
  rw [outOfOrderDaemonPlan_split, runPlan_append, runPlan_append]
  generalize hPre : runPlan outOfOrderPreRoll s = sPre
  have hRunPre : sPre.daemons.clientDaemonRunning = true := by
    rw [← hPre]
    exact runPlan_preserves_clientRunning outOfOrderPreRoll s outOfOrderPreRoll_no_stop hRunning
  have hResumeAfterRoll :
      ∃ e, (step .rollCheckpointRing sPre).dirEntries .stateResumeRecord = some e ∧
           e.containsSecret = true := by
    dsimp [step]
    split
    · exact daemonInterference_retaints_resume _ hRunPre
    · exact daemonInterference_retaints_resume _ hRunPre
  rcases hResumeAfterRoll with ⟨e, hERes, hESec⟩
  rw [runPlan_cons, runPlan_nil, p0Cmds_preserves_dirEntries]
  refine ⟨⟨e, hERes, hESec⟩, ?_⟩
  left
  exact ⟨.stateResumeRecord, e, hERes, hESec⟩

/-! ### 5. Deleting Snapshots Before Unlinking (`P5` before `P1`) Insufficiency -/

/-- Out-of-order schedule executing `P5` (`DeleteAPFSSnapshots`) prior to `P1` (`PurgeClientArtifacts`). -/
def snapshotBeforeUnlinkPlan : List PrimCmd :=
  p0Cmds ++ p5Cmds ++ p1Cmds ++ p2Cmds ++ p3Cmds ++ p4Cmds ++ p6Cmds

private def snapshotTailPlan : List PrimCmd :=
  (ClientArtifact.all.tail.map PrimCmd.posixUnlink) ++
  p2Cmds ++ p3Cmds ++ p4Cmds ++ p6Cmds

private theorem snapshotBeforeUnlinkPlan_split :
    snapshotBeforeUnlinkPlan =
    (p0Cmds ++ p5Cmds) ++ [.posixUnlink .primaryPayload] ++ snapshotTailPlan := rfl

private theorem snapshotTailPlan_no_delete :
    ∀ c ∈ snapshotTailPlan, c ≠ .deleteAllLocalSnapshots := by
  simp [snapshotTailPlan, ClientArtifact.all, p2Cmds, sanitizeSQLiteStoreCmds,
        p3Cmds, p4Cmds, p6Cmds]

private theorem snapshot_mem_preserved_of_ne_delete (cmd : PrimCmd) (s : SysState)
    (hNe : cmd ≠ .deleteAllLocalSnapshots)
    (sn : ApfsSnapshot) (hMem : sn ∈ s.apfs.snapshots) :
    sn ∈ (step cmd s).apfs.snapshots := by
  cases cmd with
  | deleteAllLocalSnapshots => exact absurd rfl hNe
  | disableShellAndCoreDumps | clearPasteboard | isolateNetwork
  | terminateClientAndQuickLook | disableSpotlightIndexing | verifyZeroOpenFDs
  | destroyEncryptionKeys | coldPowerOff
  | sqliteEnableSecureDelete _ | sqliteDeleteSecretRows _
  | sqliteCheckpointTruncate _ | sqliteRemoveSidecars _
  | eraseSpotlightStore | resetQuickLookCache | purgeDesktopAndRecentCaches
  | purgeBiomeAndAutosave | purgeInputAndShellCaches | emptyTrashBins =>
      exact hMem
  | posixUnlink t =>
      dsimp [step]
      cases s.dirEntries t with
      | none => exact maybeAutoSnapshot_snapshots_mem _ sn hMem
      | some _ =>
          dsimp only []
          apply maybeAutoSnapshot_snapshots_mem
          split <;> exact hMem
  | cowOverwrite t =>
      dsimp [step]
      cases s.dirEntries t <;> exact maybeAutoSnapshot_snapshots_mem _ sn hMem
  | surgicalAblatePlist =>
      dsimp [step]
      cases s.dirEntries .appPreferencesPlist <;> exact maybeAutoSnapshot_snapshots_mem _ sn hMem
  | surgicalCompactStructuredLog =>
      dsimp [step]
      cases s.dirEntries .appActivityLog <;> exact maybeAutoSnapshot_snapshots_mem _ sn hMem
  | sqliteVacuum _ =>
      dsimp [step]
      exact maybeAutoSnapshot_snapshots_mem _ sn hMem
  | bluntWipeSharedStores =>
      exact hMem
  | eraseUnifiedLogs | purgeFSEvents | waitSnapshotReaper
  | purgeSleepAndSwap | reclaimZeroTrimFreeSpace | rollCheckpointRing =>
      dsimp [step]
      split <;> exact hMem

private theorem runPlan_preserves_snapshot_mem (cmds : List PrimCmd) (s : SysState)
    (hNoDel : ∀ c ∈ cmds, c ≠ .deleteAllLocalSnapshots)
    (sn : ApfsSnapshot) (hMem : sn ∈ s.apfs.snapshots) :
    sn ∈ (runPlan cmds s).apfs.snapshots := by
  induction cmds generalizing s with
  | nil => exact hMem
  | cons c cs ih =>
      exact ih (step c s)
        (fun x hx => hNoDel x (List.Mem.tail _ hx))
        (snapshot_mem_preserved_of_ne_delete c s (hNoDel c (List.Mem.head _)) sn hMem)

private theorem p0_p5_preserves_dir_and_tmArmed (s : SysState)
    (hArmed : s.apfs.tmAutoSnapshotArmed = true) :
    (runPlan (p0Cmds ++ p5Cmds) s).dirEntries = s.dirEntries ∧
    (runPlan (p0Cmds ++ p5Cmds) s).apfs.tmAutoSnapshotArmed = true := by
  rw [runPlan_append]
  generalize hs0 : runPlan p0Cmds s = s0
  have hC0 : s0.daemons.clientDaemonRunning = false := by rw [← hs0]; rfl
  have hDir0 : s0.dirEntries = s.dirEntries := by rw [← hs0]; rfl
  have hArm0 : s0.apfs.tmAutoSnapshotArmed = true := by rw [← hs0]; exact hArmed
  dsimp [p5Cmds]
  generalize hs5a : step .deleteAllLocalSnapshots s0 = s5a
  have h5a : s5a.daemons.clientDaemonRunning = false ∧
             s5a.dirEntries = s.dirEntries ∧
             s5a.apfs.tmAutoSnapshotArmed = true := by
    rw [← hs5a]
    dsimp [step]
    split
    · exact ⟨hC0, (daemonInterference_dirEntries_of_not_running _ hC0).trans hDir0, hArm0⟩
    · exact ⟨hC0, (daemonInterference_dirEntries_of_not_running _ hC0).trans hDir0, hArm0⟩
  rcases h5a with ⟨hC5a, hDir5a, hArm5a⟩
  dsimp [step]
  split
  · exact ⟨(daemonInterference_dirEntries_of_not_running _ hC5a).trans hDir5a, hArm5a⟩
  · exact ⟨(daemonInterference_dirEntries_of_not_running _ hC5a).trans hDir5a, hArm5a⟩

/-- **`snapshot_before_unlink_insufficient`**:
    Executing `P5_DeleteAPFSSnapshots` *before* `P1_PurgeClientArtifacts`
    (`snapshotBeforeUnlinkPlan`) on any Time-Machine-armed host where `.primaryPayload`
    and `.sessionBackup` exist leaves `RecoverableContainer` true: APFS CoW activity
    during `P1` creates a local snapshot pinning `.sessionBackup` *after* `P5` has
    already executed, so `P6` cannot reclaim the pinned secret extent. -/
theorem snapshot_before_unlink_insufficient (s : SysState)
    (pExt bExt : ApfsExtent)
    (hArmed : s.apfs.tmAutoSnapshotArmed = true)
    (hPay : s.dirEntries .primaryPayload = some pExt)
    (hBack : s.dirEntries .sessionBackup = some bExt)
    (hBackSec : bExt.containsSecret = true) :
    (∃ sn ∈ (runPlan snapshotBeforeUnlinkPlan s).apfs.snapshots,
      ∃ e ∈ sn.pinnedExtents, e.containsSecret = true) ∧
    RecoverableContainer (runPlan snapshotBeforeUnlinkPlan s) := by
  rw [snapshotBeforeUnlinkPlan_split, runPlan_append, runPlan_append]
  have ⟨hDir5, hArm5⟩ := p0_p5_preserves_dir_and_tmArmed s hArmed
  generalize hs5 : runPlan (p0Cmds ++ p5Cmds) s = s5
  rw [hs5] at hDir5 hArm5
  rw [runPlan_cons, runPlan_nil]
  have hPay5 : s5.dirEntries .primaryPayload = some pExt := by rw [hDir5]; exact hPay
  have hBack5 : s5.dirEntries .sessionBackup = some bExt := by rw [hDir5]; exact hBack
  have hSnapCreated :
      ∃ sn ∈ (step (.posixUnlink .primaryPayload) s5).apfs.snapshots,
        bExt ∈ sn.pinnedExtents := by
    dsimp [step]
    rw [hPay5]
    dsimp only []
    let sBase : SysState :=
      { s5 with
        dirEntries := fun a => if a == .primaryPayload then none else s5.dirEntries a
        os := { s5.os with fseventsGzip := s5.os.fseventsGzip || pExt.containsSecret }
        apfs := if hasAnyOpenFD s5.daemons.openSecretFDs then
                  { s5.apfs with
                    orphanOpenExtents := pExt :: s5.apfs.orphanOpenExtents
                    checkpointRingExtents := pExt :: s5.apfs.checkpointRingExtents }
                else
                  { s5.apfs with
                    unallocatedExtents := pExt :: s5.apfs.unallocatedExtents
                    checkpointRingExtents := pExt :: s5.apfs.checkpointRingExtents } }
    have hArmBase : sBase.apfs.tmAutoSnapshotArmed = true := by
      dsimp [sBase]
      split <;> exact hArm5
    have hMemLive : bExt ∈ liveClientExtents sBase := by
      simp [liveClientExtents, ClientArtifact.all, sBase, hBack5]
    have hAnyLive : anyLiveClientSecret sBase = true := by
      simp [anyLiveClientSecret]
      exact ⟨bExt, hMemLive, hBackSec⟩
    refine ⟨{ snapXid := sBase.apfs.nextSnapXid, pinnedExtents := liveClientExtents sBase }, ?_, hMemLive⟩
    change _ ∈ (maybeAutoSnapshot sBase).apfs.snapshots
    dsimp [maybeAutoSnapshot]
    rw [hArmBase, hAnyLive]
    exact List.Mem.head _
  rcases hSnapCreated with ⟨sn, hSnMem, hBInSn⟩
  generalize hsAfter : step (.posixUnlink .primaryPayload) s5 = sAfter
  rw [hsAfter] at hSnMem
  have hSnFinal : sn ∈ (runPlan snapshotTailPlan sAfter).apfs.snapshots :=
    runPlan_preserves_snapshot_mem snapshotTailPlan sAfter snapshotTailPlan_no_delete sn hSnMem
  refine ⟨⟨sn, hSnFinal, bExt, hBInSn, hBackSec⟩, ?_⟩
  right; right; right; right; left
  left
  exact ⟨sn, hSnFinal, bExt, hBInSn, hBackSec⟩

/-! ### 6. Blunt Whole-Store Wipe Precision Failure (`FP > 0` Collateral Damage) -/

theorem canonicalExposedState_benign :
    BenignStatePreserved canonicalExposedState :=
  ⟨rfl, rfl, rfl⟩

/-- **`blunt_wipe_violates_ablation_precision`**:
    Indiscriminate whole-store deletion (`bluntWipeSharedStores` — deleting entire shared
    SQLite databases, `.plist` preference files, and structured logs rather than performing
    sub-file surgical row/key/frame excision) destroys co-resident benign tenant/user records
    (`benignSqliteRowsIntact = false`, `benignPlistKeysIntact = false`,
    `benignLogEntriesIntact = false`), violating `BenignStatePreserved` (`FP > 0`). -/
theorem blunt_wipe_violates_ablation_precision (s : SysState)
    (_hBenign : BenignStatePreserved s) :
    let s' := step .bluntWipeSharedStores s
    s'.benignSqliteRowsIntact = false ∧
    s'.benignPlistKeysIntact = false ∧
    s'.benignLogEntriesIntact = false ∧
    ¬ BenignStatePreserved s' := by
  refine ⟨rfl, rfl, rfl, ?_⟩
  rintro ⟨hSql, _, _⟩
  cases hSql

/-- Concrete non-vacuity witness showing a host state with intact co-resident benign state
    loses benign records under `bluntWipeSharedStores`. -/
theorem blunt_wipe_precision_counterexample :
    ∃ s : SysState,
      HostBoundaryPreconditions s ∧
      BenignStatePreserved s ∧
      ¬ BenignStatePreserved (step .bluntWipeSharedStores s) :=
  ⟨canonicalExposedState, canonicalExposedState_preconditions, canonicalExposedState_benign,
   (blunt_wipe_violates_ablation_precision canonicalExposedState canonicalExposedState_benign).2.2.2⟩

end Obliterate
