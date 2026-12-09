/-
  Obliterate/Semantics.lean
  Operational semantics `step` and `runPlan` for macOS + APFS + NVMe/SSD + FileVault/SEP,
  modeling APFS Copy-on-Write extent allocation, background daemon re-tainting,
  open-FD orphan vnodes, SQLite WAL/freelist behavior, local snapshots, and key erasure.
-/
import Obliterate.Model

namespace Obliterate

/-- Primitive sanitization and storage operations modeled in the operational semantics. -/
inductive PrimCmd where
  -- P0: Process quiescence, open-FD release, shell/core/network/pasteboard isolation
  | disableShellAndCoreDumps
  | clearPasteboard
  | isolateNetwork
  | terminateClientAndQuickLook
  | disableSpotlightIndexing
  | verifyZeroOpenFDs
  -- P1: Unlink client and payload directory entries (also models standalone POSIX `rm`)
  | posixUnlink (target : ClientArtifact)
  -- Naive user-space overwrite (`shred` / `srm` / `dd`) subject to APFS Copy-on-Write
  | cowOverwrite (target : ClientArtifact)
  -- P2: SQLite store sanitization steps
  | sqliteEnableSecureDelete (store : SQLiteStoreId)
  | sqliteDeleteSecretRows (store : SQLiteStoreId)
  | sqliteCheckpointTruncate (store : SQLiteStoreId)
  | sqliteVacuum (store : SQLiteStoreId)
  | sqliteRemoveSidecars (store : SQLiteStoreId)
  -- Sub-file surgical ablation vs blunt whole-store destruction
  | surgicalAblatePlist
  | surgicalCompactStructuredLog
  | bluntWipeSharedStores
  -- P3: OS index and user-space cache erasure
  | eraseSpotlightStore
  | resetQuickLookCache
  | purgeDesktopAndRecentCaches
  | purgeBiomeAndAutosave
  | purgeInputAndShellCaches
  | emptyTrashBins
  -- P4: Privileged Unified Log and VFS FSEvents erasure
  | eraseUnifiedLogs
  | purgeFSEvents
  -- P5: Privileged APFS local snapshot deletion and asynchronous reaper barrier
  | deleteAllLocalSnapshots
  | waitSnapshotReaper
  -- P6: Privileged VM swap/sleepimage purge, free-space TRIM/zeroing, checkpoint rollover
  | purgeSleepAndSwap
  | reclaimZeroTrimFreeSpace
  | rollCheckpointRing
  -- P7: Cryptographic key destruction (VEK + SEP Media Key) and volatile DRAM power-down
  | destroyEncryptionKeys
  | coldPowerOff
  deriving DecidableEq, Repr, Inhabited

/-- Collect all currently linked client/payload extents in the live APFS directory tree. -/
def liveClientExtents (s : SysState) : List ApfsExtent :=
  ClientArtifact.all.filterMap s.dirEntries

/-- True iff at least one active directory entry references a secret-bearing extent. -/
def anyLiveClientSecret (s : SysState) : Bool :=
  (liveClientExtents s).any (fun e => e.containsSecret)

/-- True iff any SQLite metadata store retains secret traces in rows, WAL, or freelist. -/
def anySQLiteSecret (s : SysState) : Bool :=
  SQLiteStoreId.all.any (fun db =>
    let st := s.sqlite db
    st.activeRowsTainted || st.walFramesTainted || st.freelistPagesTainted)

/-- Gather all extents held open across all modeled daemon file-descriptor tables. -/
def collectAllOpenFDExtents (fds : DaemonId → List ApfsExtent) : List ApfsExtent :=
  fds .clientAppDaemon ++ fds .mds ++ fds .fseventsd ++ fds .quickLookSatellite

/-- True iff any daemon currently holds at least one open file descriptor. -/
def hasAnyOpenFD (fds : DaemonId → List ApfsExtent) : Bool :=
  !(fds .clientAppDaemon).isEmpty ||
  !(fds .mds).isEmpty ||
  !(fds .fseventsd).isEmpty ||
  !(fds .quickLookSatellite).isEmpty

/-- Flatten all pinned extents across a list of APFS local snapshots. -/
def collectSnapshotExtents : List ApfsSnapshot → List ApfsExtent
  | [] => []
  | snap :: rest => snap.pinnedExtents ++ collectSnapshotExtents rest

/-- Automatic local APFS snapshot creation (`com.apple.TimeMachine` / volume churn)
    capturing currently live extents whenever `tmAutoSnapshotArmed` holds during CoW activity. -/
def maybeAutoSnapshot (s : SysState) : SysState :=
  let takeSnap := s.apfs.tmAutoSnapshotArmed && anyLiveClientSecret s
  let snaps' :=
    if takeSnap then
      { snapXid := s.apfs.nextSnapXid, pinnedExtents := liveClientExtents s } :: s.apfs.snapshots
    else
      s.apfs.snapshots
  let nextXid' := if takeSnap then s.apfs.nextSnapXid + 1 else s.apfs.nextSnapXid
  { s with apfs := { s.apfs with nextSnapXid := nextXid', snapshots := snaps' } }

/-- Asynchronous background daemon re-tainting when processes are not quiesced prior to cleanup:
    - Running client daemon flushes `.stateResumeRecord` from in-memory session state.
    - Active `mds` Spotlight indexer re-indexes live client or SQLite metadata.
    - Active `QuickLookSatellite` re-renders `quickLookThumbnails` for live payloads. -/
def daemonInterference (s : SysState) : SysState :=
  let dir' : ClientArtifact → Option ApfsExtent :=
    if s.daemons.clientDaemonRunning then
      fun a =>
        if a == .stateResumeRecord then
          some { id := s.apfs.nextExtentId, containsSecret := true }
        else
          s.dirEntries a
    else
      s.dirEntries
  let nextId' : ExtentId :=
    if s.daemons.clientDaemonRunning then s.apfs.nextExtentId + 1 else s.apfs.nextExtentId
  let hasLiveSec : Bool := s.daemons.clientDaemonRunning || anyLiveClientSecret s
  let spot' : Bool :=
    if s.daemons.mdsIndexingEnabled && (hasLiveSec || anySQLiteSecret s) then
      true
    else
      s.os.spotlightStore
  let ql' : Bool :=
    if s.daemons.quickLookRunning && hasLiveSec then
      true
    else
      s.os.quickLookThumbnails
  { s with
    dirEntries := dir'
    os := { s.os with spotlightStore := spot', quickLookThumbnails := ql' }
    apfs := { s.apfs with nextExtentId := nextId' } }

/-- Single-step operational semantics `step cmd s`. -/
def step (cmd : PrimCmd) (s : SysState) : SysState :=
  match cmd with
  | .disableShellAndCoreDumps =>
      { s with
        daemons := { s.daemons with
          shellHistoryEnabled := false
          coreDumpsEnabled := false } }

  | .clearPasteboard =>
      { s with mem := { s.mem with pasteboardTainted := false } }

  | .isolateNetwork =>
      { s with daemons := { s.daemons with networkOnline := false } }

  | .terminateClientAndQuickLook =>
      let released :=
        s.daemons.openSecretFDs .clientAppDaemon ++
        s.daemons.openSecretFDs .quickLookSatellite
      { s with
        daemons := { s.daemons with
          clientDaemonRunning := false
          quickLookRunning := false
          openSecretFDs := fun d =>
            match d with
            | .clientAppDaemon => []
            | .quickLookSatellite => []
            | other => s.daemons.openSecretFDs other }
        apfs := { s.apfs with
          unallocatedExtents := released ++ s.apfs.unallocatedExtents
          checkpointRingExtents := released ++ s.apfs.checkpointRingExtents } }

  | .disableSpotlightIndexing =>
      let released := s.daemons.openSecretFDs .mds
      { s with
        daemons := { s.daemons with
          mdsIndexingEnabled := false
          openSecretFDs := fun d =>
            if d == .mds then [] else s.daemons.openSecretFDs d }
        apfs := { s.apfs with
          unallocatedExtents := released ++ s.apfs.unallocatedExtents } }

  | .verifyZeroOpenFDs =>
      let released := collectAllOpenFDExtents s.daemons.openSecretFDs ++ s.apfs.orphanOpenExtents
      { s with
        daemons := { s.daemons with openSecretFDs := fun _ => [] }
        apfs := { s.apfs with
          orphanOpenExtents := []
          unallocatedExtents := released ++ s.apfs.unallocatedExtents
          checkpointRingExtents := released ++ s.apfs.checkpointRingExtents } }

  | .posixUnlink target =>
      let sBase :=
        match s.dirEntries target with
        | none => s
        | some ext =>
            let apfs' :=
              if hasAnyOpenFD s.daemons.openSecretFDs then
                { s.apfs with
                  orphanOpenExtents := ext :: s.apfs.orphanOpenExtents
                  checkpointRingExtents := ext :: s.apfs.checkpointRingExtents }
              else
                { s.apfs with
                  unallocatedExtents := ext :: s.apfs.unallocatedExtents
                  checkpointRingExtents := ext :: s.apfs.checkpointRingExtents }
            { s with
              dirEntries := fun a => if a == target then none else s.dirEntries a
              os := { s.os with fseventsGzip := s.os.fseventsGzip || ext.containsSecret }
              apfs := apfs' }
      daemonInterference (maybeAutoSnapshot sBase)

  | .cowOverwrite target =>
      let sBase :=
        match s.dirEntries target with
        | none => s
        | some oldExt =>
            let cleanExt : ApfsExtent := { id := s.apfs.nextExtentId, containsSecret := false }
            let retiredPage : NandPage :=
              { pageId := s.nand.nextPageId
              , containsSecret := oldExt.containsSecret
              , encryptedUnderVEK := s.keys.fileVaultActive
              , inOverProvisionedPool := true }
            { s with
              dirEntries := fun a => if a == target then some cleanExt else s.dirEntries a
              apfs := { s.apfs with
                nextExtentId := s.apfs.nextExtentId + 1
                unallocatedExtents := oldExt :: s.apfs.unallocatedExtents
                checkpointRingExtents := oldExt :: s.apfs.checkpointRingExtents }
              nand := { s.nand with
                nextPageId := s.nand.nextPageId + 1
                pages := retiredPage :: s.nand.pages } }
      daemonInterference (maybeAutoSnapshot sBase)

  | .sqliteEnableSecureDelete store =>
      let cur := s.sqlite store
      let updated := { cur with secureDeleteEnabled := true }
      daemonInterference { s with sqlite := fun db => if db == store then updated else s.sqlite db }

  | .sqliteDeleteSecretRows store =>
      let cur := s.sqlite store
      let updated :=
        if cur.activeRowsTainted then
          { cur with
            activeRowsTainted := false
            freelistPagesTainted := cur.freelistPagesTainted || !cur.secureDeleteEnabled
            walFramesTainted := true
            shmIndexTainted := true }
        else
          cur
      daemonInterference { s with sqlite := fun db => if db == store then updated else s.sqlite db }

  | .sqliteCheckpointTruncate store =>
      let cur := s.sqlite store
      let updated := { cur with walFramesTainted := false }
      daemonInterference { s with sqlite := fun db => if db == store then updated else s.sqlite db }

  | .sqliteVacuum store =>
      let cur := s.sqlite store
      let rebuiltExtent : ApfsExtent :=
        { id := s.apfs.nextExtentId, containsSecret := cur.activeRowsTainted }
      let updated :=
        { cur with
          freelistPagesTainted := false
          backingExtent := rebuiltExtent }
      let sBase :=
        { s with
          sqlite := fun db => if db == store then updated else s.sqlite db
          apfs := { s.apfs with
            nextExtentId := s.apfs.nextExtentId + 1
            unallocatedExtents := cur.backingExtent :: s.apfs.unallocatedExtents
            checkpointRingExtents := cur.backingExtent :: s.apfs.checkpointRingExtents } }
      daemonInterference (maybeAutoSnapshot sBase)

  | .sqliteRemoveSidecars store =>
      let cur := s.sqlite store
      let updated := { cur with walFramesTainted := false, shmIndexTainted := false }
      daemonInterference { s with sqlite := fun db => if db == store then updated else s.sqlite db }

  | .surgicalAblatePlist =>
      let sBase :=
        match s.dirEntries .appPreferencesPlist with
        | none => s
        | some oldExt =>
            let cleanExt : ApfsExtent := { id := s.apfs.nextExtentId, containsSecret := false }
            { s with
              dirEntries := fun a => if a == .appPreferencesPlist then some cleanExt else s.dirEntries a
              apfs := { s.apfs with
                nextExtentId := s.apfs.nextExtentId + 1
                unallocatedExtents := oldExt :: s.apfs.unallocatedExtents
                checkpointRingExtents := oldExt :: s.apfs.checkpointRingExtents } }
      daemonInterference (maybeAutoSnapshot sBase)

  | .surgicalCompactStructuredLog =>
      let sBase :=
        match s.dirEntries .appActivityLog with
        | none => s
        | some oldExt =>
            let cleanExt : ApfsExtent := { id := s.apfs.nextExtentId, containsSecret := false }
            { s with
              dirEntries := fun a => if a == .appActivityLog then some cleanExt else s.dirEntries a
              apfs := { s.apfs with
                nextExtentId := s.apfs.nextExtentId + 1
                unallocatedExtents := oldExt :: s.apfs.unallocatedExtents
                checkpointRingExtents := oldExt :: s.apfs.checkpointRingExtents } }
      daemonInterference (maybeAutoSnapshot sBase)

  | .bluntWipeSharedStores =>
      let wipedExt : ApfsExtent := { id := s.apfs.nextExtentId, containsSecret := false }
      let cleanDb : SQLiteDbState :=
        { activeRowsTainted := false
        , freelistPagesTainted := false
        , walFramesTainted := false
        , shmIndexTainted := false
        , secureDeleteEnabled := true
        , backingExtent := wipedExt }
      daemonInterference
        { s with
          dirEntries := fun a =>
            if a == .appPreferencesPlist || a == .appActivityLog then none else s.dirEntries a
          sqlite := fun _ => cleanDb
          apfs := { s.apfs with nextExtentId := s.apfs.nextExtentId + 1 }
          benign :=
            { benignSqliteRowsIntact := false
            , benignPlistKeysIntact := false
            , benignLogEntriesIntact := false } }

  | .eraseSpotlightStore =>
      let rebuiltTainted :=
        s.daemons.mdsIndexingEnabled && (anyLiveClientSecret s || anySQLiteSecret s)
      daemonInterference { s with os := { s.os with spotlightStore := rebuiltTainted } }

  | .resetQuickLookCache =>
      let regenned := s.daemons.quickLookRunning && anyLiveClientSecret s
      daemonInterference { s with os := { s.os with quickLookThumbnails := regenned } }

  | .purgeDesktopAndRecentCaches =>
      daemonInterference
        { s with os := { s.os with finderDSStore := false, recentItemsSfl := false } }

  | .purgeBiomeAndAutosave =>
      daemonInterference
        { s with os := { s.os with biomeStreams := false, cocoaAutosave := false } }

  | .purgeInputAndShellCaches =>
      let keepHist := s.daemons.shellHistoryEnabled && s.os.shellHistories
      daemonInterference
        { s with os := { s.os with dynamicLexicon := false, shellHistories := keepHist } }

  | .emptyTrashBins =>
      daemonInterference { s with os := { s.os with trashBins := false } }

  | .eraseUnifiedLogs =>
      if s.operatorHasRoot then
        daemonInterference { s with os := { s.os with unifiedLogs := false } }
      else
        daemonInterference s

  | .purgeFSEvents =>
      if s.operatorHasRoot then
        daemonInterference { s with os := { s.os with fseventsGzip := false } }
      else
        daemonInterference s

  | .deleteAllLocalSnapshots =>
      if s.operatorHasRoot then
        let unpinned := collectSnapshotExtents s.apfs.snapshots
        daemonInterference
          { s with
            apfs := { s.apfs with
              snapshots := []
              pendingReaperExtents := unpinned ++ s.apfs.pendingReaperExtents } }
      else
        daemonInterference s

  | .waitSnapshotReaper =>
      if s.operatorHasRoot then
        let reaped := s.apfs.pendingReaperExtents
        daemonInterference
          { s with
            apfs := { s.apfs with
              pendingReaperExtents := []
              unallocatedExtents := reaped ++ s.apfs.unallocatedExtents } }
      else
        daemonInterference s

  | .purgeSleepAndSwap =>
      if s.operatorHasRoot then
        daemonInterference
          { s with mem := { s.mem with sleepimageTainted := false, vmSwapTainted := false } }
      else
        daemonInterference s

  | .reclaimZeroTrimFreeSpace =>
      if s.operatorHasRoot then
        daemonInterference
          { s with
            apfs := { s.apfs with unallocatedExtents := [] }
            nand := { s.nand with pages := s.nand.pages.filter (fun p => p.inOverProvisionedPool) } }
      else
        daemonInterference s

  | .rollCheckpointRing =>
      if s.operatorHasRoot then
        daemonInterference { s with apfs := { s.apfs with checkpointRingExtents := [] } }
      else
        daemonInterference s

  | .destroyEncryptionKeys =>
      { s with
        keys := { s.keys with
          wrappedVekPresent := false
          sepMediaKeyPresent := false } }

  | .coldPowerOff =>
      { s with
        daemons := { s.daemons with
          clientDaemonRunning := false
          quickLookRunning := false
          mdsIndexingEnabled := false
          networkOnline := false }
        mem := { s.mem with
          pasteboardTainted := false
          volatileDramTainted := false }
        keys := { s.keys with vekInDramCache := false } }

/-- Multi-step operational execution of a command sequence. -/
def runPlan : List PrimCmd → SysState → SysState
  | [], s => s
  | cmd :: rest, s => runPlan rest (step cmd s)

@[simp]
theorem runPlan_nil (s : SysState) : runPlan [] s = s := rfl

@[simp]
theorem runPlan_cons (cmd : PrimCmd) (rest : List PrimCmd) (s : SysState) :
    runPlan (cmd :: rest) s = runPlan rest (step cmd s) := rfl

theorem runPlan_append (xs ys : List PrimCmd) (s : SysState) :
    runPlan (xs ++ ys) s = runPlan ys (runPlan xs s) := by
  induction xs generalizing s with
  | nil => rfl
  | cons c cs ih => exact ih (step c s)

/-! ### Canonical Phase Command Lists & Verified Plans -/

def p0Cmds : List PrimCmd :=
  [ .disableShellAndCoreDumps
  , .clearPasteboard
  , .isolateNetwork
  , .terminateClientAndQuickLook
  , .disableSpotlightIndexing
  , .verifyZeroOpenFDs ]

def p1Cmds : List PrimCmd :=
  ClientArtifact.all.map PrimCmd.posixUnlink

def sanitizeSQLiteStoreCmds (store : SQLiteStoreId) : List PrimCmd :=
  [ .sqliteEnableSecureDelete store
  , .sqliteDeleteSecretRows store
  , .sqliteCheckpointTruncate store
  , .sqliteVacuum store
  , .sqliteRemoveSidecars store ]

def p2Cmds : List PrimCmd :=
  sanitizeSQLiteStoreCmds .quarantineEventsV2 ++
  sanitizeSQLiteStoreCmds .knowledgeC ++
  sanitizeSQLiteStoreCmds .quickLookIndex ++
  sanitizeSQLiteStoreCmds .sharedFileList

def p3Cmds : List PrimCmd :=
  [ .eraseSpotlightStore
  , .resetQuickLookCache
  , .purgeDesktopAndRecentCaches
  , .purgeBiomeAndAutosave
  , .purgeInputAndShellCaches
  , .emptyTrashBins ]

def p4Cmds : List PrimCmd :=
  [ .eraseUnifiedLogs
  , .purgeFSEvents ]

def p5Cmds : List PrimCmd :=
  [ .deleteAllLocalSnapshots
  , .waitSnapshotReaper ]

def p6Cmds : List PrimCmd :=
  [ .purgeSleepAndSwap
  , .reclaimZeroTrimFreeSpace
  , .rollCheckpointRing ]

def p7Cmds : List PrimCmd :=
  [ .destroyEncryptionKeys
  , .coldPowerOff ]

/-- Map each canonical `PhaseId` to its verified primitive command sequence. -/
def phaseCmds : PhaseId → List PrimCmd
  | .P0_QuiesceAndIsolate => p0Cmds
  | .P1_PurgeClientArtifacts => p1Cmds
  | .P2_SanitizeSQLiteStores => p2Cmds
  | .P3_PurgeOSIndexesAndCaches => p3Cmds
  | .P4_PurgeSystemLogsAndFSEvents => p4Cmds
  | .P5_DeleteAPFSSnapshots => p5Cmds
  | .P6_ReclaimSwapAndFreeSpace => p6Cmds
  | .P7_CryptographicKeyDestruction => p7Cmds

/-- Execute a list of protocol phases in sequence. -/
def runPhases : List PhaseId → SysState → SysState
  | [], s => s
  | ph :: rest, s => runPhases rest (runPlan (phaseCmds ph) s)

/-- Verified Tier-1 (`live-surgical`) plan (`P0` through `P6`). -/
def verifiedLivePlan : List PrimCmd :=
  p0Cmds ++ p1Cmds ++ p2Cmds ++ p3Cmds ++ p4Cmds ++ p5Cmds ++ p6Cmds

/-- Verified Tier-2 (`crypto-obliterate`) plan (`P0` through `P7`). -/
def verifiedCryptoPlan : List PrimCmd :=
  verifiedLivePlan ++ p7Cmds

/-! ### Elective Module Operational Coupling -/

/-- Apply an elective module's filesystem/APFS side effects to the core `SysState`:
    unlinked or vacuumed module extents enter `unallocatedExtents` and `checkpointRingExtents`,
    and VFS path unlinks append events to `.fseventsd` (`fseventsGzip`). -/
def applyModuleHookEffect {M : Type} (eff : ModuleHookEffect M) (s : SysState) : M × SysState :=
  let sBase : SysState :=
    { s with
      os := { s.os with fseventsGzip := s.os.fseventsGzip || eff.emittedPathEvents }
      apfs := { s.apfs with
        unallocatedExtents := eff.freedExtents ++ s.apfs.unallocatedExtents
        checkpointRingExtents := eff.freedExtents ++ s.apfs.checkpointRingExtents } }
  (eff.nextModState, daemonInterference (maybeAutoSnapshot sBase))

/-- Execute the Tier-1 (`live-surgical`) protocol composed with an `ElectiveModule`
    whose hooks run in `P0`, `P1`, and `P2` upstream of `P3`..`P6`. -/
def runLiveWithModule {M : Type} (mod : ElectiveModule M) (m : M) (s : SysState) : M × SysState :=
  let s0 := runPlan p0Cmds s
  let eff0 := mod.p0Quiesce m
  let s0m := (applyModuleHookEffect eff0 s0).2
  let s1 := runPlan p1Cmds s0m
  let eff1 := mod.p1Purge eff0.nextModState
  let s1m := (applyModuleHookEffect eff1 s1).2
  let s2 := runPlan p2Cmds s1m
  let eff2 := mod.p2Sanitize eff1.nextModState
  let s2m := (applyModuleHookEffect eff2 s2).2
  let sFinal := runPlan (p3Cmds ++ p4Cmds ++ p5Cmds ++ p6Cmds) s2m
  (eff2.nextModState, sFinal)

/-- Execute the Tier-2 (`crypto-obliterate`) protocol composed with an `ElectiveModule`. -/
def runCryptoWithModule {M : Type} (mod : ElectiveModule M) (m : M) (s : SysState) : M × SysState :=
  let (mFinal, sLive) := runLiveWithModule mod m s
  (mFinal, runPlan p7Cmds sLive)

/-- Execute the Tier-1 (`live-surgical`) protocol composed with a Surgical `AblationPack`. -/
def runLiveWithAblation {M : Type} (pack : AblationPack M) (m : M) (s : SysState) : M × SysState :=
  runLiveWithModule pack.toElectiveModule m s

/-- Execute the Tier-2 (`crypto-obliterate`) protocol composed with a Surgical `AblationPack`. -/
def runCryptoWithAblation {M : Type} (pack : AblationPack M) (m : M) (s : SysState) : M × SysState :=
  runCryptoWithModule pack.toElectiveModule m s

/-! ### Core Simplification Lemmas for Quiesced Execution -/

theorem daemonInterference_id_of_quiesced (s : SysState)
    (hClient : s.daemons.clientDaemonRunning = false)
    (hMds : s.daemons.mdsIndexingEnabled = false)
    (hQl : s.daemons.quickLookRunning = false) :
    daemonInterference s = s := by
  simp [daemonInterference, hClient, hMds, hQl]

theorem hasAnyOpenFD_false_of_empty (fds : DaemonId → List ApfsExtent)
    (hEmpty : ∀ d : DaemonId, fds d = []) :
    hasAnyOpenFD fds = false := by
  simp [hasAnyOpenFD, hEmpty .clientAppDaemon, hEmpty .mds, hEmpty .fseventsd, hEmpty .quickLookSatellite]

theorem liveClientExtents_nil_of_all_none (s : SysState)
    (hNone : ∀ a : ClientArtifact, s.dirEntries a = none) :
    liveClientExtents s = [] := by
  simp [liveClientExtents, ClientArtifact.all, hNone]

theorem anyLiveClientSecret_false_of_all_none (s : SysState)
    (hNone : ∀ a : ClientArtifact, s.dirEntries a = none) :
    anyLiveClientSecret s = false := by
  simp [anyLiveClientSecret, liveClientExtents_nil_of_all_none s hNone]

theorem maybeAutoSnapshot_id_of_all_none (s : SysState)
    (hNone : ∀ a : ClientArtifact, s.dirEntries a = none) :
    maybeAutoSnapshot s = s := by
  simp [maybeAutoSnapshot, anyLiveClientSecret_false_of_all_none s hNone]

end Obliterate
