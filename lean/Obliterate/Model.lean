/-
  Obliterate/Model.lean
  Typed state-machine model of macOS + APFS + NVMe/SSD + FileVault/SEP
  for formal storage sanitization and data-remanence verification.
-/

namespace Obliterate

/-- Assurance tiers corresponding to the container and physical-media models. -/
inductive Tier where
  | liveSurgical
  | cryptoObliterate
  deriving DecidableEq, Repr, Inhabited

namespace Tier

def asString : Tier → String
  | .liveSurgical => "live-surgical"
  | .cryptoObliterate => "crypto-obliterate"

end Tier

/-- Canonical 8-phase sanitization protocol identifiers (`P0`..`P7`). -/
inductive PhaseId where
  | P0_QuiesceAndIsolate
  | P1_PurgeClientArtifacts
  | P2_SanitizeSQLiteStores
  | P3_PurgeOSIndexesAndCaches
  | P4_PurgeSystemLogsAndFSEvents
  | P5_DeleteAPFSSnapshots
  | P6_ReclaimSwapAndFreeSpace
  | P7_CryptographicKeyDestruction
  deriving DecidableEq, Repr, Inhabited

namespace PhaseId

def order : PhaseId → Nat
  | .P0_QuiesceAndIsolate => 0
  | .P1_PurgeClientArtifacts => 1
  | .P2_SanitizeSQLiteStores => 2
  | .P3_PurgeOSIndexesAndCaches => 3
  | .P4_PurgeSystemLogsAndFSEvents => 4
  | .P5_DeleteAPFSSnapshots => 5
  | .P6_ReclaimSwapAndFreeSpace => 6
  | .P7_CryptographicKeyDestruction => 7

def idString : PhaseId → String
  | .P0_QuiesceAndIsolate => "P0_QuiesceAndIsolate"
  | .P1_PurgeClientArtifacts => "P1_PurgeClientArtifacts"
  | .P2_SanitizeSQLiteStores => "P2_SanitizeSQLiteStores"
  | .P3_PurgeOSIndexesAndCaches => "P3_PurgeOSIndexesAndCaches"
  | .P4_PurgeSystemLogsAndFSEvents => "P4_PurgeSystemLogsAndFSEvents"
  | .P5_DeleteAPFSSnapshots => "P5_DeleteAPFSSnapshots"
  | .P6_ReclaimSwapAndFreeSpace => "P6_ReclaimSwapAndFreeSpace"
  | .P7_CryptographicKeyDestruction => "P7_CryptographicKeyDestruction"

def tier : PhaseId → Tier
  | .P7_CryptographicKeyDestruction => .cryptoObliterate
  | _ => .liveSurgical

/-- Canonical causal dependency graph across phases `P0`..`P7`. -/
def dependsOn : PhaseId → List PhaseId
  | .P0_QuiesceAndIsolate => []
  | .P1_PurgeClientArtifacts => [.P0_QuiesceAndIsolate]
  | .P2_SanitizeSQLiteStores => [.P1_PurgeClientArtifacts]
  | .P3_PurgeOSIndexesAndCaches => [.P1_PurgeClientArtifacts, .P2_SanitizeSQLiteStores]
  | .P4_PurgeSystemLogsAndFSEvents =>
      [.P1_PurgeClientArtifacts, .P2_SanitizeSQLiteStores, .P3_PurgeOSIndexesAndCaches]
  | .P5_DeleteAPFSSnapshots =>
      [ .P1_PurgeClientArtifacts
      , .P2_SanitizeSQLiteStores
      , .P3_PurgeOSIndexesAndCaches
      , .P4_PurgeSystemLogsAndFSEvents ]
  | .P6_ReclaimSwapAndFreeSpace => [.P5_DeleteAPFSSnapshots]
  | .P7_CryptographicKeyDestruction => [.P6_ReclaimSwapAndFreeSpace]

def liveSequence : List PhaseId :=
  [ .P0_QuiesceAndIsolate
  , .P1_PurgeClientArtifacts
  , .P2_SanitizeSQLiteStores
  , .P3_PurgeOSIndexesAndCaches
  , .P4_PurgeSystemLogsAndFSEvents
  , .P5_DeleteAPFSSnapshots
  , .P6_ReclaimSwapAndFreeSpace ]

def cryptoSequence : List PhaseId :=
  liveSequence ++ [.P7_CryptographicKeyDestruction]

/-- Phases in which elective application modules are permitted to register hooks. -/
def allowedModuleHookPhases : List PhaseId :=
  [ .P0_QuiesceAndIsolate
  , .P1_PurgeClientArtifacts
  , .P2_SanitizeSQLiteStores ]

end PhaseId

/-- Generic user-space payload and application artifact categories on macOS. -/
inductive ClientArtifact where
  | primaryPayload      -- Target sensitive payload file in user workspace
  | partialStaging      -- Incomplete transfer or staging temporary file
  | transferDescriptor  -- Transfer metadata descriptor file
  | sessionBackup       -- Application session backup metadata archive
  | stateResumeRecord   -- Application state checkpoint / resume record
  | appActivityLog      -- Application diagnostic / activity log
  | appPrimaryConfig    -- Application configuration file
  | appStateConfig      -- Application runtime data configuration file
  | appPreferencesPlist -- ~/Library/Preferences application .plist
  | appCacheBundle      -- ~/Library/Caches application bundle
  | appSavedState       -- ~/Library/Saved Application State bundle
  deriving DecidableEq, Repr, Inhabited

namespace ClientArtifact

def all : List ClientArtifact :=
  [ .primaryPayload
  , .partialStaging
  , .transferDescriptor
  , .sessionBackup
  , .stateResumeRecord
  , .appActivityLog
  , .appPrimaryConfig
  , .appStateConfig
  , .appPreferencesPlist
  , .appCacheBundle
  , .appSavedState ]

theorem mem_all (a : ClientArtifact) : a ∈ all := by
  cases a <;> decide

end ClientArtifact

/-- Background services capable of holding open file descriptors or re-indexing data. -/
inductive DaemonId where
  | clientAppDaemon
  | mds
  | fseventsd
  | quickLookSatellite
  deriving DecidableEq, Repr, Inhabited

namespace DaemonId

def all : List DaemonId :=
  [.clientAppDaemon, .mds, .fseventsd, .quickLookSatellite]

theorem mem_all (d : DaemonId) : d ∈ all := by
  cases d <;> decide

end DaemonId

/-- macOS SQLite metadata stores recording file provenance, usage, and previews. -/
inductive SQLiteStoreId where
  | quarantineEventsV2   -- com.apple.LaunchServices.QuarantineEventsV2
  | knowledgeC           -- ~/Library/Application Support/Knowledge/knowledgeC.db
  | quickLookIndex       -- com.apple.QuickLook.thumbnailcache/index.sqlite
  | sharedFileList       -- LaunchServices sharedfilelist SQLite backing
  deriving DecidableEq, Repr, Inhabited

namespace SQLiteStoreId

def all : List SQLiteStoreId :=
  [.quarantineEventsV2, .knowledgeC, .quickLookIndex, .sharedFileList]

theorem mem_all (db : SQLiteStoreId) : db ∈ all := by
  cases db <;> decide

end SQLiteStoreId

/-- Identifier for an allocated or historical APFS physical container extent. -/
abbrev ExtentId := Nat

/-- Physical block extent tracked by the APFS Copy-on-Write object map (`omap`). -/
structure ApfsExtent where
  id : ExtentId
  containsSecret : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Point-in-time APFS local snapshot pinning extents live at transaction `snapXid`. -/
structure ApfsSnapshot where
  snapXid : Nat
  pinnedExtents : List ApfsExtent
  deriving DecidableEq, Repr, Inhabited

/-- Physical NAND flash page managed by the SSD/NVMe Flash Translation Layer (FTL). -/
structure NandPage where
  pageId : Nat
  containsSecret : Bool
  encryptedUnderVEK : Bool
  inOverProvisionedPool : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Internal B-tree, freelist, WAL, and sidecar state of a SQLite database on APFS. -/
structure SQLiteDbState where
  activeRowsTainted : Bool
  freelistPagesTainted : Bool
  walFramesTainted : Bool
  shmIndexTainted : Bool
  secureDeleteEnabled : Bool
  backingExtent : ApfsExtent
  deriving DecidableEq, Repr, Inhabited

/-- Remanence predicate for a SQLite store (active cells, freelist, WAL, SHM, or extent). -/
def SQLiteStoreRecoverable (db : SQLiteDbState) : Prop :=
  db.activeRowsTainted = true ∨
  db.freelistPagesTainted = true ∨
  db.walFramesTainted = true ∨
  db.shmIndexTainted = true ∨
  db.backingExtent.containsSecret = true

/-- Cleanliness predicate for a SQLite store. -/
def SQLiteStoreClean (db : SQLiteDbState) : Prop :=
  db.activeRowsTainted = false ∧
  db.freelistPagesTainted = false ∧
  db.walFramesTainted = false ∧
  db.shmIndexTainted = false ∧
  db.backingExtent.containsSecret = false

/-- Runtime daemon, open file-descriptor, shell, and network isolation state. -/
structure DaemonEnvState where
  clientDaemonRunning : Bool
  quickLookRunning : Bool
  mdsIndexingEnabled : Bool
  shellHistoryEnabled : Bool
  coreDumpsEnabled : Bool
  networkOnline : Bool
  openSecretFDs : DaemonId → List ApfsExtent
  deriving Inhabited

/-- macOS subsystem indexes, caches, logs, and VFS event streams. -/
structure OSArtifactsState where
  spotlightStore : Bool        -- /.Spotlight-V100 inverted metadata/content index
  quickLookThumbnails : Bool   -- QuickLook thumbnails.data rendered cache
  finderDSStore : Bool         -- .DS_Store directory view records
  recentItemsSfl : Bool        -- .sfl2 / .sfl3 Recent Items archives
  biomeStreams : Bool          -- Biome activity & intent streams
  cocoaAutosave : Bool         -- Saved Application State / Cocoa Autosave bundles
  dynamicLexicon : Bool        -- Keyboard / Spelling dynamic lexicon cache
  shellHistories : Bool        -- Interactive shell history & session files
  trashBins : Bool             -- Per-user ~/.Trash and volume /.Trashes
  unifiedLogs : Bool           -- tracev3 Unified Logs & DiagnosticReports
  fseventsGzip : Bool          -- /.fseventsd gzipped VFS path-event logs
  deriving DecidableEq, Repr, Inhabited

/-- APFS Copy-on-Write container, local snapshot, reaper, and checkpoint ring state. -/
structure ApfsContainerState where
  nextExtentId : ExtentId
  nextSnapXid : Nat
  snapshots : List ApfsSnapshot
  pendingReaperExtents : List ApfsExtent
  unallocatedExtents : List ApfsExtent
  orphanOpenExtents : List ApfsExtent
  checkpointRingExtents : List ApfsExtent
  tmAutoSnapshotArmed : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Volatile DRAM, NSPasteboard, hibernation sleepimage, and VM swap state. -/
structure MemorySwapState where
  pasteboardTainted : Bool
  sleepimageTainted : Bool
  vmSwapTainted : Bool
  volatileDramTainted : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Physical NVMe/SSD flash page pool including FTL wear-leveled/over-provisioned pages. -/
structure NandState where
  nextPageId : Nat
  pages : List NandPage
  deriving DecidableEq, Repr, Inhabited

/-- FileVault + Secure Enclave Processor (SEP) cryptographic key hierarchy.
    Unwrapping on-disk XTS-AES volume keys requires `wrappedVekPresent`,
    `sepMediaKeyPresent` (hardware-bound SEP Media Key), and `kekPresent`
    (derived from user credentials / Recovery Key + SEP UID), unless an unwrapped
    VEK remains cached in volatile memory (`vekInDramCache`). -/
structure KeyHierarchy where
  fileVaultActive : Bool
  kekPresent : Bool
  sepMediaKeyPresent : Bool
  wrappedVekPresent : Bool
  vekInDramCache : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Availability of the APFS Volume Encryption Key (VEK). -/
def VEKRecoverable (k : KeyHierarchy) : Prop :=
  k.vekInDramCache = true ∨
  (k.wrappedVekPresent = true ∧ k.sepMediaKeyPresent = true ∧ k.kekPresent = true)

/-- Off-host replication boundary prior to network/sync isolation in `P0`. -/
structure ExternalBoundary where
  preIsolationPeerSync : Bool       -- Remote network peer observed payload blocks prior to P0
  iCloudDriveSynced : Bool          -- CloudDocs synced target directory prior to P0
  externalTimeMachineSynced : Bool  -- External backup volume captured pre-sanitization state
  deriving DecidableEq, Repr, Inhabited

/-- Whether sensitive material crossed the host boundary prior to `P0` isolation. -/
def ExternalBoundaryCompromised (e : ExternalBoundary) : Prop :=
  e.preIsolationPeerSync = true ∨
  e.iCloudDriveSynced = true ∨
  e.externalTimeMachineSynced = true

/-- Cleanliness predicate for the off-host replication boundary. -/
def ExternalBoundaryClean (e : ExternalBoundary) : Prop :=
  e.preIsolationPeerSync = false ∧
  e.iCloudDriveSynced = false ∧
  e.externalTimeMachineSynced = false

/-- Co-resident non-target tenant/user state sharing SQLite tables, binary `.plist`
    preference domains, and structured append-only logs with target-tainted records. -/
structure BenignCoResidentState where
  benignSqliteRowsIntact : Bool
  benignPlistKeysIntact : Bool
  benignLogEntriesIntact : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Complete composite state of the macOS + APFS + SSD + FileVault system. -/
structure SysState where
  operatorHasRoot : Bool
  dirEntries : ClientArtifact → Option ApfsExtent
  daemons : DaemonEnvState
  sqlite : SQLiteStoreId → SQLiteDbState
  os : OSArtifactsState
  apfs : ApfsContainerState
  mem : MemorySwapState
  nand : NandState
  keys : KeyHierarchy
  external : ExternalBoundary
  benign : BenignCoResidentState :=
    { benignSqliteRowsIntact := true
    , benignPlistKeysIntact := true
    , benignLogEntriesIntact := true }
  deriving Inhabited

abbrev SysState.benignSqliteRowsIntact (s : SysState) : Bool :=
  s.benign.benignSqliteRowsIntact

abbrev SysState.benignPlistKeysIntact (s : SysState) : Bool :=
  s.benign.benignPlistKeysIntact

abbrev SysState.benignLogEntriesIntact (s : SysState) : Bool :=
  s.benign.benignLogEntriesIntact

/-- Surgical precision invariant (`FP = 0`): all co-resident benign SQLite rows,
    binary/XML `.plist` keys, and structured log entries remain intact. -/
def BenignStatePreserved (s : SysState) : Prop :=
  s.benign.benignSqliteRowsIntact = true ∧
  s.benign.benignPlistKeysIntact = true ∧
  s.benign.benignLogEntriesIntact = true

/-- FileVault XTS-AES inception invariant: FileVault is active and every secret-bearing
    physical NAND page was encrypted under the volume's VEK at write time. -/
def FileVaultEncryptedFromInception (s : SysState) : Prop :=
  s.keys.fileVaultActive = true ∧
  ∀ p ∈ s.nand.pages, p.containsSecret = true → p.encryptedUnderVEK = true

/-- Host-boundary preconditions:
    1. Root privilege (`euid = 0`) for system logs, `.fseventsd`, APFS snapshots, and VM swap.
    2. FileVault XTS-AES active since before secret arrival on flash media.
    3. No off-host replication prior to `P0` isolation. -/
def HostBoundaryPreconditions (s : SysState) : Prop :=
  s.operatorHasRoot = true ∧
  FileVaultEncryptedFromInception s ∧
  ExternalBoundaryClean s.external

/-! ### Formal Data-Remanence Predicates -/

/-- Sensitive data recoverable from an active POSIX/APFS directory entry. -/
def ActiveFilesRecoverable (s : SysState) : Prop :=
  ∃ a : ClientArtifact, ∃ ext : ApfsExtent,
    s.dirEntries a = some ext ∧ ext.containsSecret = true

/-- Sensitive data recoverable from open daemon file descriptors or orphan unlinked vnodes. -/
def OpenFDsRecoverable (s : SysState) : Prop :=
  (∃ d : DaemonId, ∃ ext ∈ s.daemons.openSecretFDs d, ext.containsSecret = true) ∨
  (∃ ext ∈ s.apfs.orphanOpenExtents, ext.containsSecret = true)

/-- Sensitive data recoverable from SQLite active rows, B-tree freelists, WALs, SHM, or extents. -/
def SQLiteRecoverable (s : SysState) : Prop :=
  ∃ db : SQLiteStoreId, SQLiteStoreRecoverable (s.sqlite db)

/-- Sensitive data recoverable from Spotlight, QuickLook, Finder, Biome, Autosave, Lexicon, History, Trash, Logs, or FSEvents. -/
def OSArtifactsRecoverable (s : SysState) : Prop :=
  s.os.spotlightStore = true ∨
  s.os.quickLookThumbnails = true ∨
  s.os.finderDSStore = true ∨
  s.os.recentItemsSfl = true ∨
  s.os.biomeStreams = true ∨
  s.os.cocoaAutosave = true ∨
  s.os.dynamicLexicon = true ∨
  s.os.shellHistories = true ∨
  s.os.trashBins = true ∨
  s.os.unifiedLogs = true ∨
  s.os.fseventsGzip = true

/-- Sensitive data recoverable from APFS local snapshots, reaper queue, unallocated CoW blocks, or `nx_superblock` ring. -/
def ApfsContainerRecoverable (s : SysState) : Prop :=
  (∃ snap ∈ s.apfs.snapshots, ∃ ext ∈ snap.pinnedExtents, ext.containsSecret = true) ∨
  (∃ ext ∈ s.apfs.pendingReaperExtents, ext.containsSecret = true) ∨
  (∃ ext ∈ s.apfs.unallocatedExtents, ext.containsSecret = true) ∨
  (∃ ext ∈ s.apfs.checkpointRingExtents, ext.containsSecret = true)

/-- Sensitive data recoverable from live pasteboard, `/var/vm/sleepimage`, or `/var/vm/swapfile*`. -/
def SwapOrPasteboardRecoverable (s : SysState) : Prop :=
  s.mem.pasteboardTainted = true ∨
  s.mem.sleepimageTainted = true ∨
  s.mem.vmSwapTainted = true

/-- **Tier-1 Remanence Predicate (`RecoverableContainer`)**:
    Logical + raw unlocked APFS container inspection across active files, open FDs,
    SQLite tables/freelists/WALs, OS caches/indexes/logs/FSEvents, APFS snapshots,
    reaper queues, unallocated CoW container extents, `nx_superblock` checkpoint rings,
    pasteboard, hibernation images, and swapfiles. -/
def RecoverableContainer (s : SysState) : Prop :=
  ActiveFilesRecoverable s ∨
  OpenFDsRecoverable s ∨
  SQLiteRecoverable s ∨
  OSArtifactsRecoverable s ∨
  ApfsContainerRecoverable s ∨
  SwapOrPasteboardRecoverable s

/-- **Tier-2 Remanence Predicate (`RecoverablePhysicalNAND`)**:
    Physical NAND flash media + controller over-provisioning inspection, volatile DRAM
    inspection, and off-host boundary correlation, gated by cryptographic availability
    of the XTS-AES VEK & SEP Media Key. -/
def RecoverablePhysicalNAND (s : SysState) : Prop :=
  (RecoverableContainer s ∧ VEKRecoverable s.keys) ∨
  s.mem.volatileDramTainted = true ∨
  (∃ p ∈ s.nand.pages, p.containsSecret = true ∧
    (p.encryptedUnderVEK = false ∨ VEKRecoverable s.keys)) ∨
  ExternalBoundaryCompromised s.external

/-! ### Pluggable Elective Remediation Module Interface -/

/-- Outcome of an elective module phase hook interacting with APFS and VFS metadata:
    `nextModState` is the updated module state, `freedExtents` are APFS CoW extents
    unlinked or replaced (transferred to `apfs.unallocatedExtents` & `checkpointRingExtents`),
    and `emittedPathEvents` records whether VFS path unlinks appended entries to `.fseventsd`. -/
structure ModuleHookEffect (M : Type) where
  nextModState : M
  freedExtents : List ApfsExtent
  emittedPathEvents : Bool
  deriving Repr

/-- Abstract contract for an elective application remediation pack (`elective_packs/<name>/`).
    Hooks are restricted to upstream phases (`P0`, `P1`, `P2`) so that all CoW unallocated
    extents, snapshots, and `.fseventsd` records generated by module cleanup are swept by
    downstream core phases `P4`..`P7`. -/
structure ElectiveModule (M : Type) where
  name : String
  hookedPhases : List PhaseId
  moduleQuiesced : M → Prop
  moduleRecoverable : M → Prop
  p0Quiesce : M → ModuleHookEffect M
  p1Purge : M → ModuleHookEffect M
  p2Sanitize : M → ModuleHookEffect M

/-- Well-formedness and local soundness contract for an `ElectiveModule`. -/
structure ValidElectiveModule {M : Type} (mod : ElectiveModule M) : Prop where
  hooks_upstream :
    ∀ ph ∈ mod.hookedPhases, ph ∈ PhaseId.allowedModuleHookPhases
  p0_establishes_quiesced :
    ∀ m : M, mod.moduleQuiesced (mod.p0Quiesce m).nextModState
  p1_preserves_quiesced :
    ∀ m : M, mod.moduleQuiesced m → mod.moduleQuiesced (mod.p1Purge m).nextModState
  p2_eliminates_remanence :
    ∀ m : M, mod.moduleQuiesced m →
      ¬ mod.moduleRecoverable (mod.p2Sanitize (mod.p1Purge m).nextModState).nextModState

/-- Composite Tier-1 remanence predicate combining core container state and elective module `M`. -/
def CompositeRecoverableContainer {M : Type} (mod : ElectiveModule M) (ms : M × SysState) : Prop :=
  mod.moduleRecoverable ms.1 ∨ RecoverableContainer ms.2

/-- Composite Tier-2 physical NAND remanence predicate combining core state and elective module `M`. -/
def CompositeRecoverablePhysicalNAND {M : Type} (mod : ElectiveModule M) (ms : M × SysState) : Prop :=
  (mod.moduleRecoverable ms.1 ∧ VEKRecoverable ms.2.keys) ∨
  RecoverablePhysicalNAND ms.2

/-! ### Surgical Forensic Ablation Pack Interface (`AblationPack` — Scope, Depth, Precision, Accuracy) -/

/-- Alias for hook effects emitted by surgical ablation packs. -/
abbrev AblationHookEffect := ModuleHookEffect

/-- Surgical Forensic Ablation Pack (`elective_packs/<public|private>/<name>/`),
    extending `ElectiveModule` with a co-resident benign-state invariant `packBenignIntact`
    to prove collateral-free sub-file precision (`FP = 0`) alongside total target erasure (`FN = 0`). -/
structure AblationPack (M : Type) extends ElectiveModule M where
  packBenignIntact : M → Prop

/-- Soundness and surgical-precision contract for an `AblationPack`:
    1. Satisfies `ValidElectiveModule` (upstream `P0..P2` hooks, `P0` quiescence, `FN = 0` target erasure).
    2. Preserves all co-resident benign records (`packBenignIntact`) across `P0`, `P1`, and `P2` (`FP = 0`). -/
structure ValidAblationPack {M : Type} (pack : AblationPack M) : Prop
    extends ValidElectiveModule pack.toElectiveModule where
  p0_preserves_benign :
    ∀ m : M, pack.packBenignIntact m →
      pack.packBenignIntact (pack.p0Quiesce m).nextModState
  p1_preserves_benign :
    ∀ m : M, pack.moduleQuiesced m → pack.packBenignIntact m →
      pack.packBenignIntact (pack.p1Purge m).nextModState
  p2_preserves_benign :
    ∀ m : M, pack.moduleQuiesced m → pack.packBenignIntact m →
      pack.packBenignIntact (pack.p2Sanitize m).nextModState

/-- Composite Tier-1 remanence predicate for an `AblationPack`. -/
def CompositeAblationRecoverableContainer {M : Type}
    (pack : AblationPack M) (ms : M × SysState) : Prop :=
  CompositeRecoverableContainer pack.toElectiveModule ms

/-- Composite Tier-2 physical NAND remanence predicate for an `AblationPack`. -/
def CompositeAblationRecoverablePhysicalNAND {M : Type}
    (pack : AblationPack M) (ms : M × SysState) : Prop :=
  CompositeRecoverablePhysicalNAND pack.toElectiveModule ms

/-- Composite precision predicate (`FP = 0`) asserting both pack-level and host-level
    co-resident benign records remain completely intact. -/
def CompositeBenignPreserved {M : Type}
    (pack : AblationPack M) (ms : M × SysState) : Prop :=
  pack.packBenignIntact ms.1 ∧ BenignStatePreserved ms.2

end Obliterate
