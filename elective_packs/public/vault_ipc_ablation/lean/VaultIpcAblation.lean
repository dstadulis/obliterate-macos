-- SPDX-License-Identifier: MIT
/-
  elective_packs/public/vault_ipc_ablation/lean/VaultIpcAblation.lean
  Formal Lean 4 Surgical Forensic Ablation model & proof for a Multi-Tenant
  Local Cryptographic Key-Vault & UNIX IPC Staging Pipeline (`com.acme.vault-agent`).

  Proves BOTH:
    1. Total Target Obliteration (`FN = 0`, Recall = 100%) across IPC sockets,
       staged keybundles/xattrs, `bplist00` binary string-table slack, append-only
       `.jsonl`/`.jsonl.gz` logs, multi-tenant SQLite rows/WAL/freelists, APFS CoW
       shadow extents, snapshots, and wear-leveled NVMe NAND flash.
    2. Collateral-Free Benign Preservation (`FP = 0`, Precision = 100%) for
       co-resident benign tenant bundles, `bplist00` profile keys, benign audit
       log frames, and benign SQLite rows — whereas blunt `rm -rf` violates
       precision (`blunt_vault_wipe_destroys_benign_tenants`).

  Verified via:
    cd lean && lake env lean ../elective_packs/public/vault_ipc_ablation/lean/VaultIpcAblation.lean
  Invariants:
    - Complete kernel-checked proofs with zero unproven obligations
    - Zero custom `axiom` declarations
-/
import Obliterate

namespace Obliterate.Elective.VaultIpcAblation

open Obliterate

/-- Sub-file state of a binary `bplist00` preference store shared by target and benign sessions:
    naive key deletion clears `taintedSessionKeyPresent` while leaving serialized secret bytes
    in `binaryStringTableSlackTainted` until clean AST re-serialization is performed. -/
structure SharedBplistState where
  taintedSessionKeyPresent : Bool
  binaryStringTableSlackTainted : Bool
  benignProfileKeysIntact : Bool
  backingExtent : ApfsExtent
  deriving DecidableEq, Repr, Inhabited

/-- Sub-file state of active `.jsonl` and rotated `.jsonl.gz` structured audit logs. -/
structure SharedAuditLogState where
  activeJsonlTainted : Bool
  rotatedGzipTainted : Bool
  benignAuditFramesIntact : Bool
  activeExtent : ApfsExtent
  rotatedExtent : ApfsExtent
  deriving DecidableEq, Repr, Inhabited

/-- Sub-file state of the multi-tenant `vault_registry.sqlite` database. -/
structure MultiTenantVaultSQLite where
  db : SQLiteDbState
  benignTenantRowsIntact : Bool
  deriving DecidableEq, Repr, Inhabited

/-- Complete typed state of the `com.acme.vault-agent` multi-tenant subsystem. -/
structure VaultIpcState where
  agentDaemonRunning : Bool
  ipcSocketRingOpen : Bool
  openIpcExtents : List ApfsExtent
  targetStagedKeybundle : Option ApfsExtent
  targetXattrSidecar : Option ApfsExtent
  benignSiblingKeybundleIntact : Bool
  sharedPlist : SharedBplistState
  sharedLogs : SharedAuditLogState
  vaultSQLite : MultiTenantVaultSQLite
  hostQuarantineTokensRegistered : Bool
  nextExtentId : ExtentId
  deriving Inhabited

/-- Quiescence invariant established in `P0_QuiesceAndIsolate`. -/
def VaultIpcQuiesced (m : VaultIpcState) : Prop :=
  m.agentDaemonRunning = false ∧
  m.ipcSocketRingOpen = false ∧
  m.openIpcExtents = []

/-- Target remanence predicate (`FN > 0` iff this holds):
    captures live IPC buffers, staged keybundle/xattr, `bplist00` active keys OR binary
    string-table slack, `.jsonl` OR `.jsonl.gz` tainted frames, multi-tenant SQLite
    rows/freelist/WAL/SHM/extent, and host quarantine token registration. -/
def VaultIpcRecoverable (m : VaultIpcState) : Prop :=
  m.agentDaemonRunning = true ∨
  m.ipcSocketRingOpen = true ∨
  (∃ ext ∈ m.openIpcExtents, ext.containsSecret = true) ∨
  (∃ ext, m.targetStagedKeybundle = some ext ∧ ext.containsSecret = true) ∨
  (∃ ext, m.targetXattrSidecar = some ext ∧ ext.containsSecret = true) ∨
  m.sharedPlist.taintedSessionKeyPresent = true ∨
  m.sharedPlist.binaryStringTableSlackTainted = true ∨
  m.sharedLogs.activeJsonlTainted = true ∨
  m.sharedLogs.rotatedGzipTainted = true ∨
  SQLiteStoreRecoverable m.vaultSQLite.db ∨
  m.hostQuarantineTokensRegistered = false

/-- Co-resident benign tenant integrity invariant (`FP = 0` iff this holds):
    all four shared/sibling benign tenant surfaces remain intact! -/
def VaultBenignIntact (m : VaultIpcState) : Prop :=
  m.benignSiblingKeybundleIntact = true ∧
  m.sharedPlist.benignProfileKeysIntact = true ∧
  m.sharedLogs.benignAuditFramesIntact = true ∧
  m.vaultSQLite.benignTenantRowsIntact = true

/-! ### Contrastive Blunt Wipe vs. Verified Sub-File Surgical Ablation Hooks -/

/-- Blunt whole-directory `rm -rf ~/Library/Application Support/VaultAgent` + plist removal:
    destroys target taint BUT causes catastrophic collateral loss of benign tenant state! -/
def bluntVaultDirectoryWipe (m : VaultIpcState) : VaultIpcState :=
  let cleanExt : ApfsExtent := { id := m.nextExtentId, containsSecret := false }
  { m with
    agentDaemonRunning := false
    ipcSocketRingOpen := false
    openIpcExtents := []
    targetStagedKeybundle := none
    targetXattrSidecar := none
    benignSiblingKeybundleIntact := false
    sharedPlist :=
      { taintedSessionKeyPresent := false
        binaryStringTableSlackTainted := false
        benignProfileKeysIntact := false
        backingExtent := cleanExt }
    sharedLogs :=
      { activeJsonlTainted := false
        rotatedGzipTainted := false
        benignAuditFramesIntact := false
        activeExtent := cleanExt
        rotatedExtent := cleanExt }
    vaultSQLite :=
      { db :=
          { activeRowsTainted := false
            freelistPagesTainted := false
            walFramesTainted := false
            shmIndexTainted := false
            secureDeleteEnabled := true
            backingExtent := cleanExt }
        benignTenantRowsIntact := false }
    hostQuarantineTokensRegistered := true
    nextExtentId := m.nextExtentId + 1 }

/-- `P0_QuiesceAndIsolate` surgical hook:
    Terminates `vault-agentd` via `SIGKILL` and closes UNIX domain IPC sockets/rings
    without touching any benign tenant files or records. -/
def vaultP0Quiesce (m : VaultIpcState) : AblationHookEffect VaultIpcState :=
  { nextModState :=
      { m with
        agentDaemonRunning := false
        ipcSocketRingOpen := false
        openIpcExtents := [] }
  , freedExtents := m.openIpcExtents
  , emittedPathEvents := false }

/-- Collect retired APFS extents replaced during `P1` sub-file CoW rewrites. -/
def collectVaultP1RetiredExtents (m : VaultIpcState) : List ApfsExtent :=
  let kExt := match m.targetStagedKeybundle with | some e => [e] | none => []
  let xExt := match m.targetXattrSidecar with | some e => [e] | none => []
  kExt ++ xExt ++ [m.sharedPlist.backingExtent, m.sharedLogs.activeExtent, m.sharedLogs.rotatedExtent]

/-- `P1_PurgeClientArtifacts` surgical hook:
    - Excises ONLY `targetStagedKeybundle` and `targetXattrSidecar` (preserving `benignSiblingKeybundleIntact`).
    - AST-prunes tainted keys from `sharedPlist` and re-serializes a fresh `bplist00` binary
      string table onto a clean extent (eliminating `binaryStringTableSlackTainted` while
      preserving `benignProfileKeysIntact`).
    - Compacts `activeJsonl` and `rotatedGzip` onto fresh clean extents (preserving `benignAuditFramesIntact`).
    - Realistic TOCTOU failure mode: if `agentDaemonRunning = true`, live `vault-agentd`
      re-flushes dirty IPC state into `sharedPlist` and `sharedLogs`! -/
def vaultP1Purge (m : VaultIpcState) : AblationHookEffect VaultIpcState :=
  let retired := collectVaultP1RetiredExtents m
  let liveTaint := m.agentDaemonRunning
  let newPlistExt : ApfsExtent := { id := m.nextExtentId, containsSecret := liveTaint }
  let newJsonlExt : ApfsExtent := { id := m.nextExtentId + 1, containsSecret := liveTaint }
  let newGzipExt  : ApfsExtent := { id := m.nextExtentId + 2, containsSecret := liveTaint }
  { nextModState :=
      { m with
        targetStagedKeybundle := none
        targetXattrSidecar := none
        sharedPlist :=
          { m.sharedPlist with
            taintedSessionKeyPresent := liveTaint
            binaryStringTableSlackTainted := liveTaint
            backingExtent := newPlistExt }
        sharedLogs :=
          { m.sharedLogs with
            activeJsonlTainted := liveTaint
            rotatedGzipTainted := liveTaint
            activeExtent := newJsonlExt
            rotatedExtent := newGzipExt }
        nextExtentId := m.nextExtentId + 3 }
  , freedExtents := retired
  , emittedPathEvents := true }

/-- `P2_SanitizeSQLiteStores` surgical hook:
    Executes targeted `DELETE WHERE session_id = <target>` under `PRAGMA secure_delete = ON`,
    `wal_checkpoint(TRUNCATE)`, and `VACUUM` onto a fresh extent — eliminating active rows,
    freelist pages, WAL frames, and SHM index while keeping `benignTenantRowsIntact` unchanged! -/
def vaultP2Sanitize (m : VaultIpcState) : AblationHookEffect VaultIpcState :=
  let oldDbExt := m.vaultSQLite.db.backingExtent
  let liveTaint := m.agentDaemonRunning
  let rebuiltDbExt : ApfsExtent := { id := m.nextExtentId, containsSecret := liveTaint }
  { nextModState :=
      { m with
        vaultSQLite :=
          { m.vaultSQLite with
            db :=
              { activeRowsTainted := liveTaint
                freelistPagesTainted := false
                walFramesTainted := liveTaint
                shmIndexTainted := false
                secureDeleteEnabled := true
                backingExtent := rebuiltDbExt } }
        hostQuarantineTokensRegistered := true
        nextExtentId := m.nextExtentId + 1 }
  , freedExtents := [oldDbExt]
  , emittedPathEvents := true }

/-- Canonical `AblationPack` instance for `vault_ipc_ablation`. -/
def vaultIpcAblationPack : AblationPack VaultIpcState where
  name := "vault_ipc_ablation"
  hookedPhases :=
    [ .P0_QuiesceAndIsolate
    , .P1_PurgeClientArtifacts
    , .P2_SanitizeSQLiteStores ]
  moduleQuiesced := VaultIpcQuiesced
  moduleRecoverable := VaultIpcRecoverable
  p0Quiesce := vaultP0Quiesce
  p1Purge := vaultP1Purge
  p2Sanitize := vaultP2Sanitize
  packBenignIntact := VaultBenignIntact

/-! ### Machine-Checked Negative / Precision & Sub-File Depth Counterexamples -/

/-- Realistic initial multi-tenant vault state containing BOTH target secret taint
    and co-resident benign tenant records across all surfaces. -/
def exposedMultiTenantVault : VaultIpcState where
  agentDaemonRunning := true
  ipcSocketRingOpen := true
  openIpcExtents := [{ id := 1, containsSecret := true }]
  targetStagedKeybundle := some { id := 2, containsSecret := true }
  targetXattrSidecar := some { id := 3, containsSecret := true }
  benignSiblingKeybundleIntact := true
  sharedPlist :=
    { taintedSessionKeyPresent := true
      binaryStringTableSlackTainted := true
      benignProfileKeysIntact := true
      backingExtent := { id := 4, containsSecret := true } }
  sharedLogs :=
    { activeJsonlTainted := true
      rotatedGzipTainted := true
      benignAuditFramesIntact := true
      activeExtent := { id := 5, containsSecret := true }
      rotatedExtent := { id := 6, containsSecret := true } }
  vaultSQLite :=
    { db :=
        { activeRowsTainted := true
          freelistPagesTainted := true
          walFramesTainted := true
          shmIndexTainted := true
          secureDeleteEnabled := false
          backingExtent := { id := 7, containsSecret := true } }
      benignTenantRowsIntact := true }
  hostQuarantineTokensRegistered := false
  nextExtentId := 20

/-- **Negative Theorem 1 (`blunt_vault_wipe_destroys_benign_tenants`)**:
    Blunt whole-directory `rm -rf` violates surgical precision (`FP > 0`): even when
    starting from intact co-resident benign tenant records, `bluntVaultDirectoryWipe`
    destroys `VaultBenignIntact`. -/
theorem blunt_vault_wipe_destroys_benign_tenants :
    ∃ m0 : VaultIpcState,
      VaultBenignIntact m0 ∧
      ¬ VaultBenignIntact (bluntVaultDirectoryWipe m0) := by
  refine ⟨exposedMultiTenantVault, ⟨rfl, rfl, rfl, rfl⟩, ?_⟩
  intro hBenign
  cases hBenign.1

/-- **Negative Theorem 2 (`shallow_bplist_and_sqlite_delete_leave_subfile_slack`)**:
    Logical key/row deletion WITHOUT `bplist00` binary string-table re-serialization and
    SQLite `VACUUM` leaves `VaultIpcRecoverable` true (`FN > 0` sub-file remanence). -/
theorem shallow_bplist_and_sqlite_delete_leave_subfile_slack :
    let m0 := (vaultP0Quiesce exposedMultiTenantVault).nextModState
    let mShallow : VaultIpcState :=
      { m0 with
        targetStagedKeybundle := none
        targetXattrSidecar := none
        sharedPlist := { m0.sharedPlist with taintedSessionKeyPresent := false }
        sharedLogs := { m0.sharedLogs with activeJsonlTainted := false }
        vaultSQLite :=
          { m0.vaultSQLite with
            db := { m0.vaultSQLite.db with activeRowsTainted := false } }
        hostQuarantineTokensRegistered := true }
    VaultIpcRecoverable mShallow := by
  right; right; right; right; right; right; left
  rfl

/-- **Negative Theorem 3 (`ablation_without_p0_quiesce_reflushes_ipc`)**:
    Executing `P1` and `P2` surgical ablation while `vault-agentd` remains active (`P0`
    omitted) leaves `VaultIpcRecoverable` true via IPC session re-flush. -/
theorem ablation_without_p0_quiesce_reflushes_ipc :
    ∃ m0 : VaultIpcState,
      let m1 := (vaultP1Purge m0).nextModState
      let m2 := (vaultP2Sanitize m1).nextModState
      VaultIpcRecoverable m2 := by
  refine ⟨exposedMultiTenantVault, ?_⟩
  left; rfl

/-! ### Machine-Checked Positive Soundness & Surgical Precision (`ValidAblationPack`) -/

theorem vault_hooks_upstream :
    ∀ ph ∈ vaultIpcAblationPack.hookedPhases, ph ∈ PhaseId.allowedModuleHookPhases := by
  intro ph hMem
  simp [vaultIpcAblationPack, PhaseId.allowedModuleHookPhases] at hMem ⊢
  exact hMem

theorem vault_p0_establishes_quiesced (m : VaultIpcState) :
    VaultIpcQuiesced (vaultP0Quiesce m).nextModState := by
  exact ⟨rfl, rfl, rfl⟩

theorem vault_p1_preserves_quiesced (m : VaultIpcState) (hQ : VaultIpcQuiesced m) :
    VaultIpcQuiesced (vaultP1Purge m).nextModState := by
  rcases hQ with ⟨hD, hS, hF⟩
  simp [vaultP1Purge, VaultIpcQuiesced, hD, hS, hF]

theorem vault_p2_eliminates_remanence (m : VaultIpcState) (hQ : VaultIpcQuiesced m) :
    ¬ VaultIpcRecoverable (vaultP2Sanitize (vaultP1Purge m).nextModState).nextModState := by
  rcases hQ with ⟨hD, hS, hF⟩
  simp [vaultP1Purge, vaultP2Sanitize, hD, hS, hF, VaultIpcRecoverable, SQLiteStoreRecoverable]

theorem vault_p0_preserves_benign (m : VaultIpcState) (hB : VaultBenignIntact m) :
    VaultBenignIntact (vaultP0Quiesce m).nextModState := by
  exact hB

theorem vault_p1_preserves_benign (m : VaultIpcState) (_hQ : VaultIpcQuiesced m)
    (hB : VaultBenignIntact m) :
    VaultBenignIntact (vaultP1Purge m).nextModState := by
  rcases hB with ⟨b1, b2, b3, b4⟩
  exact ⟨b1, b2, b3, b4⟩

theorem vault_p2_preserves_benign (m : VaultIpcState) (_hQ : VaultIpcQuiesced m)
    (hB : VaultBenignIntact m) :
    VaultBenignIntact (vaultP2Sanitize m).nextModState := by
  rcases hB with ⟨b1, b2, b3, b4⟩
  exact ⟨b1, b2, b3, b4⟩

/-- **Pack Contract Theorem (`vaultIpcAblationPack_valid`)**:
    `vaultIpcAblationPack` satisfies all obligations of `Obliterate.ValidAblationPack`. -/
theorem vaultIpcAblationPack_valid : ValidAblationPack vaultIpcAblationPack where
  hooks_upstream := vault_hooks_upstream
  p0_establishes_quiesced := vault_p0_establishes_quiesced
  p1_preserves_quiesced := vault_p1_preserves_quiesced
  p2_eliminates_remanence := vault_p2_eliminates_remanence
  p0_preserves_benign := vault_p0_preserves_benign
  p1_preserves_benign := vault_p1_preserves_benign
  p2_preserves_benign := vault_p2_preserves_benign

/-- **Top-Level Compositional Soundness & Precision Theorem (`vault_ipc_ablation_sound_and_precise`)**:
    Composing `vaultIpcAblationPack` with `Obliterate` simultaneously guarantees:
    1. **Tier-1 (`runLiveWithAblation`)**: `¬ CompositeAblationRecoverableContainer` (`FN = 0`)
       AND `CompositeBenignPreserved` (`FP = 0`, all pack + host benign records preserved).
    2. **Tier-2 (`runCryptoWithAblation`)**: `¬ CompositeAblationRecoverableContainer ∧
       ¬ CompositeAblationRecoverablePhysicalNAND` (`FN = 0` down to wear-leveled NAND flash)
       AND `CompositeBenignPreserved` (`FP = 0`). -/
theorem vault_ipc_ablation_sound_and_precise
    (m : VaultIpcState) (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (hPackBenign : VaultBenignIntact m)
    (hHostBenign : BenignStatePreserved s) :
    (¬ CompositeAblationRecoverableContainer vaultIpcAblationPack
         (runLiveWithAblation vaultIpcAblationPack m s) ∧
     CompositeBenignPreserved vaultIpcAblationPack
         (runLiveWithAblation vaultIpcAblationPack m s)) ∧
    (¬ CompositeAblationRecoverableContainer vaultIpcAblationPack
         (runCryptoWithAblation vaultIpcAblationPack m s) ∧
     ¬ CompositeAblationRecoverablePhysicalNAND vaultIpcAblationPack
         (runCryptoWithAblation vaultIpcAblationPack m s) ∧
     CompositeBenignPreserved vaultIpcAblationPack
         (runCryptoWithAblation vaultIpcAblationPack m s)) :=
  surgical_ablation_sound_and_precise
    vaultIpcAblationPack vaultIpcAblationPack_valid m s hPre hPackBenign hHostBenign

/-- **Compile-Time `EXCLUDE_P7` Host-Disk Preservation Theorem (`vault_ipc_no_p7_preserves_disk_and_keys`)**:
    Under the `P7`-excluded control flow (`P0`..`P6` via `runLiveWithAblation`),
    `vaultIpcAblationPack` eliminates all container remanence (`FN = 0`), preserves
    pack + host co-resident benign state (`FP = 0`), AND leaves the host machine's
    FileVault Wrapped VEK (`wrappedVekPresent`) and Secure Enclave Media Key
    (`sepMediaKeyPresent`) completely untouched. -/
theorem vault_ipc_no_p7_preserves_disk_and_keys
    (m : VaultIpcState) (s : SysState)
    (hPre : HostBoundaryPreconditions s)
    (hPackBenign : VaultBenignIntact m)
    (hHostBenign : BenignStatePreserved s) :
    let ms' := runLiveWithAblation vaultIpcAblationPack m s
    ¬ CompositeAblationRecoverableContainer vaultIpcAblationPack ms' ∧
    ¬ RecoverableContainer ms'.2 ∧
    ms'.2.keys.wrappedVekPresent = s.keys.wrappedVekPresent ∧
    ms'.2.keys.sepMediaKeyPresent = s.keys.sepMediaKeyPresent ∧
    CompositeBenignPreserved vaultIpcAblationPack ms' ∧
    BenignStatePreserved ms'.2 :=
  verifiedNoP7ControlFlow_preserves_disk_and_keys
    vaultIpcAblationPack vaultIpcAblationPack_valid m s hPre hPackBenign hHostBenign

#print axioms blunt_vault_wipe_destroys_benign_tenants
#print axioms shallow_bplist_and_sqlite_delete_leave_subfile_slack
#print axioms vaultIpcAblationPack_valid
#print axioms vault_ipc_ablation_sound_and_precise
#print axioms vault_ipc_no_p7_preserves_disk_and_keys

end Obliterate.Elective.VaultIpcAblation
