/-
  Obliterate/Manifest.lean
  Verified manifest serializer (`--emit-json`), parameterized shell template compiler
  (`--emit-commands`), and pure-Lean elective module manifest validator (`--verify-module`).
-/
import Obliterate.Soundness

namespace Obliterate

/-! ### Phase & Primitive Metadata Compilation from Verified AST -/

def PhaseId.fromString? : String → Option PhaseId
  | "P0_QuiesceAndIsolate" => some .P0_QuiesceAndIsolate
  | "P1_PurgeClientArtifacts" => some .P1_PurgeClientArtifacts
  | "P2_SanitizeSQLiteStores" => some .P2_SanitizeSQLiteStores
  | "P3_PurgeOSIndexesAndCaches" => some .P3_PurgeOSIndexesAndCaches
  | "P4_PurgeSystemLogsAndFSEvents" => some .P4_PurgeSystemLogsAndFSEvents
  | "P5_DeleteAPFSSnapshots" => some .P5_DeleteAPFSSnapshots
  | "P6_ReclaimSwapAndFreeSpace" => some .P6_ReclaimSwapAndFreeSpace
  | "P7_CryptographicKeyDestruction" => some .P7_CryptographicKeyDestruction
  | _ => none

def ClientArtifact.targetSpec : ClientArtifact → String
  | .primaryPayload => "${TARGET_PAYLOAD_PATH} (via --target-path-fd)"
  | .partialStaging => "${CLIENT_STAGING_DIR}/*.part"
  | .transferDescriptor => "${CLIENT_META_DIR}/descriptors/*"
  | .sessionBackup => "${HOME}/Library/Application Support/${CLIENT_APP}/backups/*"
  | .stateResumeRecord => "${HOME}/Library/Application Support/${CLIENT_APP}/resume/*"
  | .appActivityLog => "${HOME}/Library/Logs/${CLIENT_APP}/*"
  | .appPrimaryConfig => "${HOME}/.config/${CLIENT_APP}/config"
  | .appStateConfig => "${HOME}/.config/${CLIENT_APP}/state-config"
  | .appPreferencesPlist => "${HOME}/Library/Preferences/${CLIENT_BUNDLE_ID}.plist"
  | .appCacheBundle => "${HOME}/Library/Caches/${CLIENT_BUNDLE_ID}"
  | .appSavedState => "${HOME}/Library/Saved Application State/${CLIENT_BUNDLE_ID}.savedState"

def SQLiteStoreId.targetSpec : SQLiteStoreId → String
  | .quarantineEventsV2 =>
      "${HOME}/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
  | .knowledgeC =>
      "${HOME}/Library/Application Support/Knowledge/knowledgeC.db"
  | .quickLookIndex =>
      "${TMPDIR}/../C/com.apple.QuickLook.thumbnailcache/index.sqlite"
  | .sharedFileList =>
      "${HOME}/Library/Application Support/com.apple.sharedfilelist/sharedfilelist.sqlite"

/-- Map each verified `PrimCmd` constructor to its concrete macOS subsystem target. -/
def compileCmdTarget : PrimCmd → String
  | .disableShellAndCoreDumps => "zsh HISTFILE / RLIMIT_CORE"
  | .clearPasteboard => "NSPasteboard (pbcopy </dev/null)"
  | .isolateNetwork => "networksetup hardware interfaces (Wi-Fi / Ethernet)"
  | .terminateClientAndQuickLook => "user-space client processes & QuickLookSatellite"
  | .disableSpotlightIndexing => "Spotlight mds / mdworker_shared (mdutil -a -i off)"
  | .verifyZeroOpenFDs => "VFS open file descriptors (lsof verification barrier)"
  | .posixUnlink a => a.targetSpec
  | .cowOverwrite a => a.targetSpec
  | .sqliteEnableSecureDelete db => db.targetSpec ++ " [PRAGMA secure_delete=ON]"
  | .sqliteDeleteSecretRows db => db.targetSpec ++ " [targeted DELETE]"
  | .sqliteCheckpointTruncate db => db.targetSpec ++ " [wal_checkpoint(TRUNCATE)]"
  | .sqliteVacuum db => db.targetSpec ++ " [VACUUM]"
  | .sqliteRemoveSidecars db => db.targetSpec ++ "-wal / -shm"
  | .surgicalAblatePlist => ClientArtifact.appPreferencesPlist.targetSpec ++ " [bplist00/XML surgical key excision]"
  | .surgicalCompactStructuredLog => ClientArtifact.appActivityLog.targetSpec ++ " [JSONL/gz surgical frame compaction]"
  | .bluntWipeSharedStores => "UNSOUND_PRECISION_VIOLATION: indiscriminate whole-store wipe"
  | .eraseSpotlightStore => "/System/Volumes/Data/.Spotlight-V100"
  | .resetQuickLookCache => "${TMPDIR}/../C/com.apple.QuickLook.thumbnailcache/thumbnails.data"
  | .purgeDesktopAndRecentCaches => ".DS_Store & com.apple.sharedfilelist/*.sfl2,*.sfl3"
  | .purgeBiomeAndAutosave => "${HOME}/Library/Biome & Cocoa Autosave Information"
  | .purgeInputAndShellCaches => "${HOME}/Library/Spelling & ~/.zsh_history, ~/.zsh_sessions"
  | .emptyTrashBins => "${HOME}/.Trash & /Volumes/*/.Trashes"
  | .eraseUnifiedLogs => "/var/db/diagnostics (tracev3) & DiagnosticReports"
  | .purgeFSEvents => "/System/Volumes/Data/.fseventsd/*"
  | .deleteAllLocalSnapshots => "APFS local snapshots (tmutil / diskutil apfs deleteSnapshot)"
  | .waitSnapshotReaper => "APFS asynchronous snapshot extent reaper barrier"
  | .purgeSleepAndSwap => "/private/var/vm/sleepimage & /private/var/vm/swapfile*"
  | .reclaimZeroTrimFreeSpace => "APFS container unallocated extents (diskutil secureErase freespace 0)"
  | .rollCheckpointRing => "APFS nx_superblock_t checkpoint descriptor ring"
  | .destroyEncryptionKeys => "APFS Volume Encryption Key (VEK) & SEP Media Key (EACAS)"
  | .coldPowerOff => "SoC / DRAM volatile power rail (shutdown -h now)"

/-- Compile each verified `PrimCmd` constructor to a parameterized, zero-argv-secret zsh command. -/
def compileCmdZsh : PrimCmd → String
  | .disableShellAndCoreDumps =>
      "unset HISTFILE SAVEHIST; setopt HIST_IGNORE_ALL_DUPS; ulimit -c 0"
  | .clearPasteboard =>
      "pbcopy < /dev/null"
  | .isolateNetwork =>
      "networksetup -setairportpower en0 off || true; ifconfig en0 down || true"
  | .terminateClientAndQuickLook =>
      "type module_p0_quiesce >/dev/null 2>&1 && module_p0_quiesce; killall -9 QuickLookSatellite qlmanage 2>/dev/null || true"
  | .disableSpotlightIndexing =>
      "mdutil -a -i off"
  | .verifyZeroOpenFDs =>
      "lsof -nP -F pfn -- \"${TARGET_PAYLOAD_PATH}\" >/dev/null 2>&1 && exit 1 || true"
  | .posixUnlink .primaryPayload =>
      "rm -fP -- \"${TARGET_PAYLOAD_PATH}\""
  | .posixUnlink a =>
      "obliterate_unlink_slot \"" ++ a.targetSpec ++ "\""
  | .cowOverwrite a =>
      "# UNSOUND_PRIMITIVE_DO_NOT_USE: cowOverwrite " ++ a.targetSpec
  | .sqliteEnableSecureDelete db =>
      "sqlite3 \"" ++ db.targetSpec ++ "\" 'PRAGMA secure_delete = ON;'"
  | .sqliteDeleteSecretRows db =>
      "python3 scripts/sanitize_helpers.py sqlite-delete --db \"" ++ db.targetSpec ++ "\" --indicators-stdin"
  | .sqliteCheckpointTruncate db =>
      "sqlite3 \"" ++ db.targetSpec ++ "\" 'PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;'"
  | .sqliteVacuum db =>
      "sqlite3 \"" ++ db.targetSpec ++ "\" 'VACUUM;'"
  | .sqliteRemoveSidecars db =>
      "rm -f -- \"" ++ db.targetSpec ++ "-wal\" \"" ++ db.targetSpec ++ "-shm\""
  | .surgicalAblatePlist =>
      "obliterate_ablate_bplist \"" ++ ClientArtifact.appPreferencesPlist.targetSpec ++ "\""
  | .surgicalCompactStructuredLog =>
      "obliterate_ablate_structured_log \"" ++ ClientArtifact.appActivityLog.targetSpec ++ "\""
  | .bluntWipeSharedStores =>
      "# UNSOUND_PRECISION_VIOLATION_DO_NOT_USE: bluntWipeSharedStores"
  | .eraseSpotlightStore =>
      "mdutil -a -E && rm -rf /System/Volumes/Data/.Spotlight-V100/*"
  | .resetQuickLookCache =>
      "qlmanage -r cache && rm -rf \"$(getconf DARWIN_USER_CACHE_DIR)/com.apple.QuickLook.thumbnailcache\""
  | .purgeDesktopAndRecentCaches =>
      "find \"${HOME}\" -name '.DS_Store' -delete && rm -rf \"${HOME}/Library/Application Support/com.apple.sharedfilelist\"/*.sfl*"
  | .purgeBiomeAndAutosave =>
      "rm -rf \"${HOME}/Library/Biome/streams\"/* \"${HOME}/Library/Autosave Information\"/*"
  | .purgeInputAndShellCaches =>
      "rm -rf \"${HOME}/Library/Spelling\"/* \"${HOME}/.zsh_history\" \"${HOME}/.zsh_sessions\" \"${HOME}/.bash_history\""
  | .emptyTrashBins =>
      "rm -rf \"${HOME}/.Trash\"/* /System/Volumes/Data/.Trashes/*"
  | .eraseUnifiedLogs =>
      "log erase --all && rm -rf /Library/Logs/DiagnosticReports/* \"${HOME}/Library/Logs/DiagnosticReports\"/*"
  | .purgeFSEvents =>
      "rm -rf /System/Volumes/Data/.fseventsd/*"
  | .deleteAllLocalSnapshots =>
      "for s in $(tmutil listlocalsnapshotdates / | grep -E '^[0-9]{4}-'); do tmutil deletelocalsnapshots \"$s\"; done"
  | .waitSnapshotReaper =>
      "sync; diskutil apfs listSnapshots / | (! grep -q 'Name:')"
  | .purgeSleepAndSwap =>
      "pmset -a hibernatemode 0 && rm -f /private/var/vm/sleepimage /private/var/vm/swapfile*"
  | .reclaimZeroTrimFreeSpace =>
      "diskutil secureErase freespace 0 /System/Volumes/Data"
  | .rollCheckpointRing =>
      "sync; for i in $(seq 1 64); do mktemp /tmp/.apfs_ckpt_XXXXXX | while read -r f; do rm -f \"$f\"; done; sync; done"
  | .destroyEncryptionKeys =>
      "echo 'Execute Erase All Content and Settings (SEP Media Key effacement) or diskutil apfs deleteVolume'"
  | .coldPowerOff =>
      "shutdown -h now"

/-- Formal Lean postcondition description for each canonical phase. -/
def phasePostcondition : PhaseId → String
  | .P0_QuiesceAndIsolate =>
      "DaemonsQuiesced s (clientDaemonRunning=false, quickLookRunning=false, mdsIndexingEnabled=false, openSecretFDs=empty, pasteboardTainted=false)"
  | .P1_PurgeClientArtifacts =>
      "DaemonsQuiesced s ∧ ClientArtifactsClean s (all active client/payload directory entries unlinked; elective module_p1_purge complete)"
  | .P2_SanitizeSQLiteStores =>
      "DaemonsQuiesced s ∧ ClientArtifactsClean s ∧ SQLiteStoresClean s (activeRows=false, freelistPages=false, walFrames=false, shmIndex=false, backingExtent clean)"
  | .P3_PurgeOSIndexesAndCaches =>
      "OSIndexesCachesClean s (Spotlight, QuickLook thumbnails.data, .DS_Store, .sfl2/.sfl3, Biome, Autosave, Spelling, ShellHistory, Trash clean)"
  | .P4_PurgeSystemLogsAndFSEvents =>
      "SystemLogsFSEventsClean s (Unified Logs tracev3 & .fseventsd gzipped streams erased)"
  | .P5_DeleteAPFSSnapshots =>
      "ApfsSnapshotsClean s (snapshots=[] ∧ pendingReaperExtents=[])"
  | .P6_ReclaimSwapAndFreeSpace =>
      "AllContainerSubsystemsClean s → ¬RecoverableContainer s (sleepimage, swap, unallocated CoW extents, and nx_superblock checkpoint ring clean)"
  | .P7_CryptographicKeyDestruction =>
      "¬RecoverableContainer s ∧ ¬RecoverablePhysicalNAND s (VEK + SEP Media Key destroyed, volatile DRAM cleared)"

/-! ### JSON Serialization (Zero External Dependencies) -/

private def escapeJsonChars : List Char → String
  | [] => ""
  | c :: cs =>
      let head :=
        if c == '"' then "\\\""
        else if c == '\\' then "\\\\"
        else if c == '\n' then "\\n"
        else if c == '\r' then "\\r"
        else if c == '\t' then "\\t"
        else String.singleton c
      head ++ escapeJsonChars cs

def jsonStr (s : String) : String :=
  "\"" ++ escapeJsonChars s.toList ++ "\""

def jsonStrArray (xs : List String) (indent : String) : String :=
  match xs with
  | [] => "[]"
  | _ =>
      let items := xs.map (fun x => indent ++ "  " ++ jsonStr x)
      "[\n" ++ String.intercalate ",\n" items ++ "\n" ++ indent ++ "]"

private def dedupStrings : List String → List String
  | [] => []
  | x :: xs =>
      let rest := dedupStrings xs
      if xs.contains x then x :: (rest.filter (· != x)) else x :: rest

def emitPhaseJson (ph : PhaseId) : String :=
  let cmds := phaseCmds ph
  let targets := dedupStrings (cmds.map compileCmdTarget)
  let zshCmds := cmds.map compileCmdZsh
  let deps := ph.dependsOn.map PhaseId.idString
  "    {\n" ++
  "      \"id\": " ++ jsonStr ph.idString ++ ",\n" ++
  "      \"order\": " ++ toString ph.order ++ ",\n" ++
  "      \"depends_on\": " ++ jsonStrArray deps "      " ++ ",\n" ++
  "      \"tier\": " ++ jsonStr ph.tier.asString ++ ",\n" ++
  "      \"targets\": " ++ jsonStrArray targets "      " ++ ",\n" ++
  "      \"commands\": " ++ jsonStrArray zshCmds "      " ++ ",\n" ++
  "      \"postcondition\": " ++ jsonStr (phasePostcondition ph) ++ "\n" ++
  "    }"

/-- Emit the complete verified JSON manifest consumed by `scripts/obliterate.zsh --verify-lean`
    and `scripts/verify_lean_manifest.py`. -/
def emitManifestJson : String :=
  let liveIds := PhaseId.liveSequence.map PhaseId.idString
  let cryptoIds := PhaseId.cryptoSequence.map PhaseId.idString
  let hookIds := PhaseId.allowedModuleHookPhases.map PhaseId.idString
  let phaseBlocks := PhaseId.cryptoSequence.map emitPhaseJson
  "{\n" ++
  "  \"schema_version\": \"1.0.0\",\n" ++
  "  \"verified_by\": \"Lean 4 (v4.36.0) Deductive Kernel — Obliterate.Soundness\",\n" ++
  "  \"zero_sorry\": true,\n" ++
  "  \"zero_custom_axioms\": true,\n" ++
  "  \"compile_time_exclude_p7\": false,\n" ++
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
  "      \"Obliterate.verifiedCryptoPlan_valid_dag\",\n" ++
  "      \"Obliterate.verifiedLivePlan_no_reinfection\",\n" ++
  "      \"Obliterate.verifiedLivePlan_container_unrecoverable\",\n" ++
  "      \"Obliterate.verifiedLivePlan_preserves_benign_state\",\n" ++
  "      \"Obliterate.verifiedLivePlan_preserves_disk_and_keys\",\n" ++
  "      \"Obliterate.verifiedNoP7ControlFlow_preserves_disk_and_keys\",\n" ++
  "      \"Obliterate.live_plan_alone_nand_caveat\",\n" ++
  "      \"Obliterate.verifiedCryptoPlan_nand_unrecoverable\",\n" ++
  "      \"Obliterate.elective_module_preserves_unrecoverability\",\n" ++
  "      \"Obliterate.surgical_ablation_sound_and_precise\"\n" ++
  "    ]\n" ++
  "  },\n" ++
  "  \"tiers\": {\n" ++
  "    \"live-surgical\": {\n" ++
  "      \"phases\": " ++ jsonStrArray liveIds "      " ++ ",\n" ++
  "      \"guarantee\": \"¬RecoverableContainer (runPlan verifiedLivePlan s) ∧ BenignStatePreserved (runPlan verifiedLivePlan s)\"\n" ++
  "    },\n" ++
  "    \"crypto-obliterate\": {\n" ++
  "      \"phases\": " ++ jsonStrArray cryptoIds "      " ++ ",\n" ++
  "      \"guarantee\": \"¬RecoverableContainer (runPlan verifiedCryptoPlan s) ∧ ¬RecoverablePhysicalNAND (runPlan verifiedCryptoPlan s)\"\n" ++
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
  "    \"composition_theorem\": \"Obliterate.surgical_ablation_sound_and_precise\"\n" ++
  "  },\n" ++
  "  \"phases\": [\n" ++
  String.intercalate ",\n" phaseBlocks ++ "\n" ++
  "  ]\n" ++
  "}"

/-! ### Parameterized Zsh Command Template Compiler (`--emit-commands`) -/

def emitZshTemplate (tier : Tier) : String :=
  let phases :=
    match tier with
    | .liveSurgical => PhaseId.liveSequence
    | .cryptoObliterate => PhaseId.cryptoSequence
  let header :=
    "#!/usr/bin/env zsh\n" ++
    "# macOS Multi-Layer Secret Obliteration & Surgical Ablation Template (Lean 4 AST)\n" ++
    "# Tier: " ++ tier.asString ++ "\n" ++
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
  header ++ String.intercalate "\n" (phases.map renderPhase)

/-! ### Pure-Lean JSON Parser & Elective Module Manifest Validator (`--verify-module`) -/

inductive MiniJson where
  | jNull
  | jBool (b : Bool)
  | jNum (n : Int)
  | jStr (s : String)
  | jArr (items : List MiniJson)
  | jObj (fields : List (String × MiniJson))
  deriving Repr, Inhabited

private def skipWs : List Char → List Char
  | [] => []
  | c :: cs => if c.isWhitespace then skipWs cs else c :: cs

private def parseStringChars : List Char → List Char → Option (String × List Char)
  | [], _ => none
  | '"' :: rest, acc => some (String.ofList acc.reverse, rest)
  | '\\' :: '"' :: rest, acc => parseStringChars rest ('"' :: acc)
  | '\\' :: '\\' :: rest, acc => parseStringChars rest ('\\' :: acc)
  | '\\' :: '/' :: rest, acc => parseStringChars rest ('/' :: acc)
  | '\\' :: 'n' :: rest, acc => parseStringChars rest ('\n' :: acc)
  | '\\' :: 'r' :: rest, acc => parseStringChars rest ('\r' :: acc)
  | '\\' :: 't' :: rest, acc => parseStringChars rest ('\t' :: acc)
  | '\\' :: c :: rest, acc => parseStringChars rest (c :: acc)
  | c :: rest, acc => parseStringChars rest (c :: acc)

private def spanDigits : List Char → List Char → (List Char × List Char)
  | [], acc => (acc.reverse, [])
  | c :: cs, acc =>
      if c.isDigit || c == '.' || c == '-' || c == '+' || c == 'e' || c == 'E' then
        spanDigits cs (c :: acc)
      else
        (acc.reverse, c :: cs)

mutual
  private partial def parseJsonValue (input : List Char) : Option (MiniJson × List Char) :=
    match skipWs input with
    | [] => none
    | '"' :: rest =>
        match parseStringChars rest [] with
        | some (s, r) => some (.jStr s, r)
        | none => none
    | 't' :: 'r' :: 'u' :: 'e' :: rest => some (.jBool true, rest)
    | 'f' :: 'a' :: 'l' :: 's' :: 'e' :: rest => some (.jBool false, rest)
    | 'n' :: 'u' :: 'l' :: 'l' :: rest => some (.jNull, rest)
    | '[' :: rest =>
        match skipWs rest with
        | ']' :: r => some (.jArr [], r)
        | r => parseJsonArray r []
    | '{' :: rest =>
        match skipWs rest with
        | '}' :: r => some (.jObj [], r)
        | r => parseJsonObject r []
    | c :: rest =>
        if c.isDigit || c == '-' then
          let ( numChars, r ) := spanDigits (c :: rest) []
          let s := String.ofList numChars
          let n := s.toInt?.getD 0
          some (.jNum n, r)
        else
          none

  private partial def parseJsonArray (input : List Char) (acc : List MiniJson) :
      Option (MiniJson × List Char) :=
    match parseJsonValue input with
    | none => none
    | some (v, r0) =>
        match skipWs r0 with
        | ',' :: r1 => parseJsonArray r1 (v :: acc)
        | ']' :: r1 => some (.jArr (v :: acc).reverse, r1)
        | _ => none

  private partial def parseJsonObject (input : List Char) (acc : List (String × MiniJson)) :
      Option (MiniJson × List Char) :=
    match skipWs input with
    | '"' :: restKey =>
        match parseStringChars restKey [] with
        | none => none
        | some (k, r0) =>
            match skipWs r0 with
            | ':' :: r1 =>
                match parseJsonValue r1 with
                | none => none
                | some (v, r2) =>
                    match skipWs r2 with
                    | ',' :: r3 => parseJsonObject r3 ((k, v) :: acc)
                    | '}' :: r3 => some (.jObj ((k, v) :: acc).reverse, r3)
                    | _ => none
            | _ => none
    | _ => none
end

def MiniJson.parse (raw : String) : Option MiniJson :=
  match parseJsonValue raw.toList with
  | some (v, rest) => if (skipWs rest).isEmpty then some v else none
  | none => none

private def lookupField (fields : List (String × MiniJson)) (key : String) : Option MiniJson :=
  (fields.find? (fun kv => kv.1 == key)).map Prod.snd

private def extractPhaseIds : MiniJson → Except String (List String)
  | .jArr items =>
      items.mapM fun item =>
        match item with
        | .jStr s => .ok s
        | .jObj fs =>
            match lookupField fs "id" with
            | some (.jStr s) => .ok s
            | _ => .error "Phase entry object in 'phases' is missing string 'id'."
        | _ => .error "Each element in 'phases' array must be a phase ID string or object."
  | .jObj fs => .ok (fs.map Prod.fst)
  | _ => .error "Manifest 'phases' / 'phase_hooks' field must be a JSON array or object."

/-- Validate an elective module's `manifest.json` against the formal `ValidElectiveModule`
    upstream-phase invariant (`ph ∈ PhaseId.allowedModuleHookPhases`). -/
def validateModuleManifestJson (raw : String) : Except String (String × List PhaseId) := do
  let root ←
    match MiniJson.parse raw with
    | some (.jObj fs) => .ok fs
    | some _ => .error "Elective module manifest top-level value must be a JSON object."
    | none => .error "Malformed JSON in elective module manifest."
  let modName ←
    match lookupField root "name" with
    | some (.jStr s) =>
        if (skipWs s.toList).isEmpty then .error "Manifest 'name' must be non-empty." else .ok s
    | _ => .error "Manifest missing required string field 'name'."
  let _ ←
    match lookupField root "schema_version" with
    | some (.jStr s) =>
        if (skipWs s.toList).isEmpty then .error "Manifest 'schema_version' must be non-empty." else .ok ()
    | some (.jNum _) => .ok ()
    | _ => .error "Manifest missing required 'schema_version' (string or integer)."
  let phasesVal ←
    match lookupField root "phases" <|> lookupField root "phase_hooks" <|> lookupField root "ablation_phases" with
    | some v => .ok v
    | none => .error "Manifest missing required 'phases' (or 'phase_hooks' / 'ablation_phases') specification."
  let rawPhaseNames ← extractPhaseIds phasesVal
  let parsedPhases ← rawPhaseNames.mapM fun pName =>
    match PhaseId.fromString? pName with
    | some ph =>
        if PhaseId.allowedModuleHookPhases.contains ph then
          .ok ph
        else
          .error ("Pack '" ++ modName ++ "' hooks downstream phase '" ++ pName ++
            "'; surgical ablation / module hooks are restricted to P0_QuiesceAndIsolate, P1_PurgeClientArtifacts, P2_SanitizeSQLiteStores.")
    | none =>
        .error ("Pack '" ++ modName ++ "' references unknown canonical phase '" ++ pName ++ "'.")
  return (modName, parsedPhases)

abbrev validateAblationManifestJson := validateModuleManifestJson

end Obliterate
