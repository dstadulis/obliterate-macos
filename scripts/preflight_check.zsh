#!/usr/bin/env zsh
# SPDX-License-Identifier: MIT
# ==============================================================================
# scripts/preflight_check.zsh
# Non-destructive macOS Forensic Surface & Boundary Inspector
#
# Inspects FileVault/APFS state, local snapshots, Time Machine, iCloud CloudDocs
# exposure, sleep/hibernation settings, active daemons & open FDs, and artifact
# counts/byte sizes across macOS SQLite metadata stores, QuickLook, Spotlight,
# FSEvents, caches, and optional Elective Remediation Modules (--module <dir>)
# without modifying host state or printing sensitive filenames.
# ==============================================================================

emulate -L zsh
setopt ERR_EXIT NO_UNSET PIPE_FAIL

# Critical OpSec: Suppress shell history and core dumps immediately.
unset HISTFILE
export HISTSIZE=0
export SAVEHIST=0
export PYTHONDONTWRITEBYTECODE=1
setopt HIST_IGNORE_ALL_DUPS HIST_IGNORE_SPACE
ulimit -c 0 2>/dev/null || true
umask 077

SCRIPT_DIR="${0:A:h}"
SANDBOX_ROOT=""
SHOW_FILENAMES=0
OUTPUT_JSON=0
typeset -a MODULE_DIRS=()

usage() {
  cat <<'EOF'
Usage: zsh scripts/preflight_check.zsh [OPTIONS]

Non-destructive macOS forensic surface and host-boundary inspector.
Never modifies files. Reports artifact presence, counts, and byte sizes only
(filenames are suppressed by default to prevent terminal/log leakage).

Options:
  --sandbox-root <dir>     Inspect a sandboxed directory hierarchy instead of live host
  --ablation-pack <dir>    Load a surgical ablation pack (repeatable; alias: --module)
  --module <pack_dir>      Backwards-compatible alias for --ablation-pack
  --show-filenames         Explicitly include matched file basenames in output (off by default)
  --json                 Emit structured JSON summary at end of inspection
  -h, --help             Show this help message and exit

OpSec Policy:
  Never pass secret phrases, seed words, or target filenames on CLI argv.
EOF
}

opsec_reject_arg() {
  local flag="$1"
  print -u2 "[OPSEC-ERROR] Forbidden CLI flag '${flag}': never pass secrets or sensitive tokens on argv (exposed to ps/eslogger/Unified Logs)."
  exit 64
}

while (( $# > 0 )); do
  case "$1" in
    --sandbox-root)
      if (( $# < 2 )) || [[ -z "${2:-}" ]]; then
        print -u2 "[ERROR] --sandbox-root requires a directory path."
        exit 64
      fi
      SANDBOX_ROOT="$2"
      shift 2
      ;;
    --sandbox-root=*)
      SANDBOX_ROOT="${1#--sandbox-root=}"
      shift
      ;;
    --ablation-pack|--module)
      if (( $# < 2 )) || [[ -z "${2:-}" ]]; then
        print -u2 "[ERROR] $1 requires a pack directory path."
        exit 64
      fi
      MODULE_DIRS+=( "$2" )
      shift 2
      ;;
    --ablation-pack=*)
      MODULE_DIRS+=( "${1#--ablation-pack=}" )
      shift
      ;;
    --module=*)
      MODULE_DIRS+=( "${1#--module=}" )
      shift
      ;;
    --show-filenames)
      SHOW_FILENAMES=1
      shift
      ;;
    --json)
      OUTPUT_JSON=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --secret|--secret=*|--seed|--seed=*|--mnemonic|--mnemonic=*|--phrase|--phrase=*|--keyword|--keyword=*|--target-path|--target-path=*)
      opsec_reject_arg "$1"
      ;;
    *)
      print -u2 "[OPSEC-ERROR] Unexpected CLI argument '$1'. Do not pass filenames or secrets on argv."
      exit 64
      ;;
  esac
done

OBLITERATE_MODE="live-host"
OBLITERATE_SANDBOX_ROOT=""
OBLITERATE_DRY_RUN=1
OBLITERATE_TIER="inspect"
OBLITERATE_ARTIFACT_DIGEST=""

if [[ -n "$SANDBOX_ROOT" ]]; then
  if [[ ! -d "$SANDBOX_ROOT" ]]; then
    print -u2 "[ERROR] Sandbox root directory does not exist: $SANDBOX_ROOT"
    exit 2
  fi
  SANDBOX_ROOT="${SANDBOX_ROOT:A}"
  OBLITERATE_SANDBOX_ROOT="$SANDBOX_ROOT"
  OBLITERATE_MODE="sandbox"
fi

# Validate any requested elective module packs upfront
typeset -a RESOLVED_MODULES=()
for mod_raw in "${MODULE_DIRS[@]}"; do
  if [[ ! -d "$mod_raw" ]]; then
    print -u2 "[ERROR] Elective module directory does not exist: $mod_raw"
    exit 2
  fi
  mod_abs="${mod_raw:A}"
  python3 "${SCRIPT_DIR}/verify_lean_manifest.py" --quiet --module "$mod_abs"
  RESOLVED_MODULES+=( "$mod_abs" )
done

# Accumulators for summary metrics
typeset -i TOTAL_PRESENT_VECTORS=0
typeset -i TOTAL_ARTIFACT_FILES=0
typeset -i TOTAL_ARTIFACT_BYTES=0
typeset -i BOUNDARY_WARNINGS=0

inspect_path_metrics() {
  setopt LOCAL_OPTIONS NULL_GLOB
  local target="$1"
  REPLY_STATE="ABSENT"
  REPLY_FILES=0
  REPLY_BYTES=0

  if [[ -f "$target" || -L "$target" ]]; then
    REPLY_STATE="PRESENT"
    REPLY_FILES=1
    local sz=0
    sz=$(/usr/bin/stat -f '%z' "$target" 2>/dev/null || echo 0)
    REPLY_BYTES=$(( sz ))
  elif [[ -d "$target" ]]; then
    REPLY_STATE="PRESENT"
    local -a files
    files=( "$target"/**/*(DN.) )
    REPLY_FILES=${#files}
    local f sz=0 total=0
    for f in "${files[@]}"; do
      sz=$(/usr/bin/stat -f '%z' "$f" 2>/dev/null || echo 0)
      total=$(( total + sz ))
    done
    REPLY_BYTES=$total
  fi
}

report_sqlite_surface() {
  local label="$1"
  local db_path="$2"
  local wal_path="${db_path}-wal"
  local shm_path="${db_path}-shm"
  local jrn_path="${db_path}-journal"

  local state="ABSENT"
  local -i count=0
  local -i bytes=0
  local wal_flag="no-wal"

  local candidate sz
  for candidate in "$db_path" "$wal_path" "$shm_path" "$jrn_path"; do
    if [[ -f "$candidate" ]]; then
      state="PRESENT"
      count=$(( count + 1 ))
      sz=$(/usr/bin/stat -f '%z' "$candidate" 2>/dev/null || echo 0)
      bytes=$(( bytes + sz ))
    fi
  done
  if [[ -f "$wal_path" ]]; then
    local wal_sz
    wal_sz=$(/usr/bin/stat -f '%z' "$wal_path" 2>/dev/null || echo 0)
    wal_flag="WAL_ACTIVE(${wal_sz}B)"
  fi

  if [[ "$state" == "PRESENT" ]]; then
    TOTAL_PRESENT_VECTORS=$(( TOTAL_PRESENT_VECTORS + 1 ))
    TOTAL_ARTIFACT_FILES=$(( TOTAL_ARTIFACT_FILES + count ))
    TOTAL_ARTIFACT_BYTES=$(( TOTAL_ARTIFACT_BYTES + bytes ))
  fi

  printf "  %-44s %-9s files=%-4d bytes=%-10d [%s]\n" "$label" "$state" "$count" "$bytes" "$wal_flag"
}

report_artifact_surface() {
  setopt LOCAL_OPTIONS NULL_GLOB
  local label="$1"
  local target="$2"
  inspect_path_metrics "$target"

  if [[ "$REPLY_STATE" == "PRESENT" ]]; then
    TOTAL_PRESENT_VECTORS=$(( TOTAL_PRESENT_VECTORS + 1 ))
    TOTAL_ARTIFACT_FILES=$(( TOTAL_ARTIFACT_FILES + REPLY_FILES ))
    TOTAL_ARTIFACT_BYTES=$(( TOTAL_ARTIFACT_BYTES + REPLY_BYTES ))
  fi

  printf "  %-44s %-9s files=%-4d bytes=%-10d\n" "$label" "$REPLY_STATE" "$REPLY_FILES" "$REPLY_BYTES"

  if (( SHOW_FILENAMES == 1 )) && [[ "$REPLY_STATE" == "PRESENT" ]]; then
    if [[ -d "$target" ]]; then
      local -a entries
      entries=( "$target"/**/*(DN.:t) )
      local e
      for e in "${entries[@]}"; do
        printf "      -> entry: %s\n" "$e"
      done
    else
      printf "      -> entry: %s\n" "${target:t}"
    fi
  fi
}

print "=============================================================================="
print " PREFLIGHT FORENSIC SURFACE & BOUNDARY INSPECTION"
print " Mode            : ${OBLITERATE_MODE}"
if [[ "$OBLITERATE_MODE" == "sandbox" ]]; then
  print " Sandbox Root    : ${SANDBOX_ROOT}"
fi
print " Elective Modules: ${#RESOLVED_MODULES}"
print " History Guard   : HISTFILE=${HISTFILE-<unset>} CoreLimit=$(ulimit -c)"
print " Filename Mask   : $( (( SHOW_FILENAMES == 1 )) && echo 'UNMASKED (--show-filenames)' || echo 'REDACTED (counts/sizes only)' )"
print "=============================================================================="

# ------------------------------------------------------------------------------
# 1. FileVault & APFS Storage Topology
# ------------------------------------------------------------------------------
print "\n[1/7] Encryption & APFS Container Status"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  FV_STATUS=$(/usr/bin/fdesetup status 2>&1 || echo "Unavailable (insufficient privilege or unsupported)")
  print "  FileVault Status : ${FV_STATUS//$'\n'/ | }"
  if [[ "$FV_STATUS" != *"FileVault is On"* ]]; then
    print "  [WARNING] FileVault does not appear enabled; Tier-2 VEK erasure requires encrypted APFS."
    BOUNDARY_WARNINGS=$(( BOUNDARY_WARNINGS + 1 ))
  fi
  APFS_VOL_LINES=$(/usr/sbin/diskutil apfs list 2>/dev/null | /usr/bin/grep -E "APFS Volume Disk|FileVault:" | /usr/bin/wc -l | /usr/bin/tr -d ' ' || echo "0")
  print "  APFS Metadata    : ${APFS_VOL_LINES} volume/encryption descriptor lines enumerated"
else
  report_artifact_surface "Simulated FileVault Keybag (.apfs_keybag)" "${SANDBOX_ROOT}/.apfs_keybag"
  report_artifact_surface "APFS CoW Unallocated Pool" "${SANDBOX_ROOT}/.apfs_cow_unallocated_pool"
  report_artifact_surface "SSD Wear-Leveled NAND Pool" "${SANDBOX_ROOT}/.nand_wear_level_pool"
fi

# ------------------------------------------------------------------------------
# 2. APFS Local Snapshots & Time Machine Backup Exposure
# ------------------------------------------------------------------------------
print "\n[2/7] APFS Local Snapshots & Time Machine Exposure"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  SNAP_RAW=$(/usr/bin/tmutil listlocalsnapshots / 2>/dev/null || true)
  SNAP_COUNT=$(printf "%s\n" "$SNAP_RAW" | /usr/bin/grep -c "com.apple." || true)
  print "  APFS Local Snapshots (/) : count=${SNAP_COUNT}"
  if (( SNAP_COUNT > 0 )); then
    BOUNDARY_WARNINGS=$(( BOUNDARY_WARNINGS + 1 ))
  fi
  TM_DEST=$(/usr/bin/tmutil destinationinfo 2>&1 || true)
  if [[ "$TM_DEST" == *"No destinations configured"* || -z "$TM_DEST" ]]; then
    print "  Time Machine Destinations: NONE configured"
  else
    TM_ID_COUNT=$(printf "%s\n" "$TM_DEST" | /usr/bin/grep -c "^ID" || true)
    print "  Time Machine Destinations: CONFIGURED (count=${TM_ID_COUNT}) [EXTERNAL BOUNDARY WARNING]"
    BOUNDARY_WARNINGS=$(( BOUNDARY_WARNINGS + 1 ))
  fi
else
  report_artifact_surface "Simulated APFS Snapshots (.apfs_snapshots)" "${SANDBOX_ROOT}/.apfs_snapshots"
  if [[ "$REPLY_STATE" == "PRESENT" && $REPLY_FILES -gt 0 ]]; then
    BOUNDARY_WARNINGS=$(( BOUNDARY_WARNINGS + 1 ))
  fi
fi

# ------------------------------------------------------------------------------
# 3. Sleep, Hibernation & VM Swap Surface
# ------------------------------------------------------------------------------
print "\n[3/7] Volatile Memory, Sleep & Swap Exposure"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  PMSET_OUT=$(/usr/bin/pmset -g 2>/dev/null || true)
  HIB_MODE=$(printf "%s\n" "$PMSET_OUT" | /usr/bin/awk '/hibernatemode/ {print $2}' | head -n 1)
  FV_STANDBY=$(printf "%s\n" "$PMSET_OUT" | /usr/bin/awk '/destroyfvkeyonstandby/ {print $2}' | head -n 1)
  print "  pmset hibernatemode=${HIB_MODE:-unknown} destroyfvkeyonstandby=${FV_STANDBY:-0}"
  report_artifact_surface "VM Sleepimage (/private/var/vm/sleepimage)" "/private/var/vm/sleepimage"
  () {
    setopt LOCAL_OPTIONS NULL_GLOB
    local -a local_swaps=( /private/var/vm/swapfile*(DN.) )
    print "  VM Ephemeral Swapfiles   : count=${#local_swaps}"
  }
else
  report_artifact_surface "Sandbox VM Sleepimage" "${SANDBOX_ROOT}/private/var/vm/sleepimage"
  report_artifact_surface "Sandbox VM Directory" "${SANDBOX_ROOT}/private/var/vm"
fi

# ------------------------------------------------------------------------------
# 4. Active Daemons & Open File Descriptors (Read-Only)
# ------------------------------------------------------------------------------
print "\n[4/7] Active Daemons & Open File Descriptors"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  for proc_name in mds mds_stores QuickLookUIService QuickLookSatellite fseventsd bird backupd; do
    pids=$(/usr/bin/pgrep -x "$proc_name" 2>/dev/null | /usr/bin/tr '\n' ' ' || true)
    if [[ -n "${pids// /}" ]]; then
      fd_count=0
      if [[ "$proc_name" == QuickLook* ]]; then
        fd_count=$(/usr/sbin/lsof -c "$proc_name" 2>/dev/null | /usr/bin/wc -l | /usr/bin/tr -d ' ' || echo 0)
      fi
      printf "  process %-22s RUNNING (open_fd_lines=%s)\n" "$proc_name" "$fd_count"
    else
      printf "  process %-22s STOPPED\n" "$proc_name"
    fi
  done
else
  report_artifact_surface "Simulated Active Daemons (.mock_daemons)" "${SANDBOX_ROOT}/.mock_daemons"
fi

# ------------------------------------------------------------------------------
# 5. User Homes: iCloud Sync Boundary, Staging & SQLite Metadata Stores
# ------------------------------------------------------------------------------
typeset -a TARGET_HOMES=()
OBLITERATE_INVOKING_HOME="$HOME"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  if (( EUID == 0 )) && [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" && "${SUDO_USER}" =~ '^[A-Za-z0-9._-]+$' ]]; then
    sudo_home=$(/usr/bin/dscl . -read "/Users/${SUDO_USER}" NFSHomeDirectory 2>/dev/null | /usr/bin/awk '{print $2}' || true)
    [[ -z "$sudo_home" || ! -d "$sudo_home" ]] && sudo_home="/Users/${SUDO_USER}"
    if [[ -d "$sudo_home" ]]; then
      OBLITERATE_INVOKING_HOME="$sudo_home"
      TARGET_HOMES+=( "$sudo_home" )
    fi
  fi
  if [[ -d "$HOME" && "${TARGET_HOMES[(Ie)$HOME]}" == "0" ]]; then
    TARGET_HOMES+=( "$HOME" )
  fi
else
  () {
    setopt LOCAL_OPTIONS NULL_GLOB
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" && -d "${SANDBOX_ROOT}/Users/${SUDO_USER}" ]]; then
      TARGET_HOMES+=( "${SANDBOX_ROOT}/Users/${SUDO_USER}" )
    fi
    if [[ -d "${SANDBOX_ROOT}/Users" ]]; then
      local udir
      for udir in "${SANDBOX_ROOT}/Users"/*(DN/); do
        [[ "${TARGET_HOMES[(Ie)$udir]}" == "0" ]] && TARGET_HOMES+=( "$udir" )
      done
    fi
    if [[ -d "${SANDBOX_ROOT}/Library" || -d "${SANDBOX_ROOT}/.config" ]]; then
      [[ "${TARGET_HOMES[(Ie)$SANDBOX_ROOT]}" == "0" ]] && TARGET_HOMES+=( "$SANDBOX_ROOT" )
    fi
    if (( ${#TARGET_HOMES} == 0 )); then
      TARGET_HOMES=( "${SANDBOX_ROOT}/Users/tester" )
    fi
    OBLITERATE_INVOKING_HOME="${TARGET_HOMES[1]}"
  }
fi

print "\n[5/7] iCloud Boundary, Staging Directories & Per-User Metadata Surface"
for uhome in "${TARGET_HOMES[@]}"; do
  print "  --- User Scope: ${uhome:t} ---"

  cloud_docs="${uhome}/Library/Mobile Documents/com~apple~CloudDocs"
  inspect_path_metrics "$cloud_docs"
  printf "  %-44s %-9s files=%-4d bytes=%-10d\n" "iCloud CloudDocs Root" "$REPLY_STATE" "$REPLY_FILES" "$REPLY_BYTES"
  for sync_dir in Desktop Downloads Documents; do
    dpath="${uhome}/${sync_dir}"
    cpath="${cloud_docs}/${sync_dir}"
    if [[ -L "$dpath" || -d "$cpath" ]]; then
      printf "  [BOUNDARY WARNING] %s shows CloudDocs linkage/presence (counts only)\n" "$sync_dir"
      BOUNDARY_WARNINGS=$(( BOUNDARY_WARNINGS + 1 ))
    fi
  done

  report_artifact_surface "Staging Directory (~/Downloads)" "${uhome}/Downloads"
  report_artifact_surface "Client Staging Cache (~/.cache/staging)" "${uhome}/.cache/staging"

  # SQLite Metadata Stores
  report_sqlite_surface "SQLite QuarantineEventsV2" "${uhome}/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"
  report_sqlite_surface "SQLite CoreDuet knowledgeC.db" "${uhome}/Library/Application Support/Knowledge/knowledgeC.db"
  report_sqlite_surface "SQLite QuickLook index.sqlite" "${uhome}/Library/Caches/com.apple.QuickLook.thumbnailcache/index.sqlite"

  # QuickLook thumbnails.data, Recent Items, Biome, Autosave, Spelling, History, Trash
  report_artifact_surface "QuickLook thumbnails.data" "${uhome}/Library/Caches/com.apple.QuickLook.thumbnailcache/thumbnails.data"
  report_artifact_surface "SharedFileList (.sfl2/.sfl3)" "${uhome}/Library/Application Support/com.apple.sharedfilelist"
  report_artifact_surface "Biome Activity Streams" "${uhome}/Library/Biome"
  report_artifact_surface "Cocoa Autosave Information" "${uhome}/Library/Autosave Information"
  report_artifact_surface "Dynamic Lexicon (~/Library/Spelling)" "${uhome}/Library/Spelling"
  report_artifact_surface "Shell History (~/.zsh_history)" "${uhome}/.zsh_history"
  report_artifact_surface "User Trash (~/.Trash)" "${uhome}/.Trash"
done

# ------------------------------------------------------------------------------
# 6. Volume-Level Indexes, Unified Logs & FSEvents
# ------------------------------------------------------------------------------
print "\n[6/7] Volume-Level Indexes, Logs & FSEvents"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  report_artifact_surface "Volume FSEvents (/System/Volumes/Data/.fseventsd)" "/System/Volumes/Data/.fseventsd"
  report_artifact_surface "Root FSEvents (/.fseventsd)" "/.fseventsd"
  report_artifact_surface "Spotlight Index (/System/Volumes/Data/.Spotlight-V100)" "/System/Volumes/Data/.Spotlight-V100"
  () {
    setopt LOCAL_OPTIONS NULL_GLOB
    local -a ql_sys=( /private/var/folders/*/*/C/com.apple.QuickLook.thumbnailcache(DN/) )
    local d
    for d in "${ql_sys[@]}"; do
      report_artifact_surface "VarFolders QuickLook Cache" "$d"
    done
  }
else
  report_artifact_surface "Volume FSEvents (.fseventsd)" "${SANDBOX_ROOT}/.fseventsd"
  report_artifact_surface "Data Volume FSEvents" "${SANDBOX_ROOT}/System/Volumes/Data/.fseventsd"
  report_artifact_surface "Spotlight Index (.Spotlight-V100)" "${SANDBOX_ROOT}/.Spotlight-V100"
  report_artifact_surface "Unified Logs (private/var/db/diagnostics)" "${SANDBOX_ROOT}/private/var/db/diagnostics"
  report_artifact_surface "DiagnosticReports" "${SANDBOX_ROOT}/Library/Logs/DiagnosticReports"
fi

# ------------------------------------------------------------------------------
# 7. Surgical Ablation Packs / Elective Modules (--ablation-pack / --module)
# ------------------------------------------------------------------------------
print "\n[7/7] Surgical Ablation & Elective Module Surfaces"
if (( ${#RESOLVED_MODULES} == 0 )); then
  print "  (No ablation packs loaded; pass --ablation-pack <pack_dir> to inspect pack-specific artifacts)"
else
  for mod_dir in "${RESOLVED_MODULES[@]}"; do
    print "  --- Ablation Pack: ${mod_dir:t} ---"
    unset -f ablation_preflight ablation_p0_quiesce ablation_p1_purge ablation_p2_sqlite \
             module_preflight module_p0_quiesce module_p1_purge module_p2_sqlite 2>/dev/null || true
    OBLITERATE_MODULE_DIR="$mod_dir"
    OBLITERATE_ABLATION_DIR="$mod_dir"
    if [[ -f "${mod_dir}/ablation.zsh" ]]; then
      source "${mod_dir}/ablation.zsh"
    else
      source "${mod_dir}/module.zsh"
    fi
    if (( $+functions[ablation_preflight] )); then
      ablation_preflight
    elif (( $+functions[module_preflight] )); then
      module_preflight
    else
      print "  (preflight hook not defined in ${mod_dir:t})"
    fi
  done
fi

print "\n=============================================================================="
print " PREFLIGHT SUMMARY"
print "   Populated Vector Categories : ${TOTAL_PRESENT_VECTORS}"
print "   Enumerated Artifact Files   : ${TOTAL_ARTIFACT_FILES}"
print "   Enumerated Artifact Bytes   : ${TOTAL_ARTIFACT_BYTES}"
print "   Boundary / Persistence Warns: ${BOUNDARY_WARNINGS}"
print "   Elective Modules Loaded     : ${#RESOLVED_MODULES}"
print "   Recommended Sanitization    : Tier-2 (crypto-obliterate: P0..P7) for NAND"
print "                                 adversary; Tier-1 (live-surgical: P0..P6)"
print "                                 for container-only scope."
print "=============================================================================="

if (( OUTPUT_JSON == 1 )); then
  printf '{"mode":"%s","modules":%d,"present_vectors":%d,"artifact_files":%d,"artifact_bytes":%d,"boundary_warnings":%d}\n' \
    "$OBLITERATE_MODE" "${#RESOLVED_MODULES}" "$TOTAL_PRESENT_VECTORS" "$TOTAL_ARTIFACT_FILES" "$TOTAL_ARTIFACT_BYTES" "$BOUNDARY_WARNINGS"
fi

exit 0
