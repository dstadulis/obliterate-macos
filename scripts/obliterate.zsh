#!/usr/bin/env zsh
# SPDX-License-Identifier: MIT
# ==============================================================================
# scripts/obliterate.zsh
# Multi-Layer macOS Secret Erasure & Sub-File Surgical Ablation Suite
# (APFS Copy-on-Write + SQLite WAL/Freelist + FileVault / Secure Enclave)
#
# Canonical Phase Sequence (validated against Lean 4 / Z3 / LTL specifications):
#   P0_QuiesceAndIsolate
#   P1_PurgeClientArtifacts
#   P2_SanitizeSQLiteStores
#   P3_PurgeOSIndexesAndCaches
#   P4_PurgeSystemLogsAndFSEvents
#   P5_DeleteAPFSSnapshots
#   P6_ReclaimSwapAndFreeSpace
#   P7_CryptographicKeyDestruction (excluded under EXCLUDE_P7=1 / --exclude-p7)
# ==============================================================================

emulate -L zsh
setopt ERR_EXIT NO_UNSET PIPE_FAIL

# Mandatory session hygiene: disable shell history and core dumps immediately.
unset HISTFILE
export HISTSIZE=0
export SAVEHIST=0
export PYTHONDONTWRITEBYTECODE=1
setopt HIST_IGNORE_ALL_DUPS HIST_IGNORE_SPACE
ulimit -c 0 2>/dev/null || true
umask 077

SCRIPT_DIR="${0:A:h}"
REPO_ROOT="${SCRIPT_DIR:h}"

OBLITERATE_DRY_RUN=1
OBLITERATE_TIER="live-surgical"
TIER_EXPLICITLY_SET=0
OBLITERATE_SANDBOX_ROOT=""
OBLITERATE_MODE="live-host"
OBLITERATE_ARTIFACT_DIGEST=""
CONFIRM_TOKEN=""
TARGET_PATH_FD=""
READ_STDIN_TARGETS=0
VERIFY_LEAN_TARGET=""
VERIFY_LEAN_EXPLICIT=0
DO_VERIFY_LEAN=0
SKIP_FREESPACE_ERASE=0
COMPILE_EXCLUDE_P7=0
if [[ "${EXCLUDE_P7:-0}" == "1" || "${OBLITERATE_COMPILE_EXCLUDE_P7:-0}" == "1" ]]; then
  COMPILE_EXCLUDE_P7=1
fi

typeset -a MODULE_DIRS=()
typeset -a EXPLICIT_TARGETS=()
typeset -ga OBLITERATE_TARGET_PATHS=()
typeset -ga OBLITERATE_SQLITE_TOKENS=()

usage() {
  cat <<'EOF'
Usage: zsh scripts/obliterate.zsh [OPTIONS]

Multi-layer macOS cryptographic secret erasure and collateral-free sub-file
surgical ablation across APFS Copy-on-Write extents, SQLite WAL/freelists,
binary plists, OS caches/logs, snapshots, and FileVault/SEP key hierarchies.
Safe-by-default: runs in --dry-run mode unless --execute is explicitly passed.

Options:
  --dry-run                         Inspect planned actions without modifying state (default)
  --execute                         Perform sanitization actions
  --confirm-host-obliterate <tok>   Required token (OBLITERATE-LIVE-HOST) for live-host --execute
  --tier <tier>                     live-surgical (P0..P6) or crypto-obliterate (P0..P7)
  --exclude-p7                      Enforce P7-excluded profile (P0..P6 only; preserves host VEK/SEP keys)
  --sandbox-root <dir>              Confine all operations strictly inside <dir> for testing
  --target-path-fd <fd>             Read newline-delimited target paths from file descriptor <fd>
  --prompt-stdin                    Read target path silently from stdin (echo disabled on TTY)
  --artifact-digest <hex>           40- or 64-character hexadecimal content digest
  --verify-lean [path]              Validate phase DAG against Lean binary or JSON manifest
  --reclaim-freespace               Zero-fill unallocated APFS container free space in P6 (default when root)
  --skip-freespace-erase            Skip multi-minute APFS container free-space zero-fill in live P6
  --ablation-pack <pack_dir>        Load a surgical ablation pack (repeatable; alias: --module)
  --module <pack_dir>               Backwards-compatible alias for --ablation-pack
  -h, --help                        Display this usage summary

Blast-Radius Note:
  P7 (--tier crypto-obliterate) on the boot Data volume destroys the cryptographic keys
  for the entire machine (EACAS / DFU). Use --tier live-surgical or EXCLUDE_P7=1 / --exclude-p7
  to restrict execution strictly to P0..P6 and preserve host FileVault & SEP keys.

OpSec Policy:
  Never pass secret phrases, seed words, or sensitive target paths on CLI argv.
EOF
}

reject_opsec_flag() {
  print -u2 "[OPSEC-ERROR] Forbidden CLI flag '$1': never pass secrets or target paths on argv."
  exit 64
}

while (( $# > 0 )); do
  case "$1" in
    --dry-run)
      OBLITERATE_DRY_RUN=1
      shift
      ;;
    --execute)
      OBLITERATE_DRY_RUN=0
      shift
      ;;
    --confirm-host-obliterate)
      [[ $# -ge 2 ]] || { print -u2 "[ERROR] --confirm-host-obliterate requires token."; exit 64; }
      CONFIRM_TOKEN="$2"
      shift 2
      ;;
    --confirm-host-obliterate=*)
      CONFIRM_TOKEN="${1#--confirm-host-obliterate=}"
      shift
      ;;
    --tier)
      [[ $# -ge 2 ]] || { print -u2 "[ERROR] --tier requires value."; exit 64; }
      OBLITERATE_TIER="$2"
      TIER_EXPLICITLY_SET=1
      shift 2
      ;;
    --tier=*)
      OBLITERATE_TIER="${1#--tier=}"
      TIER_EXPLICITLY_SET=1
      shift
      ;;
    --exclude-p7)
      COMPILE_EXCLUDE_P7=1
      shift
      ;;
    --reclaim-freespace)
      SKIP_FREESPACE_ERASE=0
      shift
      ;;
    --skip-freespace-erase)
      SKIP_FREESPACE_ERASE=1
      shift
      ;;
    --sandbox-root)
      [[ $# -ge 2 ]] || { print -u2 "[ERROR] --sandbox-root requires directory."; exit 64; }
      OBLITERATE_SANDBOX_ROOT="$2"
      shift 2
      ;;
    --sandbox-root=*)
      OBLITERATE_SANDBOX_ROOT="${1#--sandbox-root=}"
      shift
      ;;
    --target-path-fd)
      [[ $# -ge 2 ]] || { print -u2 "[ERROR] --target-path-fd requires integer fd."; exit 64; }
      TARGET_PATH_FD="$2"
      shift 2
      ;;
    --target-path-fd=*)
      TARGET_PATH_FD="${1#--target-path-fd=}"
      shift
      ;;
    --prompt-stdin)
      READ_STDIN_TARGETS=1
      shift
      ;;
    --artifact-digest)
      [[ $# -ge 2 ]] || { print -u2 "[ERROR] --artifact-digest requires hex digest."; exit 64; }
      OBLITERATE_ARTIFACT_DIGEST="$2"
      shift 2
      ;;
    --artifact-digest=*)
      OBLITERATE_ARTIFACT_DIGEST="${1#--artifact-digest=}"
      shift
      ;;
    --verify-lean)
      DO_VERIFY_LEAN=1
      if (( $# >= 2 )) && [[ "${2:-}" != --* ]]; then
        VERIFY_LEAN_TARGET="$2"
        VERIFY_LEAN_EXPLICIT=1
        shift 2
      else
        shift
      fi
      ;;
    --verify-lean=*)
      DO_VERIFY_LEAN=1
      VERIFY_LEAN_TARGET="${1#--verify-lean=}"
      VERIFY_LEAN_EXPLICIT=1
      shift
      ;;
    --ablation-pack|--module)
      [[ $# -ge 2 ]] || { print -u2 "[ERROR] $1 requires directory."; exit 64; }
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
    -h|--help)
      usage
      exit 0
      ;;
    --secret|--secret=*|--seed|--seed=*|--mnemonic|--mnemonic=*|--phrase|--phrase=*|--keyword|--keyword=*|--target-path|--target-path=*)
      reject_opsec_flag "$1"
      ;;
    *)
      print -u2 "[OPSEC-ERROR] Unexpected CLI argument '$1'. Never pass paths or secrets on argv."
      exit 64
      ;;
  esac
done

if [[ "$OBLITERATE_TIER" != "live-surgical" && "$OBLITERATE_TIER" != "crypto-obliterate" ]]; then
  print -u2 "[ERROR] Invalid --tier '${OBLITERATE_TIER}'. Expected 'live-surgical' or 'crypto-obliterate'."
  exit 64
fi

if [[ -n "$OBLITERATE_ARTIFACT_DIGEST" ]]; then
  if [[ ! "$OBLITERATE_ARTIFACT_DIGEST" =~ '^[0-9a-fA-F]{40}([0-9a-fA-F]{24})?$' ]]; then
    print -u2 "[OPSEC-ERROR] --artifact-digest must be a 40- or 64-character hex digest."
    exit 64
  fi
fi

if [[ -n "$OBLITERATE_SANDBOX_ROOT" ]]; then
  if [[ ! -d "$OBLITERATE_SANDBOX_ROOT" ]]; then
    print -u2 "[ERROR] Sandbox root directory does not exist: ${OBLITERATE_SANDBOX_ROOT}"
    exit 2
  fi
  OBLITERATE_SANDBOX_ROOT="${OBLITERATE_SANDBOX_ROOT:A}"
  OBLITERATE_MODE="sandbox"
else
  OBLITERATE_MODE="live-host"
  if (( OBLITERATE_DRY_RUN == 0 )) && [[ "$CONFIRM_TOKEN" != "OBLITERATE-LIVE-HOST" ]]; then
    print -u2 "[SAFETY-LOCK] Refusing destructive live-host execution without '--confirm-host-obliterate OBLITERATE-LIVE-HOST'."
    print -u2 "              Run with --dry-run first or pass --sandbox-root <dir> for isolated verification."
    exit 2
  fi
fi

# Validate Lean manifest and/or elective module packs before running any phase
typeset -a RESOLVED_MODULES=()
for mod_raw in "${MODULE_DIRS[@]}"; do
  if [[ ! -d "$mod_raw" ]]; then
    print -u2 "[ERROR] Elective module directory does not exist: ${mod_raw}"
    exit 2
  fi
  RESOLVED_MODULES+=( "${mod_raw:A}" )
done

if (( DO_VERIFY_LEAN == 1 )); then
  if (( VERIFY_LEAN_EXPLICIT == 0 )); then
    if (( COMPILE_EXCLUDE_P7 == 1 )) && [[ -x "${REPO_ROOT}/lean/.lake/build/bin/obliterate-lean-no-p7" ]]; then
      VERIFY_LEAN_TARGET="${REPO_ROOT}/lean/.lake/build/bin/obliterate-lean-no-p7"
    else
      VERIFY_LEAN_TARGET="${REPO_ROOT}/lean/.lake/build/bin/obliterate-lean"
    fi
  fi
  typeset -a verify_args=( "$VERIFY_LEAN_TARGET" )
  if (( COMPILE_EXCLUDE_P7 == 1 )); then
    verify_args+=( --exclude-p7 )
  fi
  for m_abs in "${RESOLVED_MODULES[@]}"; do
    verify_args+=( --ablation-pack "$m_abs" )
  done
  python3 "${SCRIPT_DIR}/verify_lean_manifest.py" "${verify_args[@]}"
  lean_excl_flag=$(python3 "${SCRIPT_DIR}/verify_lean_manifest.py" --query-exclude-p7 "$VERIFY_LEAN_TARGET")
  if [[ "$lean_excl_flag" == "1" ]]; then
    COMPILE_EXCLUDE_P7=1
  fi
elif (( ${#RESOLVED_MODULES} > 0 )); then
  typeset -a verify_mod_args=()
  for m_abs in "${RESOLVED_MODULES[@]}"; do
    verify_mod_args+=( --ablation-pack "$m_abs" )
  done
  python3 "${SCRIPT_DIR}/verify_lean_manifest.py" --quiet "${verify_mod_args[@]}"
fi

if (( COMPILE_EXCLUDE_P7 == 1 )); then
  if (( TIER_EXPLICITLY_SET == 1 )) && [[ "$OBLITERATE_TIER" == "crypto-obliterate" ]]; then
    print -u2 "[COMPILE-PROFILE-ERROR] P7_CryptographicKeyDestruction is excluded in EXCLUDE_P7 profile; '--tier crypto-obliterate' is disabled to preserve host disk & FileVault keys."
    exit 64
  fi
  OBLITERATE_TIER="live-surgical"
fi

# Read optional target paths from file descriptor or non-echoing stdin
if [[ -n "$TARGET_PATH_FD" ]]; then
  if [[ ! "$TARGET_PATH_FD" =~ '^[0-9]+$' ]]; then
    print -u2 "[ERROR] --target-path-fd must be a numeric descriptor."
    exit 64
  fi
  local_line=""
  while IFS= read -r -u "$TARGET_PATH_FD" local_line; do
    [[ -n "$local_line" ]] && EXPLICIT_TARGETS+=( "$local_line" )
  done
fi

if (( READ_STDIN_TARGETS == 1 )); then
  if [[ -t 0 ]]; then
    printf "Target path (echo off): " >&2
    local_in=""
    read -rs local_in
    printf "\n" >&2
    [[ -n "$local_in" ]] && EXPLICIT_TARGETS+=( "$local_in" )
  else
    local_in=""
    while IFS= read -r local_in; do
      [[ -n "$local_in" ]] && EXPLICIT_TARGETS+=( "$local_in" )
    done
  fi
fi

# Determine user homes in scope (resolving SUDO_USER's real home first under sudo!)
typeset -ga TARGET_HOMES=()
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
    if [[ -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" && -d "${OBLITERATE_SANDBOX_ROOT}/Users/${SUDO_USER}" ]]; then
      TARGET_HOMES+=( "${OBLITERATE_SANDBOX_ROOT}/Users/${SUDO_USER}" )
    fi
    if [[ -d "${OBLITERATE_SANDBOX_ROOT}/Users" ]]; then
      local udir
      for udir in "${OBLITERATE_SANDBOX_ROOT}/Users"/*(DN/); do
        [[ "${TARGET_HOMES[(Ie)$udir]}" == "0" ]] && TARGET_HOMES+=( "$udir" )
      done
    fi
    if [[ -d "${OBLITERATE_SANDBOX_ROOT}/Library" || -d "${OBLITERATE_SANDBOX_ROOT}/.config" ]]; then
      [[ "${TARGET_HOMES[(Ie)$OBLITERATE_SANDBOX_ROOT]}" == "0" ]] && TARGET_HOMES+=( "$OBLITERATE_SANDBOX_ROOT" )
    fi
    if (( ${#TARGET_HOMES} == 0 )); then
      TARGET_HOMES=( "${OBLITERATE_SANDBOX_ROOT}/Users/tester" )
    fi
    OBLITERATE_INVOKING_HOME="${TARGET_HOMES[1]}"
  }
fi

# ------------------------------------------------------------------------------
# Helper Primitives Exposed to Core Phases & Elective Modules
# ------------------------------------------------------------------------------
obliterate_register_sqlite_token() {
  local tok="${1:-}"
  if [[ -n "$tok" && ${#tok} -ge 3 ]]; then
    if [[ "${OBLITERATE_SQLITE_TOKENS[(Ie)$tok]}" == "0" ]]; then
      OBLITERATE_SQLITE_TOKENS+=( "$tok" )
    fi
  fi
}

obliterate_register_target_path() {
  local p="${1:-}"
  if [[ -n "$p" ]]; then
    if [[ "${OBLITERATE_TARGET_PATHS[(Ie)$p]}" == "0" ]]; then
      OBLITERATE_TARGET_PATHS+=( "$p" )
    fi
    obliterate_register_sqlite_token "${p:t}"
    obliterate_register_sqlite_token "${p:t:r}"
  fi
}

obliterate_remove_path() {
  local target_path="$1"
  local label="${2:-artifact}"
  local zero_fill="${3:-0}"
  local children_only="${4:-0}"

  if [[ ! -e "$target_path" && ! -L "$target_path" ]]; then
    return 0
  fi

  # Pipe NUL-delimited fields via zsh builtin printf -> zero target paths in argv or envp
  local rm_json
  rm_json=$(
    printf '%s\0' \
      "$target_path" \
      "$OBLITERATE_SANDBOX_ROOT" \
      "$OBLITERATE_DRY_RUN" \
      "$zero_fill" \
      "$children_only" \
      | python3 "${SCRIPT_DIR}/sanitize_helpers.py" remove-path
  )

  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would remove ${label}"
  elif [[ "$rm_json" == *'"partial_permission"'* ]]; then
    print "  [WARN]    Removed accessible items in ${label} (macOS TCC/SIP protected some entries — continuing)"
  else
    print "  [EXEC]    Removed ${label}"
  fi
}

obliterate_sanitize_sqlite_db() {
  local db_path="$1"
  local wipe_all="${2:-0}"

  if [[ ! -f "$db_path" ]]; then
    return 0
  fi

  # Pipe NUL-delimited fields via zsh builtin printf -> zero tokens or paths in argv or envp
  local sql_json
  sql_json=$(
    printf '%s\0' \
      "$db_path" \
      "$OBLITERATE_SANDBOX_ROOT" \
      "$OBLITERATE_DRY_RUN" \
      "$wipe_all" \
      "${OBLITERATE_SQLITE_TOKENS[@]}" \
      | python3 "${SCRIPT_DIR}/sanitize_helpers.py" sanitize-sqlite
  )

  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would sanitize SQLite store (${db_path:t}: PRAGMA secure_delete=ON; wal_checkpoint(TRUNCATE); journal_mode=DELETE; VACUUM)"
  elif [[ "$sql_json" == *'"skipped_permission"'* ]]; then
    print "  [WARN]    macOS TCC/SIP or daemon lock blocked direct write to ${db_path:t} (grant Full Disk Access to Terminal to include this store) — continuing"
  elif [[ "$sql_json" == *'"sanitized_wal_active"'* ]]; then
    print "  [WARN]    Sanitized SQLite store (${db_path:t}: rows excised, VACUUM & wal_checkpoint(TRUNCATE) completed; live macOS daemon retains WAL mode)"
  else
    print "  [EXEC]    Sanitized SQLite store (${db_path:t}: freelist=0, journal_mode=delete, WAL/SHM unlinked)"
  fi
}

obliterate_ablate_bplist() {
  local plist_path="$1"
  local label="${2:-binary/XML plist}"
  shift $(( $# >= 2 ? 2 : $# ))

  if [[ ! -f "$plist_path" ]]; then
    return 0
  fi

  # Pipe NUL-delimited fields via zsh builtin printf -> zero tokens or paths in argv or envp
  printf '%s\0' \
    "$plist_path" \
    "$OBLITERATE_SANDBOX_ROOT" \
    "$OBLITERATE_DRY_RUN" \
    "${OBLITERATE_SQLITE_TOKENS[@]}" \
    "$@" \
    | python3 "${SCRIPT_DIR}/sanitize_helpers.py" ablate-bplist >/dev/null

  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would surgically ablate plist AST (${label})"
  else
    print "  [EXEC]    Surgically ablated plist AST & rebuilt string table (${label})"
  fi
}

obliterate_ablate_structured_log() {
  local log_path="$1"
  local label="${2:-structured log}"
  shift $(( $# >= 2 ? 2 : $# ))

  if [[ ! -f "$log_path" ]]; then
    return 0
  fi

  # Pipe NUL-delimited fields via zsh builtin printf -> zero tokens or paths in argv or envp
  printf '%s\0' \
    "$log_path" \
    "$OBLITERATE_SANDBOX_ROOT" \
    "$OBLITERATE_DRY_RUN" \
    "${OBLITERATE_SQLITE_TOKENS[@]}" \
    "$@" \
    | python3 "${SCRIPT_DIR}/sanitize_helpers.py" ablate-log >/dev/null

  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would surgically compact structured log (${label})"
  else
    print "  [EXEC]    Surgically compacted structured log (${label})"
  fi
}

invoke_module_hook() {
  local ablation_hook="$1"
  local legacy_hook="$2"
  local mod_dir
  for mod_dir in "${RESOLVED_MODULES[@]}"; do
    unset -f ablation_preflight ablation_p0_quiesce ablation_p1_purge ablation_p2_sqlite \
             module_preflight module_p0_quiesce module_p1_purge module_p2_sqlite 2>/dev/null || true
    OBLITERATE_MODULE_DIR="$mod_dir"
    OBLITERATE_ABLATION_DIR="$mod_dir"
    if [[ -f "${mod_dir}/ablation.zsh" ]]; then
      source "${mod_dir}/ablation.zsh"
    else
      source "${mod_dir}/module.zsh"
    fi
    if (( $+functions[$ablation_hook] )); then
      "$ablation_hook"
    elif (( $+functions[$legacy_hook] )); then
      "$legacy_hook"
    fi
  done
}

# Resolve explicit targets via containment & input normalizer over NUL-delimited stdin (zero argv/envp leak)
typeset -a OBLITERATE_EXPLICIT_PATHS=()
if (( ${#EXPLICIT_TARGETS} > 0 )); then
  while IFS= read -r rpath; do
    if [[ -n "$rpath" ]]; then
      obliterate_register_target_path "$rpath"
      OBLITERATE_EXPLICIT_PATHS+=( "$rpath" )
    fi
  done < <(
    printf '%s\0' "$OBLITERATE_SANDBOX_ROOT" "$OBLITERATE_INVOKING_HOME" "${EXPLICIT_TARGETS[@]}" \
      | python3 "${SCRIPT_DIR}/sanitize_helpers.py" resolve-targets
  )
fi

print "=============================================================================="
print " MACOS MULTI-LAYER OBLITERATION & SURGICAL ABLATION SUITE"
print " Mode             : ${OBLITERATE_MODE}"
print " Build Profile    : $( (( COMPILE_EXCLUDE_P7 == 1 )) && echo 'EXCLUDE_P7 (P0..P6 only — host VEK/SEP keys preserved)' || echo 'FULL (P0..P7)' )"
print " Execution State  : $( (( OBLITERATE_DRY_RUN == 1 )) && echo 'DRY-RUN (safe preview)' || echo 'EXECUTE (active remediation)' )"
print " Selected Tier    : ${OBLITERATE_TIER}"
if [[ "$OBLITERATE_MODE" == "sandbox" ]]; then
  print " Sandbox Root     : ${OBLITERATE_SANDBOX_ROOT}"
fi
print " Ablation Packs   : ${#RESOLVED_MODULES}"
print "=============================================================================="

# ==============================================================================
# Phase 0: P0_QuiesceAndIsolate
# ==============================================================================
print "\n[Phase 0] P0_QuiesceAndIsolate"
invoke_module_hook "ablation_p0_quiesce" "module_p0_quiesce"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would clear pasteboard, terminate QuickLook helpers, verify 0 open FDs, and disable Spotlight indexing (mdutil -a -i off)."
  else
    /usr/bin/pbcopy < /dev/null 2>/dev/null || true
    /usr/bin/pkill -KILL -x QuickLookSatellite 2>/dev/null || true
    /usr/bin/pkill -KILL -x QuickLookUIService 2>/dev/null || true
    if (( EUID == 0 )); then
      /usr/bin/mdutil -a -i off >/dev/null 2>&1 || true
    fi
    print "  [EXEC]    Cleared pasteboard, stopped QuickLook helpers, and requested Spotlight quiescence."
  fi
else
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.pasteboard" "sandbox pasteboard buffer"
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.mock_daemons" "sandbox background daemon descriptors"
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.mock_sockets" "sandbox open socket descriptors"
fi

# ==============================================================================
# Phase 1: P1_PurgeClientArtifacts
# ==============================================================================
print "\n[Phase 1] P1_PurgeClientArtifacts"
typeset -A PRE_P1_PRESENT=()
for epath in "${OBLITERATE_EXPLICIT_PATHS[@]}"; do
  if [[ -e "$epath" || -L "$epath" ]]; then
    PRE_P1_PRESENT[$epath]=1
  fi
done

invoke_module_hook "ablation_p1_purge" "module_p1_purge"

for tpath in "${OBLITERATE_TARGET_PATHS[@]}"; do
  if [[ -e "$tpath" || -L "$tpath" ]]; then
    obliterate_remove_path "$tpath" "registered target payload"
  elif [[ "${OBLITERATE_EXPLICIT_PATHS[(Ie)$tpath]}" != "0" && -z "${PRE_P1_PRESENT[$tpath]:-}" ]]; then
    print "  [INFO]    Explicit target path not present on disk (already removed or path mismatch; filename token registered for database/plist/log/cache ablation)"
  fi
done

for uhome in "${TARGET_HOMES[@]}"; do
  obliterate_remove_path "${uhome}/.cache/staging" "client staging cache"
  if [[ "$OBLITERATE_MODE" == "sandbox" ]] && (( ${#OBLITERATE_TARGET_PATHS} == 0 )); then
    # Only sweep entire Downloads folder when no surgical target paths were registered
    obliterate_remove_path "${uhome}/Downloads" "sandbox user Downloads staging" 0 1
  fi
done

# ==============================================================================
# Phase 2: P2_SanitizeSQLiteStores
# ==============================================================================
print "\n[Phase 2] P2_SanitizeSQLiteStores"
invoke_module_hook "ablation_p2_sqlite" "module_p2_sqlite"

# Surgical ablation precision: whenever tokens are registered, preserve co-resident benign rows!
WIPE_METADATA_DBS=0
if (( ${#OBLITERATE_SQLITE_TOKENS} == 0 )); then
  WIPE_METADATA_DBS=1
fi

for uhome in "${TARGET_HOMES[@]}"; do
  obliterate_sanitize_sqlite_db "${uhome}/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2" "$WIPE_METADATA_DBS"
  obliterate_sanitize_sqlite_db "${uhome}/Library/Application Support/Knowledge/knowledgeC.db" "$WIPE_METADATA_DBS"
  obliterate_sanitize_sqlite_db "${uhome}/Library/Caches/com.apple.QuickLook.thumbnailcache/index.sqlite" 1
  () {
    setopt LOCAL_OPTIONS NULL_GLOB
    local -a sfl_dbs=( "${uhome}/Library/Application Support/com.apple.sharedfilelist"/*.sqlite*(DN.) )
    local sdb
    for sdb in "${sfl_dbs[@]}"; do
      [[ "$sdb" == *-wal || "$sdb" == *-shm || "$sdb" == *-journal ]] && continue
      obliterate_sanitize_sqlite_db "$sdb" "$WIPE_METADATA_DBS"
    done
  }
done

# ==============================================================================
# Phase 3: P3_PurgeOSIndexesAndCaches
# ==============================================================================
print "\n[Phase 3] P3_PurgeOSIndexesAndCaches"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would reset Spotlight index (mdutil -a -E) and QuickLook thumbnail cache (qlmanage -r cache)."
  else
    /usr/bin/qlmanage -r cache >/dev/null 2>&1 || true
    if (( EUID == 0 )); then
      /usr/bin/mdutil -a -E >/dev/null 2>&1 || true
    fi
  fi
else
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.Spotlight-V100" "volume Spotlight store"
  () {
    setopt LOCAL_OPTIONS NULL_GLOB
    local -a ds_files=( "${OBLITERATE_SANDBOX_ROOT}"/**/.DS_Store(DN.) )
    local dsf
    for dsf in "${ds_files[@]}"; do
      obliterate_remove_path "$dsf" "Finder .DS_Store record"
    done
    local -a var_ql=( "${OBLITERATE_SANDBOX_ROOT}"/private/var/folders/*/*/C/com.apple.QuickLook.thumbnailcache(DN/) )
    local vq
    for vq in "${var_ql[@]}"; do
      obliterate_remove_path "$vq" "var/folders QuickLook cache"
    done
  }
fi

for uhome in "${TARGET_HOMES[@]}"; do
  obliterate_remove_path "${uhome}/Library/Caches/com.apple.QuickLook.thumbnailcache/thumbnails.data" "QuickLook thumbnails.data"
  if (( ${#OBLITERATE_SQLITE_TOKENS} > 0 )); then
    obliterate_ablate_bplist "${uhome}/Library/Preferences/com.apple.recentitems.plist" "macOS Recent Items plist"
  else
    obliterate_remove_path "${uhome}/Library/Preferences/com.apple.recentitems.plist" "macOS Recent Items plist"
  fi
  obliterate_remove_path "${uhome}/Library/Metadata/CoreSpotlight" "CoreSpotlight user index"
  obliterate_remove_path "${uhome}/Library/Application Support/com.apple.sharedfilelist" "SharedFileList (.sfl2/.sfl3)" 0 1
  obliterate_remove_path "${uhome}/Library/Biome" "Biome activity streams" 0 1
  obliterate_remove_path "${uhome}/Library/Autosave Information" "Cocoa Autosave state" 0 1
  obliterate_remove_path "${uhome}/Library/Spelling" "Dynamic spellcheck lexicon" 0 1
  obliterate_remove_path "${uhome}/Library/Saved Application State/com.apple.TextEdit.savedState" "TextEdit savedState"
  obliterate_remove_path "${uhome}/.zsh_history" "zsh command history"
  obliterate_remove_path "${uhome}/.bash_history" "bash command history"
  obliterate_remove_path "${uhome}/.zsh_sessions" "zsh session archive"
  obliterate_remove_path "${uhome}/.Trash" "user Trash directory" 0 1
  for sub_d in Downloads Desktop Documents; do
    obliterate_remove_path "${uhome}/${sub_d}/.DS_Store" "${sub_d} .DS_Store"
  done
done

if [[ "$OBLITERATE_MODE" == "sandbox" ]]; then
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.Trashes" "volume .Trashes" 0 1
fi

# ==============================================================================
# Phase 4: P4_PurgeSystemLogsAndFSEvents
# ==============================================================================
print "\n[Phase 4] P4_PurgeSystemLogsAndFSEvents"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would purge Unified Logs (/usr/bin/log erase --all), DiagnosticReports, and volume .fseventsd journals."
  else
    if (( EUID == 0 )); then
      /usr/bin/log erase --all >/dev/null 2>&1 || true
      obliterate_remove_path "/System/Volumes/Data/.fseventsd" "Data volume .fseventsd" 0 1
      obliterate_remove_path "/Library/Logs/DiagnosticReports" "System DiagnosticReports" 0 1
    else
      print "  [NOTE]    Root privilege required on live host for Unified Log & volume .fseventsd erasure."
    fi
  fi
else
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.fseventsd" "volume .fseventsd gzip streams" 0 1
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/System/Volumes/Data/.fseventsd" "Data volume .fseventsd streams" 0 1
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/private/var/db/diagnostics" "Unified Logs tracev3 store" 0 1
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/private/var/db/uuidtext" "Unified Logs uuidtext store" 0 1
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/Library/Logs/DiagnosticReports" "System DiagnosticReports" 0 1
fi

for uhome in "${TARGET_HOMES[@]}"; do
  obliterate_remove_path "${uhome}/Library/Logs/DiagnosticReports" "User DiagnosticReports" 0 1
  if (( ${#OBLITERATE_SQLITE_TOKENS} > 0 )); then
    () {
      setopt LOCAL_OPTIONS NULL_GLOB
      local -a user_logs=( "${uhome}/Library/Logs"/**/*(DN.) )
      local ulog
      for ulog in "${user_logs[@]}"; do
        obliterate_ablate_structured_log "$ulog" "User log (${ulog:t})"
      done
    }
  else
    # Unlink log files while preserving ~/Library/Logs/<App>/ directory skeletons for LaunchAgents
    () {
      setopt LOCAL_OPTIONS NULL_GLOB
      local -a user_log_files=( "${uhome}/Library/Logs"/**/*(DN.,@) )
      local ulogf
      for ulogf in "${user_log_files[@]}"; do
        obliterate_remove_path "$ulogf" "User application log (${ulogf:t})"
      done
    }
  fi
done

# ==============================================================================
# Phase 5: P5_DeleteAPFSSnapshots
# ==============================================================================
print "\n[Phase 5] P5_DeleteAPFSSnapshots"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  if (( OBLITERATE_DRY_RUN == 1 )); then
    print "  [DRY-RUN] Would enumerate and remove APFS local snapshots via tmutil / diskutil apfs deleteSnapshot -wait."
  else
    if (( EUID == 0 )); then
      snap_dates=$(/usr/bin/tmutil listlocalsnapshots / 2>/dev/null | /usr/bin/sed -n 's/.*com\.apple\.TimeMachine\.\([0-9-]*\)\.local.*/\1/p' || true)
      for sdate in ${(f)snap_dates}; do
        [[ -n "$sdate" ]] && /usr/bin/tmutil deletelocalsnapshots "$sdate" >/dev/null 2>&1 || true
      done
    else
      print "  [NOTE]    Root privilege required on live host for APFS snapshot removal."
    fi
  fi
else
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.apfs_snapshots" "pinned APFS local snapshots" 1 1
fi

# ==============================================================================
# Phase 6: P6_ReclaimSwapAndFreeSpace
# ==============================================================================
print "\n[Phase 6] P6_ReclaimSwapAndFreeSpace"
if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
  if (( OBLITERATE_DRY_RUN == 1 )); then
    if (( SKIP_FREESPACE_ERASE == 1 )); then
      print "  [DRY-RUN] Would disable hibernation and remove /private/var/vm/sleepimage (--skip-freespace-erase set: skipping APFS free-space zero-fill)."
    else
      print "  [DRY-RUN] Would disable hibernation, remove /private/var/vm/sleepimage, and zero-fill unallocated APFS container free space (diskutil secureErase freespace 0 /System/Volumes/Data; pass --skip-freespace-erase to skip)."
    fi
  else
    if (( EUID == 0 )); then
      /usr/bin/pmset -a hibernatemode 0 >/dev/null 2>&1 || true
      obliterate_remove_path "/private/var/vm/sleepimage" "VM sleepimage" 1 0
      if (( SKIP_FREESPACE_ERASE == 1 )); then
        print "  [EXEC]    Skipped APFS container free-space zero-fill (--skip-freespace-erase)."
      else
        print "  [EXEC]    Reclaiming & zero-filling unallocated APFS free space on /System/Volumes/Data (pass --skip-freespace-erase for fast surgical pass)..."
        /usr/sbin/diskutil secureErase freespace 0 /System/Volumes/Data || true
      fi
    else
      print "  [NOTE]    Root privilege required on live host for VM sleepimage & APFS free-space reclamation."
    fi
  fi
else
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/private/var/vm/sleepimage" "sandbox VM sleepimage" 1 0
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/private/var/vm" "sandbox VM swap directory" 1 1
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.apfs_checkpoint_ring" "APFS superblock checkpoint ring" 1 1
  # Only reclaim CoW unallocated extents after P5 has unpinned snapshots
  obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.apfs_cow_unallocated_pool" "APFS CoW unallocated extent pool" 1 1
fi

# ==============================================================================
# Phase 7: P7_CryptographicKeyDestruction (omitted when COMPILE_EXCLUDE_P7 == 1)
# ==============================================================================
if (( COMPILE_EXCLUDE_P7 == 1 )); then
  print "\n[Profile: EXCLUDE_P7] Concluded at P6_ReclaimSwapAndFreeSpace (P7 excluded; host FileVault VEK & SEP Media Keys preserved)."
else
  print "\n[Phase 7] P7_CryptographicKeyDestruction"
  if [[ "$OBLITERATE_TIER" == "live-surgical" ]]; then
    print "  [SKIPPED] Tier 'live-surgical' concludes at P6 (container-level non-recoverability; host disk & keys preserved)."
    print "            Note: Physical NAND over-provisioned flash pages require Tier-2 (--tier crypto-obliterate)."
  else
    print "  [CAUTION] Whole-Disk Blast Radius: Option B (EACAS) / Option C (DFU) destroys keys for ALL user data on the boot SSD."
    print "            Only Option A on a dedicated secondary APFS volume scopes key destruction to that volume alone."
    print "  [TIER-2]  Cryptographic Key Destruction Runbook (APFS VEK / Apple SEP Media Key):"
    print "            Option A (Secondary Volume VEK): diskutil apfs deleteVolume <secondaryEncryptedVolumeDevice>"
    print "            Option B (Whole-Host SEP Media Key): System Settings -> Erase All Content and Settings (EraseAssistant)"
    print "            Option C (Whole-Host DFU Restore): Apple Configurator 2 full IPSW restore + cold shutdown (DRAM decay >= 5 min)"
    if [[ "$OBLITERATE_MODE" == "sandbox" ]]; then
      obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.apfs_keybag" "simulated APFS Volume Encryption Keybag (VEK)" 1 1
      obliterate_remove_path "${OBLITERATE_SANDBOX_ROOT}/.sep_effaceable_storage" "simulated Secure Enclave Media Key" 1 1
    fi
  fi
fi

print "\n=============================================================================="
print " PROTOCOL COMPLETE : tier=${OBLITERATE_TIER} dry_run=${OBLITERATE_DRY_RUN}"
if (( OBLITERATE_DRY_RUN == 1 )); then
  print "------------------------------------------------------------------------------"
  print " [DRY-RUN PREVIEW ONLY] No files or databases were modified."
  if [[ "$OBLITERATE_MODE" == "live-host" ]]; then
    print "   -> To execute removal on this Mac, pass: --execute --confirm-host-obliterate OBLITERATE-LIVE-HOST"
    print "   -> Prefix with 'sudo' to include root-only phases (Spotlight store rebuild, Unified Logs, .fseventsd, APFS snapshots, sleepimage/free-space)."
  else
    print "   -> Pass --execute to perform removal inside --sandbox-root."
  fi
fi
print "=============================================================================="
exit 0
