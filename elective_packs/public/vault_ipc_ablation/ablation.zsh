#!/usr/bin/env zsh
# SPDX-License-Identifier: MIT
# ==============================================================================
# elective_packs/public/vault_ipc_ablation/ablation.zsh
# Public Surgical Forensic Ablation Pack: Multi-Tenant Key-Vault & IPC Pipeline
#
# Demonstrates Scope, Sub-File Depth, Precision (FP = 0), and Recall (FN = 0):
#   - P0: SIGKILL vault-agentd & sever UNIX domain IPC socket/ring buffers
#   - P1: Selectively excise target .keybundle/.xattr (preserving benign sibling
#         bundles), AST-prune com.acme.vault-agent.plist (bplist00) & rebuild its
#         binary string table, and compact ipc_audit.jsonl + ipc_audit.1.jsonl.gz
#   - P2: Surgically excise target rows from vault_registry.sqlite with
#         PRAGMA secure_delete=ON, wal_checkpoint(TRUNCATE), and VACUUM (0 freelist
#         pages, 100% co-resident benign tenant row survival)
# ==============================================================================

VAULT_ABLATION_SELF_DIR="${OBLITERATE_ABLATION_DIR:-${OBLITERATE_MODULE_DIR:-${0:A:h}}}"

ablation_preflight() {
  setopt LOCAL_OPTIONS NULL_GLOB

  if [[ "${OBLITERATE_MODE:-live-host}" == "live-host" ]]; then
    local proc_name pids fd_lines
    for proc_name in vault-agentd com.acme.vault-agent; do
      pids=$(/usr/bin/pgrep -x "$proc_name" 2>/dev/null | /usr/bin/tr '\n' ' ' || true)
      if [[ -n "${pids// /}" ]]; then
        fd_lines=$(/usr/sbin/lsof -c "$proc_name" 2>/dev/null | /usr/bin/wc -l | /usr/bin/tr -d ' ' || echo 0)
        printf "  process %-26s RUNNING (open_fds=%s)\n" "$proc_name" "$fd_lines"
        if (( ${+BOUNDARY_WARNINGS} )); then
          BOUNDARY_WARNINGS=$(( BOUNDARY_WARNINGS + 1 ))
        fi
      else
        printf "  process %-26s STOPPED\n" "$proc_name"
      fi
    done
  else
    report_artifact_surface "VaultAgent Daemon State" "${OBLITERATE_SANDBOX_ROOT}/.mock_daemons/vault-agentd"
    report_artifact_surface "VaultAgent UNIX IPC Socket Ring" "${OBLITERATE_SANDBOX_ROOT}/.mock_sockets/vault-agent.sock"
  fi

  local uhome
  for uhome in "${TARGET_HOMES[@]}"; do
    report_artifact_surface "VaultAgent Staging Bundles" "${uhome}/Library/Application Support/VaultAgent/staging"
    report_artifact_surface "VaultAgent Structured Audit Logs" "${uhome}/Library/Application Support/VaultAgent/logs"
    report_sqlite_surface   "VaultAgent Multi-Tenant SQLite" "${uhome}/Library/Application Support/VaultAgent/db/vault_registry.sqlite"
    report_artifact_surface "VaultAgent Preferences (bplist00)" "${uhome}/Library/Preferences/com.acme.vault-agent.plist"
  done
}

ablation_p0_quiesce() {
  setopt LOCAL_OPTIONS NULL_GLOB

  if [[ "${OBLITERATE_MODE:-live-host}" == "live-host" ]]; then
    if (( ${OBLITERATE_DRY_RUN:-1} == 1 )); then
      print "  [DRY-RUN][vault_ipc_ablation:P0] Would SIGKILL vault-agentd and unlink UNIX domain IPC staging sockets."
    else
      /usr/bin/pkill -KILL -x vault-agentd 2>/dev/null || true
      print "  [EXEC][vault_ipc_ablation:P0] Terminated vault-agentd via SIGKILL (preventing dirty IPC ring flush)."
    fi
  else
    local cand
    for cand in \
      "${OBLITERATE_SANDBOX_ROOT}/.mock_daemons/vault-agentd"* \
      "${OBLITERATE_SANDBOX_ROOT}/.mock_sockets/vault-agent"* ; do
      if [[ -e "$cand" || -L "$cand" ]]; then
        obliterate_remove_path "$cand" "VaultAgent active daemon / UNIX IPC socket ring"
      fi
    done
  fi
}

ablation_p1_purge() {
  setopt LOCAL_OPTIONS NULL_GLOB

  # 1. Discover ONLY ephemeral/tainted staging bundles & session tokens over NUL-delimited stdin
  #    (strictly preserving co-resident benign tenant bundles!)
  local -a excise_paths=()
  local -a discovered_tokens=()
  local kind val
  while IFS=$'\t' read -r kind val; do
    if [[ "$kind" == "PATH" && -n "$val" ]]; then
      excise_paths+=( "$val" )
    elif [[ "$kind" == "TOKEN" && -n "$val" ]]; then
      discovered_tokens+=( "$val" )
    fi
  done < <(
    printf '%s\0' \
      "${OBLITERATE_SANDBOX_ROOT:-}" \
      "${OBLITERATE_ARTIFACT_DIGEST:-}" \
      "${#TARGET_HOMES}" \
      "${TARGET_HOMES[@]}" \
      "${OBLITERATE_SQLITE_TOKENS[@]:-}" \
      | python3 "${VAULT_ABLATION_SELF_DIR}/vault_ipc_helpers.py" discover-nul
  )

  # Register surgical tokens immediately so bplist, structured log, and P2 SQLite helpers receive them
  local tok
  for tok in "${discovered_tokens[@]}"; do
    if [[ -n "$tok" ]] && (( $+functions[obliterate_register_sqlite_token] )); then
      obliterate_register_sqlite_token "$tok"
    fi
  done

  # 2. Selectively excise ONLY target staged keybundles & xattr sidecars (benign sibling bundles stay intact!)
  local p
  for p in "${excise_paths[@]}"; do
    if (( $+functions[obliterate_register_target_path] )); then
      obliterate_register_target_path "$p"
    fi
    if [[ -e "$p" || -L "$p" ]]; then
      obliterate_remove_path "$p" "VaultAgent target ephemeral keybundle/xattr"
    fi
  done

  # 3. Sub-file AST ablation on shared bplist00 & sub-file stream compaction on .jsonl / .jsonl.gz
  local uhome plist_path log_file
  for uhome in "${TARGET_HOMES[@]}"; do
    plist_path="${uhome}/Library/Preferences/com.acme.vault-agent.plist"
    if [[ -f "$plist_path" ]] && (( $+functions[obliterate_ablate_bplist] )); then
      obliterate_ablate_bplist "$plist_path" "VaultAgent shared bplist00 preferences"
    fi

    local -a vault_logs=( "${uhome}/Library/Application Support/VaultAgent/logs"/*(DN.) )
    for log_file in "${vault_logs[@]}"; do
      if (( $+functions[obliterate_ablate_structured_log] )); then
        obliterate_ablate_structured_log "$log_file" "VaultAgent audit log (${log_file:t})"
      fi
    done
  done
}

ablation_p2_sqlite() {
  setopt LOCAL_OPTIONS NULL_GLOB

  # Surgically excise ONLY target session rows from multi-tenant vault_registry.sqlite
  # (`wipe_all = 0` preserves 100% of co-resident benign tenant rows while executing
  # PRAGMA secure_delete=ON, wal_checkpoint(TRUNCATE), journal_mode=DELETE, and VACUUM!)
  local uhome vault_db
  for uhome in "${TARGET_HOMES[@]}"; do
    vault_db="${uhome}/Library/Application Support/VaultAgent/db/vault_registry.sqlite"
    if [[ -f "$vault_db" ]] && (( $+functions[obliterate_sanitize_sqlite_db] )); then
      obliterate_sanitize_sqlite_db "$vault_db" 0
    fi
  done
}

# Backwards-compatible ElectiveModule hook aliases
module_preflight()  { ablation_preflight "$@"; }
module_p0_quiesce() { ablation_p0_quiesce "$@"; }
module_p1_purge()   { ablation_p1_purge "$@"; }
module_p2_sqlite()  { ablation_p2_sqlite "$@"; }
