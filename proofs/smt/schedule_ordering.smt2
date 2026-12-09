; SPDX-License-Identifier: MIT
; =============================================================================
; macOS Sanitization Schedule-Ordering & Causal Dependency Model (Timestamps)
; Target Platform: macOS (APFS + Background Metadata Daemons + SEP)
; Canonical Order: P0 -> P1 -> P2 -> P3 -> P4 -> P5 -> P6 -> P7
; Logic: QF_LIA (Quantifier-Free Linear Integer Arithmetic, SMT-LIB2)
; =============================================================================

(set-option :produce-models true)
(set-logic QF_LIA)

; -----------------------------------------------------------------------------
; 1. Operation & Phase Interval Timestamps t(op) >= 1
; -----------------------------------------------------------------------------
; P0_QuiesceAndIsolate
(declare-const t_P0_start Int)
(declare-const t_P0_disable_history Int)
(declare-const t_P0_clear_pasteboard Int)
(declare-const t_P0_cut_network Int)
(declare-const t_P0_kill_client_daemon Int)
(declare-const t_P0_kill_quicklook Int)
(declare-const t_P0_disable_mds Int)
(declare-const t_P0_disable_auto_snapshot Int)
(declare-const t_P0_end Int)

; P1_PurgeClientArtifacts
(declare-const t_P1_start Int)
(declare-const t_P1_payload Int)
(declare-const t_P1_client_module_state Int)
(declare-const t_P1_end Int)

; P2_SanitizeSQLiteStores
(declare-const t_P2_start Int)
(declare-const t_P2_sqlite_delete Int)
(declare-const t_P2_sqlite_wal_checkpoint Int)
(declare-const t_P2_sqlite_vacuum Int)
(declare-const t_P2_end Int)

; P3_PurgeOSIndexesAndCaches
(declare-const t_P3_start Int)
(declare-const t_P3_spotlight Int)
(declare-const t_P3_quicklook_cache Int)
(declare-const t_P3_shell_history Int)
(declare-const t_P3_caches_and_trash Int)
(declare-const t_P3_end Int)

; P4_PurgeSystemLogsAndFSEvents
(declare-const t_P4_start Int)
(declare-const t_P4_unified_logs Int)
(declare-const t_P4_fseventsd Int)
(declare-const t_P4_end Int)

; P5_DeleteAPFSSnapshots
(declare-const t_P5_start Int)
(declare-const t_P5_snapshots Int)
(declare-const t_P5_reaper_barrier Int)
(declare-const t_P5_end Int)

; P6_ReclaimSwapAndFreeSpace
(declare-const t_P6_start Int)
(declare-const t_P6_swap Int)
(declare-const t_P6_freespace Int)
(declare-const t_P6_checkpoint_ring Int)
(declare-const t_P6_end Int)

; P7_CryptographicKeyDestruction
(declare-const t_P7_start Int)
(declare-const t_P7_destroy_keys Int)
(declare-const t_P7_cold_poweroff Int)
(declare-const t_P7_end Int)

; Positive integer timestamp domain & phase bounding intervals [start, end]
(assert (and (>= t_P0_start 1)
             (<= t_P0_start t_P0_disable_history) (<= t_P0_disable_history t_P0_end)
             (<= t_P0_start t_P0_clear_pasteboard) (<= t_P0_clear_pasteboard t_P0_end)
             (<= t_P0_start t_P0_cut_network) (<= t_P0_cut_network t_P0_end)
             (<= t_P0_start t_P0_kill_client_daemon) (<= t_P0_kill_client_daemon t_P0_end)
             (<= t_P0_start t_P0_kill_quicklook) (<= t_P0_kill_quicklook t_P0_end)
             (<= t_P0_start t_P0_disable_mds) (<= t_P0_disable_mds t_P0_end)
             (<= t_P0_start t_P0_disable_auto_snapshot) (<= t_P0_disable_auto_snapshot t_P0_end)))

(assert (and (>= t_P1_start 1)
             (<= t_P1_start t_P1_payload) (<= t_P1_payload t_P1_end)
             (<= t_P1_start t_P1_client_module_state) (<= t_P1_client_module_state t_P1_end)))

(assert (and (>= t_P2_start 1)
             (<= t_P2_start t_P2_sqlite_delete) (<= t_P2_sqlite_delete t_P2_end)
             (<= t_P2_start t_P2_sqlite_wal_checkpoint) (<= t_P2_sqlite_wal_checkpoint t_P2_end)
             (<= t_P2_start t_P2_sqlite_vacuum) (<= t_P2_sqlite_vacuum t_P2_end)))

(assert (and (>= t_P3_start 1)
             (<= t_P3_start t_P3_spotlight) (<= t_P3_spotlight t_P3_end)
             (<= t_P3_start t_P3_quicklook_cache) (<= t_P3_quicklook_cache t_P3_end)
             (<= t_P3_start t_P3_shell_history) (<= t_P3_shell_history t_P3_end)
             (<= t_P3_start t_P3_caches_and_trash) (<= t_P3_caches_and_trash t_P3_end)))

(assert (and (>= t_P4_start 1)
             (<= t_P4_start t_P4_unified_logs) (<= t_P4_unified_logs t_P4_end)
             (<= t_P4_start t_P4_fseventsd) (<= t_P4_fseventsd t_P4_end)))

(assert (and (>= t_P5_start 1)
             (<= t_P5_start t_P5_snapshots) (<= t_P5_snapshots t_P5_end)
             (<= t_P5_start t_P5_reaper_barrier) (<= t_P5_reaper_barrier t_P5_end)))

(assert (and (>= t_P6_start 1)
             (<= t_P6_start t_P6_swap) (<= t_P6_swap t_P6_end)
             (<= t_P6_start t_P6_freespace) (<= t_P6_freespace t_P6_end)
             (<= t_P6_start t_P6_checkpoint_ring) (<= t_P6_checkpoint_ring t_P6_end)))

(assert (and (>= t_P7_start 1)
             (<= t_P7_start t_P7_destroy_keys) (<= t_P7_destroy_keys t_P7_end)
             (<= t_P7_start t_P7_cold_poweroff) (<= t_P7_cold_poweroff t_P7_end)))

; -----------------------------------------------------------------------------
; 2. Adversarial Daemon Event Timestamps Within Active Windows [0, t_quiesce]
; -----------------------------------------------------------------------------
(declare-const t_daemon_client_flush Int)
(declare-const t_daemon_mds_index Int)
(declare-const t_daemon_ql_flush Int)
(declare-const t_daemon_shell_flush Int)
(declare-const t_daemon_auto_snapshot Int)

(assert (and (>= t_daemon_client_flush 0) (<= t_daemon_client_flush t_P0_kill_client_daemon)))
(assert (and (>= t_daemon_mds_index 0) (<= t_daemon_mds_index t_P0_disable_mds)))
(assert (and (>= t_daemon_ql_flush 0) (<= t_daemon_ql_flush t_P0_kill_quicklook)))
(assert (and (>= t_daemon_shell_flush 0) (<= t_daemon_shell_flush t_P0_disable_history)))
(assert (and (>= t_daemon_auto_snapshot 0) (<= t_daemon_auto_snapshot t_P0_disable_auto_snapshot)))

; -----------------------------------------------------------------------------
; 3. Causal Interference & Re-Tainting Predicates
; -----------------------------------------------------------------------------
(declare-const taint_client_module_state Bool)
(declare-const taint_sqlite_rows Bool)
(declare-const taint_sqlite_wal Bool)
(declare-const taint_sqlite_freelist Bool)
(declare-const taint_spotlight Bool)
(declare-const taint_quicklook Bool)
(declare-const taint_shell_history Bool)
(declare-const taint_os_caches Bool)
(declare-const taint_fseventsd Bool)
(declare-const taint_unified_logs Bool)
(declare-const taint_apfs_snapshots Bool)
(declare-const taint_cow_freespace Bool)
(declare-const taint_vm_swap Bool)
(declare-const taint_nand_crypto Bool)

; Client daemon flush after P1 client purge re-writes session/resume state
(assert (= taint_client_module_state
           (>= t_daemon_client_flush t_P1_client_module_state)))

; SQLite ordering: P1 must precede P2; inside P2: DELETE < WAL_CHECKPOINT < VACUUM
(assert (= taint_sqlite_rows
           (or (<= t_P2_sqlite_delete t_P1_payload)
               (<= t_P2_sqlite_delete t_P1_client_module_state)
               (>= t_daemon_ql_flush t_P2_sqlite_delete))))
(assert (= taint_sqlite_wal
           (<= t_P2_sqlite_wal_checkpoint t_P2_sqlite_delete)))
(assert (= taint_sqlite_freelist
           (<= t_P2_sqlite_vacuum t_P2_sqlite_wal_checkpoint)))

; Spotlight, QuickLook, Shell History, and OS Caches (P3)
(assert (= taint_spotlight
           (or (>= t_daemon_mds_index t_P3_spotlight)
               (<= t_P3_spotlight t_P1_payload))))
(assert (= taint_quicklook
           (or (>= t_daemon_ql_flush t_P3_quicklook_cache)
               (<= t_P3_quicklook_cache t_P1_payload))))
(assert (= taint_shell_history
           (>= t_daemon_shell_flush t_P3_shell_history)))
(assert (= taint_os_caches
           (<= t_P3_caches_and_trash t_P2_sqlite_vacuum)))

; FSEvents & Unified Logs (P4) record every path unlink/rewrite in P1..P3
(assert (= taint_fseventsd
           (or (<= t_P4_fseventsd t_P1_payload)
               (<= t_P4_fseventsd t_P1_client_module_state)
               (<= t_P4_fseventsd t_P2_sqlite_vacuum)
               (<= t_P4_fseventsd t_P3_spotlight)
               (<= t_P4_fseventsd t_P3_quicklook_cache)
               (<= t_P4_fseventsd t_P3_caches_and_trash))))

(assert (= taint_unified_logs
           (or (<= t_P4_unified_logs t_P0_end)
               (<= t_P4_unified_logs t_P1_end)
               (<= t_P4_unified_logs t_P2_end)
               (<= t_P4_unified_logs t_P3_end))))

; APFS Snapshots (P5): must follow P1..P4 and await async reaper barrier
(assert (= taint_apfs_snapshots
           (or (>= t_daemon_auto_snapshot t_P5_snapshots)
               (<= t_P5_snapshots t_P1_payload)
               (<= t_P5_snapshots t_P2_sqlite_vacuum)
               (<= t_P5_snapshots t_P3_quicklook_cache)
               (<= t_P5_snapshots t_P4_fseventsd)
               (<= t_P5_reaper_barrier t_P5_snapshots))))

; Free-Space & Swap Reclamation (P6): extents remain pinned until P5 reaper finishes
(assert (= taint_cow_freespace
           (or taint_apfs_snapshots
               (<= t_P6_freespace t_P5_reaper_barrier)
               (<= t_P6_checkpoint_ring t_P5_reaper_barrier))))
(assert (= taint_vm_swap
           (<= t_P6_swap t_P0_end)))

; Cryptographic Key Destruction & Power-Off (P7): must follow P6 and precede power-off
(assert (= taint_nand_crypto
           (or (<= t_P7_destroy_keys t_P6_end)
               (<= t_P7_cold_poweroff t_P7_destroy_keys))))

(define-fun AnyResidualTaint () Bool
  (or taint_client_module_state
      taint_sqlite_rows
      taint_sqlite_wal
      taint_sqlite_freelist
      taint_spotlight
      taint_quicklook
      taint_shell_history
      taint_os_caches
      taint_fseventsd
      taint_unified_logs
      taint_apfs_snapshots
      taint_cow_freespace
      taint_vm_swap
      taint_nand_crypto))

; Canonical Partial Order: P0 -> P1 -> P2 -> P3 -> P4 -> P5 -> P6 -> P7
; plus intra-phase ordering invariants (SQLite DELETE -> WAL -> VACUUM,
; Snapshot Delete -> Reaper Barrier, Key Destruction -> Cold Power-Off).
(define-fun CanonicalPartialOrder () Bool
  (and (< t_P0_end t_P1_start)
       (< t_P1_end t_P2_start)
       (< t_P2_sqlite_delete t_P2_sqlite_wal_checkpoint)
       (< t_P2_sqlite_wal_checkpoint t_P2_sqlite_vacuum)
       (< t_P2_end t_P3_start)
       (< t_P3_end t_P4_start)
       (< t_P4_end t_P5_start)
       (< t_P5_snapshots t_P5_reaper_barrier)
       (< t_P5_end t_P6_start)
       (< t_P6_end t_P7_start)
       (< t_P7_destroy_keys t_P7_cold_poweroff)))

; =============================================================================
; 4. Formal Proof Obligations via Push/Pop Scopes
; =============================================================================

; [1] Base Axiom Consistency Check (MUST be sat)
(echo "OBLIGATION:schedule_base_axioms_consistent")
(check-sat)

; [2] Schedule Violation: t(P1) < t(P0) allows client daemon re-tainting (MUST be sat)
(push 1)
(assert (< t_P1_client_module_state t_P0_kill_client_daemon))
(assert taint_client_module_state)
(assert AnyResidualTaint)
(echo "OBLIGATION:schedule_violation_p1_before_p0_recoverable")
(check-sat)
(get-value (t_P1_client_module_state t_daemon_client_flush t_P0_kill_client_daemon taint_client_module_state))
(pop 1)

; [3] Schedule Violation: t(P5_snapshots) < t(P1_payload) retains snapshot taint (MUST be sat)
(push 1)
(assert (< t_P5_snapshots t_P1_payload))
(assert taint_apfs_snapshots)
(assert AnyResidualTaint)
(echo "OBLIGATION:schedule_violation_p5_before_p1_recoverable")
(check-sat)
(get-value (t_P5_snapshots t_P1_payload taint_apfs_snapshots taint_cow_freespace))
(pop 1)

; [4] Schedule Violation: t(P3_spotlight) < t(P0_disable_mds) allows mds re-indexing (MUST be sat)
(push 1)
(assert (< t_P1_payload t_P3_spotlight))
(assert (< t_P3_spotlight t_P0_disable_mds))
(assert taint_spotlight)
(assert AnyResidualTaint)
(echo "OBLIGATION:schedule_violation_p3_spotlight_before_p0_mds_recoverable")
(check-sat)
(get-value (t_P3_spotlight t_daemon_mds_index t_P0_disable_mds taint_spotlight))
(pop 1)

; [5] Schedule Violation: t(P6_freespace) < t(P5_snapshots) skips pinned CoW extents (MUST be sat)
(push 1)
(assert (< t_P5_snapshots t_P5_reaper_barrier))
(assert (< t_P6_freespace t_P5_snapshots))
(assert taint_cow_freespace)
(assert AnyResidualTaint)
(echo "OBLIGATION:schedule_violation_p6_freespace_before_p5_snapshots_recoverable")
(check-sat)
(get-value (t_P6_freespace t_P5_snapshots t_P5_reaper_barrier taint_cow_freespace))
(pop 1)

; [6] Schedule Violation: t(P4_fseventsd) < t(P1_payload) logs subsequent unlink (MUST be sat)
(push 1)
(assert (< t_P4_fseventsd t_P1_payload))
(assert taint_fseventsd)
(assert AnyResidualTaint)
(echo "OBLIGATION:schedule_violation_p4_fsevents_before_p1_payload_recoverable")
(check-sat)
(get-value (t_P4_fseventsd t_P1_payload taint_fseventsd))
(pop 1)

; [7] Schedule Violation: t(VACUUM) < t(DELETE) leaves deleted SQLite rows in freelist (MUST be sat)
(push 1)
(assert (< t_P2_sqlite_vacuum t_P2_sqlite_delete))
(assert taint_sqlite_freelist)
(assert AnyResidualTaint)
(echo "OBLIGATION:schedule_violation_vacuum_before_delete_recoverable")
(check-sat)
(get-value (t_P2_sqlite_vacuum t_P2_sqlite_delete taint_sqlite_freelist))
(pop 1)

; [8] Canonical Partial Order P0 -> P1 -> P2 -> P3 -> P4 -> P5 -> P6 -> P7 Hypotheses Consistent (MUST be sat)
(push 1)
(assert CanonicalPartialOrder)
(echo "OBLIGATION:schedule_canonical_partial_order_consistent")
(check-sat)

; [9] Canonical Partial Order Soundness: Eliminates 100% of Residual Taint Across All Daemon Timings (MUST be unsat)
(push 1)
(assert AnyResidualTaint)
(echo "OBLIGATION:schedule_canonical_partial_order_blocks_all_taint")
(check-sat)
(pop 1)
(pop 1)
