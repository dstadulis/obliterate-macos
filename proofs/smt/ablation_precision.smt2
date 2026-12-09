; SPDX-License-Identifier: MIT
; =============================================================================
; Multi-Tenant Sub-File Surgical Ablation Scope, Depth & Precision Theory
; Target Platform: macOS (APFS Copy-on-Write + Shared Multi-Tenant Stores)
; Logic: QF_LIA (Boolean Sub-File State System + Confusion-Matrix Arithmetic)
; =============================================================================
; Proves dual safety & precision properties:
;   (1) Target secret survival after surgical ablation + P0..P6 is UNSAT (FN = 0).
;   (2) Collateral loss of co-resident benign records under surgical ablation
;       is UNSAT (FP = 0), whereas blunt whole-store wipe is SAT for collateral
;       loss (FP > 0).
; =============================================================================

(set-option :produce-models true)
(set-logic QF_LIA)

; -----------------------------------------------------------------------------
; 1. Initial Multi-Tenant Co-Resident State (Target Taint vs. Benign Neighbors)
; -----------------------------------------------------------------------------
; Target-tainted sub-file & container vectors (10 distinct vectors -> TP max = 10)
(declare-const init_taint_sqlite_target_rows Bool)
(declare-const init_taint_sqlite_wal_frames Bool)
(declare-const init_taint_sqlite_freelist_pages Bool)
(declare-const init_taint_bplist_target_keys Bool)
(declare-const init_taint_bplist_string_table Bool)
(declare-const init_taint_log_target_frames Bool)
(declare-const init_taint_log_gzip_slack Bool)
(declare-const init_taint_payload_and_xattr Bool)
(declare-const init_taint_ipc_socket_and_ql Bool)
(declare-const init_taint_apfs_cow_and_snapshots Bool)

; Active staging / IPC writer daemon initially running
(declare-const init_writer_daemon_active Bool)

; Co-resident benign records sharing the SAME databases, plists, logs & directory
; (4 benign preservation invariants -> TN max = 4)
(declare-const init_benign_sqlite_rows Bool)
(declare-const init_benign_bplist_keys Bool)
(declare-const init_benign_log_frames Bool)
(declare-const init_benign_sibling_files Bool)

; Assert full initial multi-tenant state (both target taint and benign data present)
(assert init_taint_sqlite_target_rows)
(assert init_taint_sqlite_wal_frames)
(assert init_taint_sqlite_freelist_pages)
(assert init_taint_bplist_target_keys)
(assert init_taint_bplist_string_table)
(assert init_taint_log_target_frames)
(assert init_taint_log_gzip_slack)
(assert init_taint_payload_and_xattr)
(assert init_taint_ipc_socket_and_ql)
(assert init_taint_apfs_cow_and_snapshots)
(assert init_writer_daemon_active)

(assert init_benign_sqlite_rows)
(assert init_benign_bplist_keys)
(assert init_benign_log_frames)
(assert init_benign_sibling_files)

; -----------------------------------------------------------------------------
; 2. Operator Primitives: Surgical Sub-File Ablation vs. Blunt Whole-Store Wipe
; -----------------------------------------------------------------------------
; Surgical primitives aligned with P0_QuiesceAndIsolate .. P6_ReclaimSwapAndFreeSpace
(declare-const surg_p0_quiesce_ipc_and_ql Bool)
(declare-const surg_p1_unlink_target_payload_only Bool)
(declare-const surg_p1_purge_ipc_staging_and_ql Bool)
(declare-const surg_p1_bplist_prune_target_keys Bool)
(declare-const surg_p1_bplist_reserialize_string_table Bool)
(declare-const surg_p1_log_filter_target_frames Bool)
(declare-const surg_p1_log_recompress_gzip_stream Bool)
(declare-const surg_p2_sqlite_predicate_delete Bool)
(declare-const surg_p2_sqlite_wal_truncate Bool)
(declare-const surg_p2_sqlite_secure_vacuum Bool)
(declare-const surg_p5_delete_apfs_snapshots Bool)
(declare-const surg_p6_reclaim_unallocated_cow_extents Bool)

; Blunt whole-store wipe primitives (e.g. `rm -rf` on shared DB, plist, logs, dir)
(declare-const blunt_wipe_entire_sqlite_db Bool)
(declare-const blunt_wipe_entire_bplist_file Bool)
(declare-const blunt_wipe_entire_log_dir Bool)
(declare-const blunt_wipe_entire_workspace_dir Bool)

(define-fun SurgicalAblationProtocol () Bool
  (and surg_p0_quiesce_ipc_and_ql
       surg_p1_unlink_target_payload_only
       surg_p1_purge_ipc_staging_and_ql
       surg_p1_bplist_prune_target_keys
       surg_p1_bplist_reserialize_string_table
       surg_p1_log_filter_target_frames
       surg_p1_log_recompress_gzip_stream
       surg_p2_sqlite_predicate_delete
       surg_p2_sqlite_wal_truncate
       surg_p2_sqlite_secure_vacuum
       surg_p5_delete_apfs_snapshots
       surg_p6_reclaim_unallocated_cow_extents
       (not blunt_wipe_entire_sqlite_db)
       (not blunt_wipe_entire_bplist_file)
       (not blunt_wipe_entire_log_dir)
       (not blunt_wipe_entire_workspace_dir)))

(define-fun BluntContainerWipe () Bool
  (and surg_p0_quiesce_ipc_and_ql
       surg_p1_purge_ipc_staging_and_ql
       blunt_wipe_entire_sqlite_db
       blunt_wipe_entire_bplist_file
       blunt_wipe_entire_log_dir
       blunt_wipe_entire_workspace_dir
       surg_p5_delete_apfs_snapshots
       surg_p6_reclaim_unallocated_cow_extents))

; -----------------------------------------------------------------------------
; 3. Post-State Sub-File Remanence & Benign Preservation Laws
; -----------------------------------------------------------------------------
(declare-const post_taint_sqlite_rows Bool)
(declare-const post_taint_sqlite_wal Bool)
(declare-const post_taint_sqlite_freelist Bool)
(declare-const post_taint_bplist_keys Bool)
(declare-const post_taint_bplist_string_table Bool)
(declare-const post_taint_log_frames Bool)
(declare-const post_taint_log_gzip_slack Bool)
(declare-const post_taint_payload_and_xattr Bool)
(declare-const post_taint_ipc_and_ql Bool)
(declare-const post_taint_apfs_cow_shadow Bool)

(declare-const post_benign_sqlite_intact Bool)
(declare-const post_benign_bplist_intact Bool)
(declare-const post_benign_log_intact Bool)
(declare-const post_benign_sibling_files_intact Bool)

(define-fun daemon_still_running () Bool
  (and init_writer_daemon_active (not surg_p0_quiesce_ipc_and_ql)))

; SQLite sub-file laws:
; - Predicate DELETE removes target rows while preserving benign rows; blunt DB wipe
;   destroys both target rows AND benign rows.
; - Predicate DELETE without VACUUM deposits deleted cells into B-tree freelist pages.
(assert (= post_taint_sqlite_rows
           (or (and init_taint_sqlite_target_rows
                    (not surg_p2_sqlite_predicate_delete)
                    (not blunt_wipe_entire_sqlite_db))
               daemon_still_running)))

(assert (= post_taint_sqlite_wal
           (or (and init_taint_sqlite_wal_frames
                    (not surg_p2_sqlite_wal_truncate)
                    (not blunt_wipe_entire_sqlite_db))
               daemon_still_running)))

(assert (= post_taint_sqlite_freelist
           (and (or init_taint_sqlite_freelist_pages
                    (and init_taint_sqlite_target_rows surg_p2_sqlite_predicate_delete))
                (not surg_p2_sqlite_secure_vacuum)
                (not blunt_wipe_entire_sqlite_db))))

; Binary plist (`bplist00`) sub-file laws:
; - Pruning target key-paths without binary string-table re-serialization leaves raw
;   UTF-8/ASCII object strings inside the file's offset/object pool.
(assert (= post_taint_bplist_keys
           (or (and init_taint_bplist_target_keys
                    (not surg_p1_bplist_prune_target_keys)
                    (not blunt_wipe_entire_bplist_file))
               daemon_still_running)))

(assert (= post_taint_bplist_string_table
           (and (or init_taint_bplist_string_table
                    (and init_taint_bplist_target_keys surg_p1_bplist_prune_target_keys))
                (not surg_p1_bplist_reserialize_string_table)
                (not blunt_wipe_entire_bplist_file))))

; Structured append-only log & `.gz` rotated segment sub-file laws:
(assert (= post_taint_log_frames
           (or (and init_taint_log_target_frames
                    (not surg_p1_log_filter_target_frames)
                    (not blunt_wipe_entire_log_dir))
               daemon_still_running)))

(assert (= post_taint_log_gzip_slack
           (and (or init_taint_log_gzip_slack
                    (and init_taint_log_target_frames surg_p1_log_filter_target_frames))
                (not surg_p1_log_recompress_gzip_stream)
                (not blunt_wipe_entire_log_dir))))

; Payload/xattr and ephemeral IPC/QuickLook state
(assert (= post_taint_payload_and_xattr
           (and init_taint_payload_and_xattr
                (not surg_p1_unlink_target_payload_only)
                (not blunt_wipe_entire_workspace_dir))))

(assert (= post_taint_ipc_and_ql
           (or (and init_taint_ipc_socket_and_ql (not surg_p1_purge_ipc_staging_and_ql))
               daemon_still_running)))

; APFS Copy-on-Write shadow extents:
; Every surgical sub-file rewrite (SQLite VACUUM, bplist re-serialize, log compaction)
; or file unlink allocates fresh extents for surviving benign data while releasing
; historical combined extents into unallocated CoW space, requiring P5 + P6 to clear!
(define-fun cow_shadow_generated () Bool
  (or surg_p1_unlink_target_payload_only
      surg_p1_bplist_reserialize_string_table
      surg_p1_log_recompress_gzip_stream
      surg_p2_sqlite_secure_vacuum
      blunt_wipe_entire_sqlite_db
      blunt_wipe_entire_bplist_file
      blunt_wipe_entire_log_dir
      blunt_wipe_entire_workspace_dir))

(assert (= post_taint_apfs_cow_shadow
           (and (or init_taint_apfs_cow_and_snapshots cow_shadow_generated)
                (or (not surg_p5_delete_apfs_snapshots)
                    (not surg_p6_reclaim_unallocated_cow_extents)))))

; Benign Neighbor Preservation Laws:
; Surgical sub-file operations preserve co-resident benign records; blunt wipes destroy them.
(assert (= post_benign_sqlite_intact
           (and init_benign_sqlite_rows (not blunt_wipe_entire_sqlite_db))))
(assert (= post_benign_bplist_intact
           (and init_benign_bplist_keys (not blunt_wipe_entire_bplist_file))))
(assert (= post_benign_log_intact
           (and init_benign_log_frames (not blunt_wipe_entire_log_dir))))
(assert (= post_benign_sibling_files_intact
           (and init_benign_sibling_files (not blunt_wipe_entire_workspace_dir))))

; -----------------------------------------------------------------------------
; 4. Confusion-Matrix Metrics (TP, FN, TN, FP) & Adversary / Precision Goals
; -----------------------------------------------------------------------------
(define-fun FN_TargetRemanenceCount () Int
  (+ (ite post_taint_sqlite_rows 1 0)
     (ite post_taint_sqlite_wal 1 0)
     (ite post_taint_sqlite_freelist 1 0)
     (ite post_taint_bplist_keys 1 0)
     (ite post_taint_bplist_string_table 1 0)
     (ite post_taint_log_frames 1 0)
     (ite post_taint_log_gzip_slack 1 0)
     (ite post_taint_payload_and_xattr 1 0)
     (ite post_taint_ipc_and_ql 1 0)
     (ite post_taint_apfs_cow_shadow 1 0)))

(define-fun TP_TargetAblatedCount () Int
  (- 10 FN_TargetRemanenceCount))

(define-fun TN_BenignPreservedCount () Int
  (+ (ite post_benign_sqlite_intact 1 0)
     (ite post_benign_bplist_intact 1 0)
     (ite post_benign_log_intact 1 0)
     (ite post_benign_sibling_files_intact 1 0)))

(define-fun FP_CollateralLossCount () Int
  (- 4 TN_BenignPreservedCount))

(define-fun RecoverableTargetSecret () Bool
  (> FN_TargetRemanenceCount 0))

(define-fun CollateralBenignLoss () Bool
  (> FP_CollateralLossCount 0))

(define-fun BenignStatePreserved () Bool
  (= FP_CollateralLossCount 0))

; =============================================================================
; 5. Formal Proof Obligations via Push/Pop Scopes
; =============================================================================

; [1] Base Multi-Tenant Axiom Consistency (MUST be sat)
(echo "OBLIGATION:ablation_base_axioms_consistent")
(check-sat)

; [2] Surgical Ablation Protocol Hypotheses Consistent (MUST be sat)
(push 1)
(assert SurgicalAblationProtocol)
(echo "OBLIGATION:ablation_surgical_hypotheses_consistent")
(check-sat)

; [3] Dual Theorem Part 1: Target Secret Survival Under Surgical Ablation is UNSAT (FN = 0, TP = 10)
(push 1)
(assert RecoverableTargetSecret)
(echo "OBLIGATION:ablation_surgical_blocks_target_recovery")
(check-sat)
(pop 1)

; [4] Dual Theorem Part 2: Collateral Benign Loss Under Surgical Ablation is UNSAT (FP = 0, TN = 4)
(push 1)
(assert CollateralBenignLoss)
(echo "OBLIGATION:ablation_surgical_blocks_collateral_loss")
(check-sat)
(pop 1)

; [5] Joint Precision & Recall Exactness: Imperfect Confusion Matrix (FN>0 or FP>0) is UNSAT
(push 1)
(assert (or (not (= TP_TargetAblatedCount 10))
            (not (= FN_TargetRemanenceCount 0))
            (not (= TN_BenignPreservedCount 4))
            (not (= FP_CollateralLossCount 0))))
(echo "OBLIGATION:ablation_surgical_exact_confusion_matrix_blocks_error")
(check-sat)
(pop 1)
(pop 1)

; [6] Negative Theorem: Blunt Whole-Store Wipe Causes Collateral Benign Loss (MUST be sat, FP = 4)
(push 1)
(assert BluntContainerWipe)
(assert CollateralBenignLoss)
(echo "OBLIGATION:ablation_blunt_wipe_collateral_loss_recoverable")
(check-sat)
(get-value (TP_TargetAblatedCount FP_CollateralLossCount post_benign_sqlite_intact post_benign_bplist_intact post_benign_log_intact))
(pop 1)

(define-fun ZeroBluntWipes () Bool
  (and (not blunt_wipe_entire_sqlite_db)
       (not blunt_wipe_entire_bplist_file)
       (not blunt_wipe_entire_log_dir)
       (not blunt_wipe_entire_workspace_dir)))

; [7] Sub-File Depth Necessity: SQLite Predicate DELETE Without VACUUM Leaks Freelist (MUST be sat)
(push 1)
(assert surg_p0_quiesce_ipc_and_ql)
(assert surg_p1_unlink_target_payload_only)
(assert surg_p1_purge_ipc_staging_and_ql)
(assert surg_p1_bplist_prune_target_keys)
(assert surg_p1_bplist_reserialize_string_table)
(assert surg_p1_log_filter_target_frames)
(assert surg_p1_log_recompress_gzip_stream)
(assert surg_p2_sqlite_predicate_delete)
(assert surg_p2_sqlite_wal_truncate)
(assert (not surg_p2_sqlite_secure_vacuum))
(assert surg_p5_delete_apfs_snapshots)
(assert surg_p6_reclaim_unallocated_cow_extents)
(assert ZeroBluntWipes)
(assert RecoverableTargetSecret)
(echo "OBLIGATION:ablation_depth_sqlite_without_vacuum_recoverable")
(check-sat)
(get-value (post_taint_sqlite_rows post_taint_sqlite_freelist post_benign_sqlite_intact))
(pop 1)

; [8] Sub-File Depth Necessity: bplist00 Key Prune Without String-Table Rebuild Leaks Pool (MUST be sat)
(push 1)
(assert surg_p0_quiesce_ipc_and_ql)
(assert surg_p1_unlink_target_payload_only)
(assert surg_p1_purge_ipc_staging_and_ql)
(assert surg_p1_bplist_prune_target_keys)
(assert (not surg_p1_bplist_reserialize_string_table))
(assert surg_p1_log_filter_target_frames)
(assert surg_p1_log_recompress_gzip_stream)
(assert surg_p2_sqlite_predicate_delete)
(assert surg_p2_sqlite_wal_truncate)
(assert surg_p2_sqlite_secure_vacuum)
(assert surg_p5_delete_apfs_snapshots)
(assert surg_p6_reclaim_unallocated_cow_extents)
(assert ZeroBluntWipes)
(assert RecoverableTargetSecret)
(echo "OBLIGATION:ablation_depth_bplist_string_table_recoverable")
(check-sat)
(get-value (post_taint_bplist_keys post_taint_bplist_string_table post_benign_bplist_intact))
(pop 1)

; [9] Sub-File Depth Necessity: Log Frame Filter Without Gzip Recompression Leaks Window Slack (MUST be sat)
(push 1)
(assert surg_p0_quiesce_ipc_and_ql)
(assert surg_p1_unlink_target_payload_only)
(assert surg_p1_purge_ipc_staging_and_ql)
(assert surg_p1_bplist_prune_target_keys)
(assert surg_p1_bplist_reserialize_string_table)
(assert surg_p1_log_filter_target_frames)
(assert (not surg_p1_log_recompress_gzip_stream))
(assert surg_p2_sqlite_predicate_delete)
(assert surg_p2_sqlite_wal_truncate)
(assert surg_p2_sqlite_secure_vacuum)
(assert surg_p5_delete_apfs_snapshots)
(assert surg_p6_reclaim_unallocated_cow_extents)
(assert ZeroBluntWipes)
(assert RecoverableTargetSecret)
(echo "OBLIGATION:ablation_depth_gzip_log_slack_recoverable")
(check-sat)
(get-value (post_taint_log_frames post_taint_log_gzip_slack post_benign_log_intact))
(pop 1)

; [10] Cross-Layer Necessity: Sub-File Rewrites Without APFS CoW Reclamation Leak Shadow Extents (MUST be sat)
(push 1)
(assert surg_p0_quiesce_ipc_and_ql)
(assert surg_p1_unlink_target_payload_only)
(assert surg_p1_purge_ipc_staging_and_ql)
(assert surg_p1_bplist_prune_target_keys)
(assert surg_p1_bplist_reserialize_string_table)
(assert surg_p1_log_filter_target_frames)
(assert surg_p1_log_recompress_gzip_stream)
(assert surg_p2_sqlite_predicate_delete)
(assert surg_p2_sqlite_wal_truncate)
(assert surg_p2_sqlite_secure_vacuum)
(assert surg_p5_delete_apfs_snapshots)
(assert (not surg_p6_reclaim_unallocated_cow_extents))
(assert ZeroBluntWipes)
(assert RecoverableTargetSecret)
(echo "OBLIGATION:ablation_subfile_without_cow_reclaim_recoverable")
(check-sat)
(get-value (post_taint_apfs_cow_shadow BenignStatePreserved))
(pop 1)
