; SPDX-License-Identifier: MIT
; =============================================================================
; Public Surgical Forensic Ablation SMT-LIB2 Proof: vault_ipc_ablation
; Pack Path: elective_packs/public/vault_ipc_ablation/proofs/vault_ipc_ablation.smt2
; Target: Multi-Tenant Local Key-Vault & UNIX IPC Pipeline (com.acme.vault-agent)
; Proves Scope, Sub-File Depth, Precision (FP = 0), and Recall (FN = 0).
; =============================================================================

(set-option :produce-models true)
(set-logic QF_UF)

; -----------------------------------------------------------------------------
; 1. Initial Post-Staging Target Taint & Co-Resident Benign Tenant State
; -----------------------------------------------------------------------------
(declare-const init_vault_daemon_running Bool)
(declare-const init_vault_ipc_socket_ring Bool)
(declare-const init_target_keybundle Bool)
(declare-const init_target_xattr_sidecar Bool)
(declare-const init_bplist_tainted_keys Bool)
(declare-const init_bplist_string_table_slack Bool)
(declare-const init_jsonl_tainted_frames Bool)
(declare-const init_gzip_rotated_tainted_frames Bool)
(declare-const init_sqlite_tainted_rows Bool)
(declare-const init_sqlite_wal_frames Bool)
(declare-const init_sqlite_freelist_pages Bool)
(declare-const init_host_os_fsevents_snapshots_cow Bool)
(declare-const init_nand_wear_level_pages Bool)
(declare-const init_vek_and_sep_intact Bool)
(declare-const init_volatile_dram Bool)

; Co-resident benign tenant state sharing the exact same directories & files!
(declare-const init_benign_sibling_keybundle Bool)
(declare-const init_benign_bplist_profile_keys Bool)
(declare-const init_benign_audit_log_frames Bool)
(declare-const init_benign_sqlite_tenant_rows Bool)

(assert init_vault_daemon_running)
(assert init_vault_ipc_socket_ring)
(assert init_target_keybundle)
(assert init_target_xattr_sidecar)
(assert init_bplist_tainted_keys)
(assert init_bplist_string_table_slack)
(assert init_jsonl_tainted_frames)
(assert init_gzip_rotated_tainted_frames)
(assert init_sqlite_tainted_rows)
(assert init_sqlite_wal_frames)
(assert init_sqlite_freelist_pages)
(assert init_host_os_fsevents_snapshots_cow)
(assert init_nand_wear_level_pages)
(assert init_vek_and_sep_intact)
(assert init_volatile_dram)

(assert init_benign_sibling_keybundle)
(assert init_benign_bplist_profile_keys)
(assert init_benign_audit_log_frames)
(assert init_benign_sqlite_tenant_rows)

; -----------------------------------------------------------------------------
; 2. Surgical Ablation Actions vs. Blunt Directory Wipe
; -----------------------------------------------------------------------------
(declare-const act_blunt_rm_rf_vault_dir Bool)

; Surgical Pack Hooks (P0, P1, P2)
(declare-const act_p0_sigkill_vault_daemon Bool)
(declare-const act_p0_unlink_ipc_socket_ring Bool)

(declare-const act_p1_excise_target_keybundle_and_xattr Bool)
(declare-const act_p1_bplist_prune_keys Bool)
(declare-const act_p1_bplist_reserialize_string_table Bool)
(declare-const act_p1_compact_active_jsonl Bool)
(declare-const act_p1_compact_rotated_gzip Bool)

(declare-const act_p2_sqlite_surgical_row_delete Bool)
(declare-const act_p2_sqlite_wal_truncate Bool)
(declare-const act_p2_sqlite_vacuum_pages Bool)

; Core Host Downstream Phases (P3..P7)
(declare-const act_core_p3_p6_sweep_fsevents_snapshots_cow Bool)
(declare-const act_core_p7_destroy_vek_sep_and_dram Bool)

(define-fun SurgicalVaultAblationPack () Bool
  (and (not act_blunt_rm_rf_vault_dir)
       act_p0_sigkill_vault_daemon
       act_p0_unlink_ipc_socket_ring
       act_p1_excise_target_keybundle_and_xattr
       act_p1_bplist_prune_keys
       act_p1_bplist_reserialize_string_table
       act_p1_compact_active_jsonl
       act_p1_compact_rotated_gzip
       act_p2_sqlite_surgical_row_delete
       act_p2_sqlite_wal_truncate
       act_p2_sqlite_vacuum_pages))

; -----------------------------------------------------------------------------
; 3. Sub-File State Transition & Benign Collateral Laws
; -----------------------------------------------------------------------------
(define-fun vault_daemon_alive () Bool
  (and init_vault_daemon_running (not act_p0_sigkill_vault_daemon)))

(declare-const res_ipc_socket_ring Bool)
(declare-const res_target_keybundle Bool)
(declare-const res_target_xattr_sidecar Bool)
(declare-const res_bplist_tainted_keys Bool)
(declare-const res_bplist_string_table_slack Bool)
(declare-const res_jsonl_tainted_frames Bool)
(declare-const res_gzip_rotated_tainted_frames Bool)
(declare-const res_sqlite_tainted_rows Bool)
(declare-const res_sqlite_wal_frames Bool)
(declare-const res_sqlite_freelist_pages Bool)
(declare-const res_apfs_cow_and_fsevents Bool)
(declare-const res_nand_and_dram Bool)

(declare-const res_benign_sibling_keybundle Bool)
(declare-const res_benign_bplist_profile_keys Bool)
(declare-const res_benign_audit_log_frames Bool)
(declare-const res_benign_sqlite_tenant_rows Bool)

(assert (= res_ipc_socket_ring
           (or (and init_vault_ipc_socket_ring
                    (not (or act_p0_unlink_ipc_socket_ring act_blunt_rm_rf_vault_dir)))
               vault_daemon_alive)))

(assert (= res_target_keybundle
           (and init_target_keybundle
                (not (or act_p1_excise_target_keybundle_and_xattr act_blunt_rm_rf_vault_dir)))))

(assert (= res_target_xattr_sidecar
           (and init_target_xattr_sidecar
                (not (or act_p1_excise_target_keybundle_and_xattr act_blunt_rm_rf_vault_dir)))))

; Binary bplist00 sub-file depth: pruning keys without re-serializing the binary
; string/object table leaves secret substrings in binaryStringTableSlack!
(assert (= res_bplist_tainted_keys
           (or (and init_bplist_tainted_keys
                    (not (or act_p1_bplist_prune_keys act_blunt_rm_rf_vault_dir)))
               vault_daemon_alive)))

(assert (= res_bplist_string_table_slack
           (or (and (or init_bplist_string_table_slack
                        (and init_bplist_tainted_keys act_p1_bplist_prune_keys))
                    (not (or act_p1_bplist_reserialize_string_table act_blunt_rm_rf_vault_dir)))
               vault_daemon_alive)))

; Structured JSONL & rotated gzipped logs
(assert (= res_jsonl_tainted_frames
           (or (and init_jsonl_tainted_frames
                    (not (or act_p1_compact_active_jsonl act_blunt_rm_rf_vault_dir)))
               vault_daemon_alive)))

(assert (= res_gzip_rotated_tainted_frames
           (and init_gzip_rotated_tainted_frames
                (not (or act_p1_compact_rotated_gzip act_blunt_rm_rf_vault_dir)))))

; Multi-tenant SQLite B-tree + WAL + Freelist mechanics
(assert (= res_sqlite_tainted_rows
           (or (and init_sqlite_tainted_rows
                    (not (or act_p2_sqlite_surgical_row_delete act_blunt_rm_rf_vault_dir)))
               vault_daemon_alive)))

(assert (= res_sqlite_wal_frames
           (or (and init_sqlite_wal_frames
                    (not (or act_p2_sqlite_wal_truncate act_blunt_rm_rf_vault_dir)))
               vault_daemon_alive)))

(assert (= res_sqlite_freelist_pages
           (and (or init_sqlite_freelist_pages
                    (and init_sqlite_tainted_rows act_p2_sqlite_surgical_row_delete))
                (not (or act_p2_sqlite_vacuum_pages act_blunt_rm_rf_vault_dir)))))

; APFS CoW shadow extents created by bplist rewrite, log compaction, and SQLite VACUUM
(define-fun subfile_cow_rewrite () Bool
  (or act_p1_excise_target_keybundle_and_xattr
      act_p1_bplist_reserialize_string_table
      act_p1_compact_active_jsonl
      act_p1_compact_rotated_gzip
      act_p2_sqlite_vacuum_pages
      act_blunt_rm_rf_vault_dir))

(assert (= res_apfs_cow_and_fsevents
           (or (and (or init_host_os_fsevents_snapshots_cow subfile_cow_rewrite)
                    (not act_core_p3_p6_sweep_fsevents_snapshots_cow))
               vault_daemon_alive)))

(assert (= res_nand_and_dram
           (and (or (and init_nand_wear_level_pages init_vek_and_sep_intact)
                    init_volatile_dram)
                (not act_core_p7_destroy_vek_sep_and_dram))))

; Benign Neighbor Survival Laws (blunt directory wipe destroys all 4 benign surfaces!)
(assert (= res_benign_sibling_keybundle
           (and init_benign_sibling_keybundle (not act_blunt_rm_rf_vault_dir))))
(assert (= res_benign_bplist_profile_keys
           (and init_benign_bplist_profile_keys (not act_blunt_rm_rf_vault_dir))))
(assert (= res_benign_audit_log_frames
           (and init_benign_audit_log_frames (not act_blunt_rm_rf_vault_dir))))
(assert (= res_benign_sqlite_tenant_rows
           (and init_benign_sqlite_tenant_rows (not act_blunt_rm_rf_vault_dir))))

; -----------------------------------------------------------------------------
; 4. Adversary Recovery (FN) & Benign Collateral Damage (FP) Predicates
; -----------------------------------------------------------------------------
(define-fun RecoverableVaultContainer () Bool
  (or res_ipc_socket_ring
      res_target_keybundle
      res_target_xattr_sidecar
      res_bplist_tainted_keys
      res_bplist_string_table_slack
      res_jsonl_tainted_frames
      res_gzip_rotated_tainted_frames
      res_sqlite_tainted_rows
      res_sqlite_wal_frames
      res_sqlite_freelist_pages
      res_apfs_cow_and_fsevents))

(define-fun RecoverableVaultPhysicalNAND () Bool
  (or RecoverableVaultContainer res_nand_and_dram))

(define-fun BenignCollateralLoss () Bool
  (or (not res_benign_sibling_keybundle)
      (not res_benign_bplist_profile_keys)
      (not res_benign_audit_log_frames)
      (not res_benign_sqlite_tenant_rows)))

; =============================================================================
; 5. Formal Obligations: Scope, Depth, Precision (FP=0) & Recall (FN=0)
; =============================================================================

; [1] Base Axiom Consistency (MUST be sat)
(echo "OBLIGATION:vault_ablation_base_axioms_consistent:sat")
(check-sat)

; [2] Tier-1 Live Surgical Ablation Soundness & Precision:
;     First prove hypotheses consistent (sat), then prove BOTH target recovery (FN)
;     AND benign collateral loss (FP) are UNSAT!
(push 1)
(assert SurgicalVaultAblationPack)
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(echo "OBLIGATION:vault_live_surgical_hypotheses_consistent:sat")
(check-sat)

(push 1)
(assert RecoverableVaultContainer)
(echo "OBLIGATION:vault_live_surgical_blocks_container_recovery:unsat")
(check-sat)
(pop 1)

(push 1)
(assert BenignCollateralLoss)
(echo "OBLIGATION:vault_live_surgical_zero_benign_collateral_loss_unsat:unsat")
(check-sat)
(pop 1)
(pop 1)

; [3] Tier-2 Crypto-Obliterate Soundness & Precision (FN = 0 on NAND & FP = 0):
(push 1)
(assert SurgicalVaultAblationPack)
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(assert act_core_p7_destroy_vek_sep_and_dram)
(echo "OBLIGATION:vault_crypto_surgical_hypotheses_consistent:sat")
(check-sat)

(push 1)
(assert (or RecoverableVaultPhysicalNAND BenignCollateralLoss))
(echo "OBLIGATION:vault_crypto_surgical_blocks_recovery_and_collateral_unsat:unsat")
(check-sat)
(pop 1)
(pop 1)

; [4] Precision Failure Proof: Blunt `rm -rf` triggers collateral benign loss (MUST be sat)
(push 1)
(assert act_blunt_rm_rf_vault_dir)
(assert act_p0_sigkill_vault_daemon)
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(assert BenignCollateralLoss)
(echo "OBLIGATION:vault_blunt_wipe_collateral_loss_vulnerable:sat")
(check-sat)
(get-value (res_benign_sibling_keybundle res_benign_bplist_profile_keys res_benign_audit_log_frames res_benign_sqlite_tenant_rows))
(pop 1)

; [5] Sub-File Depth Necessity: Pruning bplist keys WITHOUT string-table re-serialization (MUST be sat)
(push 1)
(assert (not act_blunt_rm_rf_vault_dir))
(assert act_p0_sigkill_vault_daemon)
(assert act_p0_unlink_ipc_socket_ring)
(assert act_p1_excise_target_keybundle_and_xattr)
(assert act_p1_bplist_prune_keys)
(assert (not act_p1_bplist_reserialize_string_table))
(assert act_p1_compact_active_jsonl)
(assert act_p1_compact_rotated_gzip)
(assert act_p2_sqlite_surgical_row_delete)
(assert act_p2_sqlite_wal_truncate)
(assert act_p2_sqlite_vacuum_pages)
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(assert RecoverableVaultContainer)
(echo "OBLIGATION:vault_leave_out_bplist_string_table_reserialize_recoverable:sat")
(check-sat)
(get-value (res_bplist_tainted_keys res_bplist_string_table_slack))
(pop 1)

; [6] Sub-File Depth Necessity: Compacting active .jsonl WITHOUT rotated .jsonl.gz (MUST be sat)
(push 1)
(assert (not act_blunt_rm_rf_vault_dir))
(assert act_p0_sigkill_vault_daemon)
(assert act_p0_unlink_ipc_socket_ring)
(assert act_p1_excise_target_keybundle_and_xattr)
(assert act_p1_bplist_prune_keys)
(assert act_p1_bplist_reserialize_string_table)
(assert act_p1_compact_active_jsonl)
(assert (not act_p1_compact_rotated_gzip))
(assert act_p2_sqlite_surgical_row_delete)
(assert act_p2_sqlite_wal_truncate)
(assert act_p2_sqlite_vacuum_pages)
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(assert RecoverableVaultContainer)
(echo "OBLIGATION:vault_leave_out_rotated_gzip_compaction_recoverable:sat")
(check-sat)
(get-value (res_gzip_rotated_tainted_frames))
(pop 1)

; [7] Sub-File Depth Necessity: SQLite surgical DELETE WITHOUT VACUUM leaves freelist taint (MUST be sat)
(push 1)
(assert (not act_blunt_rm_rf_vault_dir))
(assert act_p0_sigkill_vault_daemon)
(assert act_p0_unlink_ipc_socket_ring)
(assert act_p1_excise_target_keybundle_and_xattr)
(assert act_p1_bplist_prune_keys)
(assert act_p1_bplist_reserialize_string_table)
(assert act_p1_compact_active_jsonl)
(assert act_p1_compact_rotated_gzip)
(assert act_p2_sqlite_surgical_row_delete)
(assert act_p2_sqlite_wal_truncate)
(assert (not act_p2_sqlite_vacuum_pages))
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(assert RecoverableVaultContainer)
(echo "OBLIGATION:vault_leave_out_sqlite_vacuum_recoverable:sat")
(check-sat)
(get-value (res_sqlite_tainted_rows res_sqlite_freelist_pages))
(pop 1)

; [8] Concurrency Necessity: Omitting P0 vault-agentd SIGKILL re-flushes IPC buffers (MUST be sat)
(push 1)
(assert (not act_blunt_rm_rf_vault_dir))
(assert (not act_p0_sigkill_vault_daemon))
(assert act_p0_unlink_ipc_socket_ring)
(assert act_p1_excise_target_keybundle_and_xattr)
(assert act_p1_bplist_prune_keys)
(assert act_p1_bplist_reserialize_string_table)
(assert act_p1_compact_active_jsonl)
(assert act_p1_compact_rotated_gzip)
(assert act_p2_sqlite_surgical_row_delete)
(assert act_p2_sqlite_wal_truncate)
(assert act_p2_sqlite_vacuum_pages)
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(assert RecoverableVaultContainer)
(echo "OBLIGATION:vault_leave_out_p0_daemon_quiesce_recoverable:sat")
(check-sat)
(get-value (res_ipc_socket_ring res_bplist_tainted_keys res_sqlite_wal_frames))
(pop 1)

; [9] CoW Coupling Necessity: Sub-file rewrites without core P5/P6 CoW extent sweep (MUST be sat)
(push 1)
(assert SurgicalVaultAblationPack)
(assert (not act_core_p3_p6_sweep_fsevents_snapshots_cow))
(assert RecoverableVaultContainer)
(echo "OBLIGATION:vault_leave_out_apfs_cow_sweep_recoverable:sat")
(check-sat)
(get-value (res_apfs_cow_and_fsevents))
(pop 1)

; [10] Compile-Time EXCLUDE_P7 Profile (P0..P6 only, P7 excluded from control flow):
;      Proves container recovery, benign collateral loss, AND host VEK/SEP bricking are all UNSAT!
(push 1)
(assert SurgicalVaultAblationPack)
(assert act_core_p3_p6_sweep_fsevents_snapshots_cow)
(assert (not act_core_p7_destroy_vek_sep_and_dram))
(echo "OBLIGATION:vault_exclude_p7_profile_consistent:sat")
(check-sat)
(push 1)
(assert (or RecoverableVaultContainer
            BenignCollateralLoss
            act_core_p7_destroy_vek_sep_and_dram))
(echo "OBLIGATION:vault_exclude_p7_preserves_host_disk_and_blocks_container_unsat:unsat")
(check-sat)
(pop 1)
(pop 1)
