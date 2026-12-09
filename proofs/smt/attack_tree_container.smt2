; SPDX-License-Identifier: MIT
; =============================================================================
; Unlocked APFS Container Consequential Data Sanitization & Fault-Tree Model
; Target Platform: macOS (APFS Copy-on-Write + FileVault Unlocked Container)
; Architecture: Core Host Artifacts + Pluggable Elective Client Module Slots
; Logic: QF_UF (Propositional Causal State-Transition System, SMT-LIB2)
; =============================================================================

(set-option :produce-models true)
(set-logic QF_UF)

; -----------------------------------------------------------------------------
; 1. Initial Post-Exposure Artifact State (36 Concrete Forensic Vectors)
; -----------------------------------------------------------------------------
; Payload & Pluggable Elective Client Module Slots
(declare-const init_payload_file Bool)
(declare-const init_payload_staging_partial Bool)
(declare-const init_client_module_metadata_blob Bool)
(declare-const init_client_module_resume_state Bool)
(declare-const init_client_module_session_log Bool)
(declare-const init_client_module_config_store Bool)
(declare-const init_client_module_preferences_plist Bool)
(declare-const init_client_module_caches_dir Bool)
(declare-const init_client_module_saved_app_state Bool)
(declare-const init_client_module_ephemeral_socket Bool)

; macOS System & User SQLite Stores (Rows, WAL Frames, B-Tree Freelists)
(declare-const init_sqlite_quarantine_row Bool)
(declare-const init_sqlite_quarantine_wal Bool)
(declare-const init_sqlite_quarantine_freelist Bool)
(declare-const init_sqlite_knowledgec_row Bool)
(declare-const init_sqlite_knowledgec_wal Bool)
(declare-const init_sqlite_knowledgec_freelist Bool)
(declare-const init_sqlite_quicklook_index Bool)
(declare-const init_sqlite_quicklook_wal Bool)
(declare-const init_sqlite_quicklook_freelist Bool)
(declare-const init_sqlite_sharedfilelist_db Bool)

; macOS Metadata Indexes, Caches, Biome, Lexicon, Histories & Trash
(declare-const init_spotlight_store_v2 Bool)
(declare-const init_quicklook_thumbnails_data Bool)
(declare-const init_finder_ds_store Bool)
(declare-const init_sharedfilelist_sfl3 Bool)
(declare-const init_biome_stream Bool)
(declare-const init_cocoa_autosave Bool)
(declare-const init_dynamic_lexicon Bool)
(declare-const init_shell_history_sessions Bool)
(declare-const init_trash_bins Bool)

; System Logs, FSEvents, APFS CoW / Snapshots / Checkpoints, VM & Clipboard
(declare-const init_unified_logs_tracev3 Bool)
(declare-const init_fseventsd_gzip Bool)
(declare-const init_apfs_local_snapshots Bool)
(declare-const init_apfs_cow_unallocated_extents Bool)
(declare-const init_apfs_superblock_checkpoint_ring Bool)
(declare-const init_vm_swap_sleepimage Bool)
(declare-const init_pasteboard_ram Bool)

; Initial active background daemons holding FDs / memory / index queues
(declare-const init_daemon_client_module Bool)
(declare-const init_daemon_quicklook Bool)
(declare-const init_daemon_mds Bool)
(declare-const init_daemon_shell_history Bool)

; Worst-case post-exposure boundary: all 36 host/module artifacts and 4 writer
; daemons are tainted prior to sanitization.
(assert init_payload_file)
(assert init_payload_staging_partial)
(assert init_client_module_metadata_blob)
(assert init_client_module_resume_state)
(assert init_client_module_session_log)
(assert init_client_module_config_store)
(assert init_client_module_preferences_plist)
(assert init_client_module_caches_dir)
(assert init_client_module_saved_app_state)
(assert init_client_module_ephemeral_socket)

(assert init_sqlite_quarantine_row)
(assert init_sqlite_quarantine_wal)
(assert init_sqlite_quarantine_freelist)
(assert init_sqlite_knowledgec_row)
(assert init_sqlite_knowledgec_wal)
(assert init_sqlite_knowledgec_freelist)
(assert init_sqlite_quicklook_index)
(assert init_sqlite_quicklook_wal)
(assert init_sqlite_quicklook_freelist)
(assert init_sqlite_sharedfilelist_db)

(assert init_spotlight_store_v2)
(assert init_quicklook_thumbnails_data)
(assert init_finder_ds_store)
(assert init_sharedfilelist_sfl3)
(assert init_biome_stream)
(assert init_cocoa_autosave)
(assert init_dynamic_lexicon)
(assert init_shell_history_sessions)
(assert init_trash_bins)

(assert init_unified_logs_tracev3)
(assert init_fseventsd_gzip)
(assert init_apfs_local_snapshots)
(assert init_apfs_cow_unallocated_extents)
(assert init_apfs_superblock_checkpoint_ring)
(assert init_vm_swap_sleepimage)
(assert init_pasteboard_ram)

(assert init_daemon_client_module)
(assert init_daemon_quicklook)
(assert init_daemon_mds)
(assert init_daemon_shell_history)

; -----------------------------------------------------------------------------
; 2. Operator Sanitization Primitives Across Canonical Phases P0..P6
; -----------------------------------------------------------------------------
; P0_QuiesceAndIsolate
(declare-const act_p0_disable_shell_coredump Bool)
(declare-const act_p0_clear_pasteboard Bool)
(declare-const act_p0_cut_network Bool)
(declare-const act_p0_kill_client_module Bool)
(declare-const act_p0_kill_quicklook Bool)
(declare-const act_p0_disable_mds Bool)

(define-fun P0_QuiesceAndIsolate () Bool
  (and act_p0_disable_shell_coredump
       act_p0_clear_pasteboard
       act_p0_cut_network
       act_p0_kill_client_module
       act_p0_kill_quicklook
       act_p0_disable_mds))

; P1_PurgeClientArtifacts (Payload + Elective Remediation Module Hook Slots)
(declare-const act_p1_unlink_payload Bool)
(declare-const act_p1_unlink_staging_partial Bool)
(declare-const act_p1_purge_module_metadata_blob Bool)
(declare-const act_p1_purge_module_resume_state Bool)
(declare-const act_p1_purge_module_session_log Bool)
(declare-const act_p1_purge_module_config_store Bool)
(declare-const act_p1_purge_module_preferences_plist Bool)
(declare-const act_p1_purge_module_caches_dir Bool)
(declare-const act_p1_purge_module_saved_app_state Bool)

(define-fun P1_PurgeClientArtifacts () Bool
  (and act_p1_unlink_payload
       act_p1_unlink_staging_partial
       act_p1_purge_module_metadata_blob
       act_p1_purge_module_resume_state
       act_p1_purge_module_session_log
       act_p1_purge_module_config_store
       act_p1_purge_module_preferences_plist
       act_p1_purge_module_caches_dir
       act_p1_purge_module_saved_app_state))

; Compositional Elective Module Contract (P0 Quiesce + P1 Client Purge)
(define-fun ElectiveModuleContractSatisfied () Bool
  (and act_p0_cut_network
       act_p0_kill_client_module
       act_p1_unlink_staging_partial
       act_p1_purge_module_metadata_blob
       act_p1_purge_module_resume_state
       act_p1_purge_module_session_log
       act_p1_purge_module_config_store
       act_p1_purge_module_preferences_plist
       act_p1_purge_module_caches_dir
       act_p1_purge_module_saved_app_state))

; P2_SanitizeSQLiteStores
(declare-const act_p2_quarantine_delete_rows Bool)
(declare-const act_p2_quarantine_wal_truncate Bool)
(declare-const act_p2_quarantine_vacuum Bool)
(declare-const act_p2_knowledgec_delete_rows Bool)
(declare-const act_p2_knowledgec_wal_truncate Bool)
(declare-const act_p2_knowledgec_vacuum Bool)
(declare-const act_p2_ql_index_delete_rows Bool)
(declare-const act_p2_ql_index_wal_truncate Bool)
(declare-const act_p2_ql_index_vacuum Bool)
(declare-const act_p2_sharedfilelist_db_sanitize Bool)

(define-fun P2_SanitizeSQLiteStores () Bool
  (and act_p2_quarantine_delete_rows
       act_p2_quarantine_wal_truncate
       act_p2_quarantine_vacuum
       act_p2_knowledgec_delete_rows
       act_p2_knowledgec_wal_truncate
       act_p2_knowledgec_vacuum
       act_p2_ql_index_delete_rows
       act_p2_ql_index_wal_truncate
       act_p2_ql_index_vacuum
       act_p2_sharedfilelist_db_sanitize))

; P3_PurgeOSIndexesAndCaches
(declare-const act_p3_erase_spotlight_v2 Bool)
(declare-const act_p3_reset_ql_thumbnails Bool)
(declare-const act_p3_purge_ds_store Bool)
(declare-const act_p3_purge_sfl3 Bool)
(declare-const act_p3_purge_biome Bool)
(declare-const act_p3_purge_cocoa_autosave Bool)
(declare-const act_p3_purge_dynamic_lexicon Bool)
(declare-const act_p3_purge_shell_history Bool)
(declare-const act_p3_empty_trash_bins Bool)

(define-fun P3_PurgeOSIndexesAndCaches () Bool
  (and act_p3_erase_spotlight_v2
       act_p3_reset_ql_thumbnails
       act_p3_purge_ds_store
       act_p3_purge_sfl3
       act_p3_purge_biome
       act_p3_purge_cocoa_autosave
       act_p3_purge_dynamic_lexicon
       act_p3_purge_shell_history
       act_p3_empty_trash_bins))

; P4_PurgeSystemLogsAndFSEvents
(declare-const act_p4_erase_unified_logs Bool)
(declare-const act_p4_purge_fseventsd Bool)

(define-fun P4_PurgeSystemLogsAndFSEvents () Bool
  (and act_p4_erase_unified_logs
       act_p4_purge_fseventsd))

; P5_DeleteAPFSSnapshots
(declare-const act_p5_delete_apfs_snapshots Bool)

(define-fun P5_DeleteAPFSSnapshots () Bool
  act_p5_delete_apfs_snapshots)

; P6_ReclaimSwapAndFreeSpace
(declare-const act_p6_purge_vm_swap_sleepimage Bool)
(declare-const act_p6_reclaim_cow_free_extents Bool)
(declare-const act_p6_roll_checkpoint_ring Bool)

(define-fun P6_ReclaimSwapAndFreeSpace () Bool
  (and act_p6_purge_vm_swap_sleepimage
       act_p6_reclaim_cow_free_extents
       act_p6_roll_checkpoint_ring))

; -----------------------------------------------------------------------------
; 3. Post-Sanitization Residual Artifact Variables & Causal Transition Laws
; -----------------------------------------------------------------------------
(declare-const payload_file Bool)
(declare-const payload_staging_partial Bool)
(declare-const client_module_metadata_blob Bool)
(declare-const client_module_resume_state Bool)
(declare-const client_module_session_log Bool)
(declare-const client_module_config_store Bool)
(declare-const client_module_preferences_plist Bool)
(declare-const client_module_caches_dir Bool)
(declare-const client_module_saved_app_state Bool)
(declare-const client_module_ephemeral_socket Bool)

(declare-const sqlite_quarantine_row Bool)
(declare-const sqlite_quarantine_wal Bool)
(declare-const sqlite_quarantine_freelist Bool)
(declare-const sqlite_knowledgec_row Bool)
(declare-const sqlite_knowledgec_wal Bool)
(declare-const sqlite_knowledgec_freelist Bool)
(declare-const sqlite_quicklook_index Bool)
(declare-const sqlite_quicklook_wal Bool)
(declare-const sqlite_quicklook_freelist Bool)
(declare-const sqlite_sharedfilelist_db Bool)

(declare-const spotlight_store_v2 Bool)
(declare-const quicklook_thumbnails_data Bool)
(declare-const finder_ds_store Bool)
(declare-const sharedfilelist_sfl3 Bool)
(declare-const biome_stream Bool)
(declare-const cocoa_autosave Bool)
(declare-const dynamic_lexicon Bool)
(declare-const shell_history_sessions Bool)
(declare-const trash_bins Bool)

(declare-const unified_logs_tracev3 Bool)
(declare-const fseventsd_gzip Bool)
(declare-const apfs_local_snapshots Bool)
(declare-const apfs_cow_unallocated_extents Bool)
(declare-const apfs_superblock_checkpoint_ring Bool)
(declare-const vm_swap_sleepimage Bool)
(declare-const pasteboard_ram Bool)

; Active daemon survival if P0 fails to terminate/disable them
(define-fun daemon_client_alive () Bool
  (and init_daemon_client_module (not act_p0_kill_client_module)))
(define-fun daemon_ql_alive () Bool
  (and init_daemon_quicklook (not act_p0_kill_quicklook)))
(define-fun daemon_mds_alive () Bool
  (and init_daemon_mds (not act_p0_disable_mds)))
(define-fun daemon_shell_hist_alive () Bool
  (and init_daemon_shell_history (not act_p0_disable_shell_coredump)))

; Payload & elective client module artifacts (live client daemon re-flushes state/logs/conf)
(assert (= payload_file
           (and init_payload_file (not act_p1_unlink_payload))))
(assert (= payload_staging_partial
           (and init_payload_staging_partial (not act_p1_unlink_staging_partial))))
(assert (= client_module_metadata_blob
           (and init_client_module_metadata_blob (not act_p1_purge_module_metadata_blob))))
(assert (= client_module_resume_state
           (or (and init_client_module_resume_state (not act_p1_purge_module_resume_state))
               daemon_client_alive)))
(assert (= client_module_session_log
           (or (and init_client_module_session_log (not act_p1_purge_module_session_log))
               daemon_client_alive)))
(assert (= client_module_config_store
           (or (and init_client_module_config_store (not act_p1_purge_module_config_store))
               daemon_client_alive)))
(assert (= client_module_preferences_plist
           (and init_client_module_preferences_plist (not act_p1_purge_module_preferences_plist))))
(assert (= client_module_caches_dir
           (and init_client_module_caches_dir (not act_p1_purge_module_caches_dir))))
(assert (= client_module_saved_app_state
           (or (and init_client_module_saved_app_state (not act_p1_purge_module_saved_app_state))
               daemon_client_alive)))
(assert (= client_module_ephemeral_socket
           (and init_client_module_ephemeral_socket
                (or (not act_p0_cut_network) daemon_client_alive))))

; SQLite B-tree + WAL + Freelist mechanics:
; - Row deletion without VACUUM moves deleted cells onto B-tree freelist pages.
; - VACUUM without row deletion copies live rows into rebuilt B-tree pages.
; - WAL frames survive unless checkpointed (TRUNCATE) and unlinked.
(assert (= sqlite_quarantine_row
           (and init_sqlite_quarantine_row (not act_p2_quarantine_delete_rows))))
(assert (= sqlite_quarantine_wal
           (and init_sqlite_quarantine_wal (not act_p2_quarantine_wal_truncate))))
(assert (= sqlite_quarantine_freelist
           (and (or init_sqlite_quarantine_freelist
                    (and init_sqlite_quarantine_row act_p2_quarantine_delete_rows))
                (not act_p2_quarantine_vacuum))))

(assert (= sqlite_knowledgec_row
           (and init_sqlite_knowledgec_row (not act_p2_knowledgec_delete_rows))))
(assert (= sqlite_knowledgec_wal
           (and init_sqlite_knowledgec_wal (not act_p2_knowledgec_wal_truncate))))
(assert (= sqlite_knowledgec_freelist
           (and (or init_sqlite_knowledgec_freelist
                    (and init_sqlite_knowledgec_row act_p2_knowledgec_delete_rows))
                (not act_p2_knowledgec_vacuum))))

(assert (= sqlite_quicklook_index
           (or (and init_sqlite_quicklook_index (not act_p2_ql_index_delete_rows))
               daemon_ql_alive)))
(assert (= sqlite_quicklook_wal
           (or (and init_sqlite_quicklook_wal (not act_p2_ql_index_wal_truncate))
               daemon_ql_alive)))
(assert (= sqlite_quicklook_freelist
           (and (or init_sqlite_quicklook_freelist
                    (and init_sqlite_quicklook_index act_p2_ql_index_delete_rows))
                (not act_p2_ql_index_vacuum))))

(assert (= sqlite_sharedfilelist_db
           (and init_sqlite_sharedfilelist_db (not act_p2_sharedfilelist_db_sanitize))))

; OS Indexes, Caches, Histories, and Trash
(assert (= spotlight_store_v2
           (or (and init_spotlight_store_v2 (not act_p3_erase_spotlight_v2))
               daemon_mds_alive
               payload_file)))
(assert (= quicklook_thumbnails_data
           (or (and init_quicklook_thumbnails_data (not act_p3_reset_ql_thumbnails))
               daemon_ql_alive)))
(assert (= finder_ds_store
           (and init_finder_ds_store (not act_p3_purge_ds_store))))
(assert (= sharedfilelist_sfl3
           (and init_sharedfilelist_sfl3 (not act_p3_purge_sfl3))))
(assert (= biome_stream
           (and init_biome_stream (not act_p3_purge_biome))))
(assert (= cocoa_autosave
           (and init_cocoa_autosave (not act_p3_purge_cocoa_autosave))))
(assert (= dynamic_lexicon
           (and init_dynamic_lexicon (not act_p3_purge_dynamic_lexicon))))
(assert (= shell_history_sessions
           (or (and init_shell_history_sessions (not act_p3_purge_shell_history))
               daemon_shell_hist_alive)))
(assert (= trash_bins
           (and init_trash_bins (not act_p3_empty_trash_bins))))

; System Logs & FSEvents
(assert (= unified_logs_tracev3
           (and init_unified_logs_tracev3 (not act_p4_erase_unified_logs))))
(assert (= fseventsd_gzip
           (and init_fseventsd_gzip (not act_p4_purge_fseventsd))))

; APFS Copy-on-Write (omap) Extents, Local Snapshots, and Superblock Ring:
(define-fun any_cow_mutation_occurred () Bool
  (or act_p1_unlink_payload
      act_p1_purge_module_metadata_blob
      act_p1_purge_module_resume_state
      act_p2_quarantine_vacuum
      act_p2_knowledgec_vacuum
      act_p2_ql_index_vacuum
      act_p3_reset_ql_thumbnails
      act_p4_purge_fseventsd))

(assert (= apfs_local_snapshots
           (and init_apfs_local_snapshots (not act_p5_delete_apfs_snapshots))))

(assert (= apfs_cow_unallocated_extents
           (and (or init_apfs_cow_unallocated_extents any_cow_mutation_occurred)
                (or apfs_local_snapshots
                    (not act_p6_reclaim_cow_free_extents)))))

(assert (= apfs_superblock_checkpoint_ring
           (and init_apfs_superblock_checkpoint_ring
                (or apfs_local_snapshots
                    (not act_p6_roll_checkpoint_ring)))))

; Volatile / Paged Memory Inside Container Boundary
(assert (= vm_swap_sleepimage
           (and init_vm_swap_sleepimage (not act_p6_purge_vm_swap_sleepimage))))
(assert (= pasteboard_ram
           (and init_pasteboard_ram (not act_p0_clear_pasteboard))))

; -----------------------------------------------------------------------------
; 4. Unlocked APFS Container Adversary Disjunction (36 Attack Vectors)
; -----------------------------------------------------------------------------
(define-fun RecoverableContainer () Bool
  (or payload_file
      payload_staging_partial
      client_module_metadata_blob
      client_module_resume_state
      client_module_session_log
      client_module_config_store
      client_module_preferences_plist
      client_module_caches_dir
      client_module_saved_app_state
      client_module_ephemeral_socket
      sqlite_quarantine_row
      sqlite_quarantine_wal
      sqlite_quarantine_freelist
      sqlite_knowledgec_row
      sqlite_knowledgec_wal
      sqlite_knowledgec_freelist
      sqlite_quicklook_index
      sqlite_quicklook_wal
      sqlite_quicklook_freelist
      sqlite_sharedfilelist_db
      spotlight_store_v2
      quicklook_thumbnails_data
      finder_ds_store
      sharedfilelist_sfl3
      biome_stream
      cocoa_autosave
      dynamic_lexicon
      shell_history_sessions
      trash_bins
      unified_logs_tracev3
      fseventsd_gzip
      apfs_local_snapshots
      apfs_cow_unallocated_extents
      apfs_superblock_checkpoint_ring
      vm_swap_sleepimage
      pasteboard_ram))

(define-fun CoreHostLiveProtocol () Bool
  (and act_p0_disable_shell_coredump
       act_p0_clear_pasteboard
       act_p0_kill_quicklook
       act_p0_disable_mds
       act_p1_unlink_payload
       P2_SanitizeSQLiteStores
       P3_PurgeOSIndexesAndCaches
       P4_PurgeSystemLogsAndFSEvents
       P5_DeleteAPFSSnapshots
       P6_ReclaimSwapAndFreeSpace))

(define-fun FullLiveSurgicalProtocol () Bool
  (and P0_QuiesceAndIsolate
       P1_PurgeClientArtifacts
       P2_SanitizeSQLiteStores
       P3_PurgeOSIndexesAndCaches
       P4_PurgeSystemLogsAndFSEvents
       P5_DeleteAPFSSnapshots
       P6_ReclaimSwapAndFreeSpace))

; =============================================================================
; 5. Formal Proof Obligations via Push/Pop Scopes
; =============================================================================

; [1] Base Axiom Consistency Check (MUST be sat -> non-vacuous model)
(echo "OBLIGATION:container_base_axioms_consistent")
(check-sat)

; [2] Full P0..P6 Protocol Consistency Check (MUST be sat -> hypotheses consistent)
(push 1)
(assert FullLiveSurgicalProtocol)
(echo "OBLIGATION:container_full_p0_p6_hypotheses_consistent")
(check-sat)

; [3] Full P0..P6 Container Non-Recoverability Theorem (MUST be unsat)
(push 1)
(assert RecoverableContainer)
(echo "OBLIGATION:container_full_p0_p6_blocks_all_recovery")
(check-sat)
(pop 1)
(pop 1)

; [4] Compositional Module Soundness: CoreHostLiveProtocol + ElectiveModuleContractSatisfied
(push 1)
(assert CoreHostLiveProtocol)
(assert ElectiveModuleContractSatisfied)
(echo "OBLIGATION:container_elective_module_composition_consistent")
(check-sat)
(push 1)
(assert RecoverableContainer)
(echo "OBLIGATION:container_elective_module_composition_blocks_recovery")
(check-sat)
(pop 1)
(pop 1)

; [5] Negative Theorem: Naive POSIX `rm` of payload alone fails (MUST be sat)
(push 1)
(assert act_p1_unlink_payload)
(assert (not act_p0_disable_shell_coredump))
(assert (not act_p0_clear_pasteboard))
(assert (not act_p0_cut_network))
(assert (not act_p0_kill_client_module))
(assert (not act_p0_kill_quicklook))
(assert (not act_p0_disable_mds))
(assert (not act_p1_unlink_staging_partial))
(assert (not act_p1_purge_module_metadata_blob))
(assert (not act_p1_purge_module_resume_state))
(assert (not act_p1_purge_module_session_log))
(assert (not act_p1_purge_module_config_store))
(assert (not act_p1_purge_module_preferences_plist))
(assert (not act_p1_purge_module_caches_dir))
(assert (not act_p1_purge_module_saved_app_state))
(assert (not act_p2_quarantine_delete_rows))
(assert (not act_p2_quarantine_wal_truncate))
(assert (not act_p2_quarantine_vacuum))
(assert (not act_p2_knowledgec_delete_rows))
(assert (not act_p2_knowledgec_wal_truncate))
(assert (not act_p2_knowledgec_vacuum))
(assert (not act_p2_ql_index_delete_rows))
(assert (not act_p2_ql_index_wal_truncate))
(assert (not act_p2_ql_index_vacuum))
(assert (not act_p2_sharedfilelist_db_sanitize))
(assert (not act_p3_erase_spotlight_v2))
(assert (not act_p3_reset_ql_thumbnails))
(assert (not act_p3_purge_ds_store))
(assert (not act_p3_purge_sfl3))
(assert (not act_p3_purge_biome))
(assert (not act_p3_purge_cocoa_autosave))
(assert (not act_p3_purge_dynamic_lexicon))
(assert (not act_p3_purge_shell_history))
(assert (not act_p3_empty_trash_bins))
(assert (not act_p4_erase_unified_logs))
(assert (not act_p4_purge_fseventsd))
(assert (not act_p5_delete_apfs_snapshots))
(assert (not act_p6_purge_vm_swap_sleepimage))
(assert (not act_p6_reclaim_cow_free_extents))
(assert (not act_p6_roll_checkpoint_ring))
(assert RecoverableContainer)
(echo "OBLIGATION:container_naive_rm_insufficient")
(check-sat)
(get-value (payload_file client_module_resume_state sqlite_quarantine_row fseventsd_gzip apfs_local_snapshots apfs_cow_unallocated_extents))
(pop 1)

; [6] Leave-One-Out Necessity: Omitting SQLite VACUUM yields sat witness
(push 1)
(assert P0_QuiesceAndIsolate)
(assert P1_PurgeClientArtifacts)
(assert act_p2_quarantine_delete_rows)
(assert act_p2_quarantine_wal_truncate)
(assert (not act_p2_quarantine_vacuum))
(assert act_p2_knowledgec_delete_rows)
(assert act_p2_knowledgec_wal_truncate)
(assert act_p2_knowledgec_vacuum)
(assert act_p2_ql_index_delete_rows)
(assert act_p2_ql_index_wal_truncate)
(assert act_p2_ql_index_vacuum)
(assert act_p2_sharedfilelist_db_sanitize)
(assert P3_PurgeOSIndexesAndCaches)
(assert P4_PurgeSystemLogsAndFSEvents)
(assert P5_DeleteAPFSSnapshots)
(assert P6_ReclaimSwapAndFreeSpace)
(assert RecoverableContainer)
(echo "OBLIGATION:container_leave_out_vacuum_recoverable")
(check-sat)
(get-value (sqlite_quarantine_row sqlite_quarantine_freelist))
(pop 1)

; [7] Leave-One-Out Necessity: Omitting .fseventsd purge yields sat witness
(push 1)
(assert P0_QuiesceAndIsolate)
(assert P1_PurgeClientArtifacts)
(assert P2_SanitizeSQLiteStores)
(assert P3_PurgeOSIndexesAndCaches)
(assert act_p4_erase_unified_logs)
(assert (not act_p4_purge_fseventsd))
(assert P5_DeleteAPFSSnapshots)
(assert P6_ReclaimSwapAndFreeSpace)
(assert RecoverableContainer)
(echo "OBLIGATION:container_leave_out_fseventsd_recoverable")
(check-sat)
(get-value (fseventsd_gzip))
(pop 1)

; [8] Leave-One-Out Necessity: Omitting Elective Client Module State purge yields sat witness
(push 1)
(assert CoreHostLiveProtocol)
(assert act_p0_cut_network)
(assert act_p0_kill_client_module)
(assert act_p1_unlink_staging_partial)
(assert (not act_p1_purge_module_metadata_blob))
(assert (not act_p1_purge_module_resume_state))
(assert act_p1_purge_module_session_log)
(assert act_p1_purge_module_config_store)
(assert act_p1_purge_module_preferences_plist)
(assert act_p1_purge_module_caches_dir)
(assert act_p1_purge_module_saved_app_state)
(assert RecoverableContainer)
(echo "OBLIGATION:container_leave_out_client_module_recoverable")
(check-sat)
(get-value (client_module_metadata_blob client_module_resume_state))
(pop 1)

; [9] Leave-One-Out Necessity: Omitting QuickLook thumbnails.data yields sat witness
(push 1)
(assert P0_QuiesceAndIsolate)
(assert P1_PurgeClientArtifacts)
(assert P2_SanitizeSQLiteStores)
(assert act_p3_erase_spotlight_v2)
(assert (not act_p3_reset_ql_thumbnails))
(assert act_p3_purge_ds_store)
(assert act_p3_purge_sfl3)
(assert act_p3_purge_biome)
(assert act_p3_purge_cocoa_autosave)
(assert act_p3_purge_dynamic_lexicon)
(assert act_p3_purge_shell_history)
(assert act_p3_empty_trash_bins)
(assert P4_PurgeSystemLogsAndFSEvents)
(assert P5_DeleteAPFSSnapshots)
(assert P6_ReclaimSwapAndFreeSpace)
(assert RecoverableContainer)
(echo "OBLIGATION:container_leave_out_quicklook_thumbnails_recoverable")
(check-sat)
(get-value (quicklook_thumbnails_data))
(pop 1)

; [10] Leave-One-Out Necessity: Omitting APFS snapshot deletion pins CoW extents
(push 1)
(assert P0_QuiesceAndIsolate)
(assert P1_PurgeClientArtifacts)
(assert P2_SanitizeSQLiteStores)
(assert P3_PurgeOSIndexesAndCaches)
(assert P4_PurgeSystemLogsAndFSEvents)
(assert (not P5_DeleteAPFSSnapshots))
(assert P6_ReclaimSwapAndFreeSpace)
(assert RecoverableContainer)
(echo "OBLIGATION:container_leave_out_apfs_snapshots_recoverable")
(check-sat)
(get-value (apfs_local_snapshots apfs_cow_unallocated_extents apfs_superblock_checkpoint_ring))
(pop 1)

; [11] Leave-One-Out Necessity: Omitting Free-Space & Checkpoint purge yields sat witness
(push 1)
(assert P0_QuiesceAndIsolate)
(assert P1_PurgeClientArtifacts)
(assert P2_SanitizeSQLiteStores)
(assert P3_PurgeOSIndexesAndCaches)
(assert P4_PurgeSystemLogsAndFSEvents)
(assert P5_DeleteAPFSSnapshots)
(assert act_p6_purge_vm_swap_sleepimage)
(assert (not act_p6_reclaim_cow_free_extents))
(assert (not act_p6_roll_checkpoint_ring))
(assert RecoverableContainer)
(echo "OBLIGATION:container_leave_out_freespace_checkpoint_recoverable")
(check-sat)
(get-value (apfs_cow_unallocated_extents apfs_superblock_checkpoint_ring))
(pop 1)
