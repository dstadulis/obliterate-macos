; SPDX-License-Identifier: MIT
; =============================================================================
; FileVault 2 & Secure Enclave Key-Hierarchy Hypergraph & Min-Cut Model
; Target Platform: Apple Silicon / T2 FileVault 2 + APFS + Secure Enclave (SEP)
; Graph: Credentials/PRK -> KEK + SEP UID/MediaKey -> Wrapped VEK -> VEK ->
;        Per-Extent / Per-File Keys -> APFS Extents + VM Swap + Hibernation
; Logic: QF_LIA (Boolean Key-Wrapping Hypergraph + Integer Cut Cardinality)
; =============================================================================

(set-option :produce-models true)
(set-logic QF_LIA)

; -----------------------------------------------------------------------------
; 1. Adversary Credential Knowledge & Hardware Root Assumptions
; -----------------------------------------------------------------------------
(declare-const cred_user_passphrase Bool)
(declare-const cred_personal_recovery_key Bool)
(declare-const cred_institutional_recovery_key Bool)
(declare-const sep_hardware_uid_engine Bool)

; Worst-case assumption: adversary possesses ALL user/recovery credentials AND
; physical board access to the SEP UID crypto engine.
(assert cred_user_passphrase)
(assert cred_personal_recovery_key)
(assert cred_institutional_recovery_key)
(assert sep_hardware_uid_engine)

; -----------------------------------------------------------------------------
; 2. Key-Hierarchy Storage Nodes (Intact vs. Destroyed by Operator Cut-Set)
; -----------------------------------------------------------------------------
; Non-volatile key-wrapping nodes
(declare-const node_user_kek_slot_intact Bool)
(declare-const node_prk_kek_slot_intact Bool)
(declare-const node_irk_kek_slot_intact Bool)
(declare-const node_sep_media_key_intact Bool)
(declare-const node_wrapped_vek_keybag_intact Bool)
(declare-const node_fs_extent_keybag_intact Bool)
(declare-const node_file_class_keybag_intact Bool)

; Volatile DRAM / ANS inline-crypto key slots (cleared on cold power-off / unmount)
(declare-const node_unwrapped_vek_dram_intact Bool)
(declare-const node_ephemeral_swap_key_dram_intact Bool)
(declare-const node_hibernation_key_dram_intact Bool)

; -----------------------------------------------------------------------------
; 3. Key-Derivation & Unwrapping Hyperedges (AND/OR Directed Acyclic Graph)
; -----------------------------------------------------------------------------
(declare-const derived_kek_user Bool)
(declare-const derived_kek_prk Bool)
(declare-const derived_kek_irk Bool)
(declare-const any_kek_derived Bool)

(declare-const unwrapped_vek_from_storage Bool)
(declare-const vek_available Bool)
(declare-const per_extent_key_available Bool)
(declare-const per_file_key_available Bool)

; KEK derivation branches
(assert (= derived_kek_user
           (and cred_user_passphrase sep_hardware_uid_engine node_user_kek_slot_intact)))
(assert (= derived_kek_prk
           (and cred_personal_recovery_key sep_hardware_uid_engine node_prk_kek_slot_intact)))
(assert (= derived_kek_irk
           (and cred_institutional_recovery_key node_irk_kek_slot_intact)))
(assert (= any_kek_derived
           (or derived_kek_user derived_kek_prk derived_kek_irk)))

; Volume Encryption Key (VEK) unwrapping requires:
;   any_kek_derived AND SEP Media Key intact AND Wrapped VEK keybag intact,
; OR volatile unwrapped VEK still resident in warm DRAM / ANS hardware slots.
(assert (= unwrapped_vek_from_storage
           (and any_kek_derived
                node_sep_media_key_intact
                node_wrapped_vek_keybag_intact)))

(assert (= vek_available
           (or unwrapped_vek_from_storage
               node_unwrapped_vek_dram_intact)))

; Per-extent XTS-AES keys and per-file class keys inside APFS container are wrapped by VEK
(assert (= per_extent_key_available
           (and vek_available node_fs_extent_keybag_intact)))
(assert (= per_file_key_available
           (and vek_available node_file_class_keybag_intact)))

; -----------------------------------------------------------------------------
; 4. Protected Ciphertext Targets Across NAND Flash, VM Swap, & Hibernation
; -----------------------------------------------------------------------------
(declare-const decrypt_apfs_active_extents Bool)
(declare-const decrypt_apfs_cow_unallocated_extents Bool)
(declare-const decrypt_apfs_snapshot_extents Bool)
(declare-const decrypt_nand_wear_leveled_pages Bool)
(declare-const decrypt_vm_swap_extents Bool)
(declare-const decrypt_hibernation_sleepimage Bool)

(assert (= decrypt_apfs_active_extents
           (or per_extent_key_available per_file_key_available)))
(assert (= decrypt_apfs_cow_unallocated_extents
           (or per_extent_key_available per_file_key_available)))
(assert (= decrypt_apfs_snapshot_extents
           (or per_extent_key_available per_file_key_available)))
(assert (= decrypt_nand_wear_leveled_pages
           (or per_extent_key_available per_file_key_available)))

; macOS /System/Volumes/VM swap resides inside the encrypted APFS container
; AND uses an ephemeral boot key in DRAM
(assert (= decrypt_vm_swap_extents
           (and vek_available node_ephemeral_swap_key_dram_intact)))

; Hibernation sleepimage key is sealed by SEP Media Key + Wrapped VEK hierarchy
; OR resident in volatile DRAM prior to cold power-off
(assert (= decrypt_hibernation_sleepimage
           (or node_hibernation_key_dram_intact
               (and any_kek_derived
                    node_sep_media_key_intact
                    node_wrapped_vek_keybag_intact))))

(define-fun AnyCiphertextDecryptable () Bool
  (or decrypt_apfs_active_extents
      decrypt_apfs_cow_unallocated_extents
      decrypt_apfs_snapshot_extents
      decrypt_nand_wear_leveled_pages
      decrypt_vm_swap_extents
      decrypt_hibernation_sleepimage))

; Canonical P7_CryptographicKeyDestruction action primitives
(define-fun ColdPowerOffExecuted () Bool
  (and (not node_unwrapped_vek_dram_intact)
       (not node_ephemeral_swap_key_dram_intact)
       (not node_hibernation_key_dram_intact)))

(define-fun CutSet_SEPMediaKeyAndDRAM () Bool
  (and (not node_sep_media_key_intact)
       ColdPowerOffExecuted))

(define-fun CutSet_WrappedAndUnwrappedVEK () Bool
  (and (not node_wrapped_vek_keybag_intact)
       ColdPowerOffExecuted))

; Non-volatile cut cost counter (counts how many persistent keybag/SEP nodes are destroyed)
(define-fun NonVolatileCutCount () Int
  (+ (ite node_user_kek_slot_intact 0 1)
     (ite node_prk_kek_slot_intact 0 1)
     (ite node_irk_kek_slot_intact 0 1)
     (ite node_sep_media_key_intact 0 1)
     (ite node_wrapped_vek_keybag_intact 0 1)))

; =============================================================================
; 5. Formal Proof Obligations via Push/Pop Scopes
; =============================================================================

; [1] Base Graph Consistency: Intact hierarchy decrypts all targets (MUST be sat)
(push 1)
(assert node_user_kek_slot_intact)
(assert node_prk_kek_slot_intact)
(assert node_irk_kek_slot_intact)
(assert node_sep_media_key_intact)
(assert node_wrapped_vek_keybag_intact)
(assert node_fs_extent_keybag_intact)
(assert node_file_class_keybag_intact)
(assert node_unwrapped_vek_dram_intact)
(assert node_ephemeral_swap_key_dram_intact)
(assert node_hibernation_key_dram_intact)
(assert AnyCiphertextDecryptable)
(echo "OBLIGATION:mincut_base_intact_hierarchy_consistent")
(check-sat)
(pop 1)

; [2] Cut-Set A (SEP Media Key Destruction + Cold Power-Off) Hypotheses Consistent (MUST be sat)
(push 1)
(assert node_user_kek_slot_intact)
(assert node_prk_kek_slot_intact)
(assert node_irk_kek_slot_intact)
(assert node_wrapped_vek_keybag_intact)
(assert node_fs_extent_keybag_intact)
(assert node_file_class_keybag_intact)
(assert CutSet_SEPMediaKeyAndDRAM)
(echo "OBLIGATION:mincut_sep_media_key_cutset_consistent")
(check-sat)

; [3] Cut-Set A Severs 100% of Decryption Paths (MUST be unsat)
(push 1)
(assert AnyCiphertextDecryptable)
(echo "OBLIGATION:mincut_sep_media_key_cutset_blocks_all_decryption")
(check-sat)
(pop 1)
(pop 1)

; [4] Cut-Set B (Wrapped + Unwrapped VEK Destruction) Hypotheses Consistent (MUST be sat)
(push 1)
(assert node_user_kek_slot_intact)
(assert node_prk_kek_slot_intact)
(assert node_irk_kek_slot_intact)
(assert node_sep_media_key_intact)
(assert node_fs_extent_keybag_intact)
(assert node_file_class_keybag_intact)
(assert CutSet_WrappedAndUnwrappedVEK)
(echo "OBLIGATION:mincut_vek_cutset_consistent")
(check-sat)

; [5] Cut-Set B Severs 100% of Decryption Paths (MUST be unsat)
(push 1)
(assert AnyCiphertextDecryptable)
(echo "OBLIGATION:mincut_vek_cutset_blocks_all_decryption")
(check-sat)
(pop 1)
(pop 1)

; [6] Incomplete Cut Counterexample: Revoking User Passphrase Slot Alone Fails via PRK/IRK (MUST be sat)
(push 1)
(assert (not node_user_kek_slot_intact))
(assert node_prk_kek_slot_intact)
(assert node_sep_media_key_intact)
(assert node_wrapped_vek_keybag_intact)
(assert node_fs_extent_keybag_intact)
(assert ColdPowerOffExecuted)
(assert AnyCiphertextDecryptable)
(echo "OBLIGATION:mincut_incomplete_user_kek_only_recoverable")
(check-sat)
(get-value (derived_kek_user derived_kek_prk vek_available decrypt_nand_wear_leveled_pages))
(pop 1)

; [7] Incomplete Cut Counterexample: Destroying Wrapped VEK Without Clearing DRAM Fails (MUST be sat)
(push 1)
(assert (not node_wrapped_vek_keybag_intact))
(assert (not node_sep_media_key_intact))
(assert node_fs_extent_keybag_intact)
(assert node_unwrapped_vek_dram_intact)
(assert AnyCiphertextDecryptable)
(echo "OBLIGATION:mincut_incomplete_warm_dram_vek_recoverable")
(check-sat)
(get-value (unwrapped_vek_from_storage node_unwrapped_vek_dram_intact decrypt_nand_wear_leveled_pages))
(pop 1)

; [8] Minimum Non-Volatile Cut Cardinality Theorem: Zero Non-Volatile Cuts Cannot Block Cold-Disk Lab (MUST be sat for decrypt, unsat for 0-cut block)
(push 1)
(assert (= NonVolatileCutCount 0))
(assert node_fs_extent_keybag_intact)
(assert ColdPowerOffExecuted)
(echo "OBLIGATION:mincut_zero_nonvolatile_cuts_consistent")
(check-sat)
(push 1)
(assert (not AnyCiphertextDecryptable))
(echo "OBLIGATION:mincut_zero_nonvolatile_cuts_cannot_block_decryption")
(check-sat)
(pop 1)
(pop 1)
