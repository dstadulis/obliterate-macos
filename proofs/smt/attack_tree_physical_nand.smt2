; SPDX-License-Identifier: MIT
; =============================================================================
; Physical NAND Flash & FileVault/SEP Consequential Data Erasure Model
; Target Platform: Apple Silicon / T2 macOS (APFS + NVMe FTL + Secure Enclave)
; Adversary Class: Tier-1 Hardware Laboratory (NAND Chip-Off / FTL / Cold-Boot)
; Logic: QF_UF (Propositional Hardware & Cryptographic State System, SMT-LIB2)
; =============================================================================

(set-option :produce-models true)
(set-logic QF_UF)

; -----------------------------------------------------------------------------
; 1. Physical Storage, FTL Remapping, Memory & Precondition Variables
; -----------------------------------------------------------------------------
; Precondition: Volume was FileVault XTS-AES encrypted from prior to exposure
(declare-const filevault_xts_aes_enabled Bool)

; Initial post-exposure state across container, FTL flash dies, and DRAM
(declare-const init_container_logical_taint Bool)
(declare-const init_nand_lba_mapped_ciphertext Bool)
(declare-const init_nand_ftl_wear_leveled_pages Bool)
(declare-const init_nand_overprovisioned_spare_blocks Bool)
(declare-const init_nand_bad_block_remapped_pages Bool)
(declare-const init_nand_cow_historical_flash_pages Bool)
(declare-const init_volatile_dram_plaintext Bool)
(declare-const init_dram_cached_unwrapped_vek Bool)

; Initial FileVault & Secure Enclave Processor (SEP) cryptographic state
(declare-const init_sep_hardware_uid_present Bool)
(declare-const init_sep_media_key_intact Bool)
(declare-const init_apfs_wrapped_vek_intact Bool)
(declare-const adversary_knows_passphrase_or_recovery_key Bool)

; Assert physical post-exposure reality on target machine
(assert init_container_logical_taint)
(assert init_nand_lba_mapped_ciphertext)
(assert init_nand_ftl_wear_leveled_pages)
(assert init_nand_overprovisioned_spare_blocks)
(assert init_nand_bad_block_remapped_pages)
(assert init_nand_cow_historical_flash_pages)
(assert init_volatile_dram_plaintext)
(assert init_dram_cached_unwrapped_vek)
(assert init_sep_hardware_uid_present)
(assert init_sep_media_key_intact)
(assert init_apfs_wrapped_vek_intact)

; Worst-case tier-1 lab assumption: adversary obtains or coerces user credential
; or FileVault Recovery Key in addition to physical chip-off access.
(assert adversary_knows_passphrase_or_recovery_key)

; -----------------------------------------------------------------------------
; 2. Canonical 8-Phase Sanitization Protocol (P0..P7)
; -----------------------------------------------------------------------------
(declare-const P0_QuiesceAndIsolate Bool)
(declare-const P1_PurgeClientArtifacts Bool)
(declare-const P2_SanitizeSQLiteStores Bool)
(declare-const P3_PurgeOSIndexesAndCaches Bool)
(declare-const P4_PurgeSystemLogsAndFSEvents Bool)
(declare-const P5_DeleteAPFSSnapshots Bool)
(declare-const P6_ReclaimSwapAndFreeSpace Bool)

; P7_CryptographicKeyDestruction sub-mechanisms:
; - act_p7_destroy_apfs_vek: obliterate APFS volume keybag / VEK locker
; - act_p7_destroy_sep_media_key: efface SEP Media Key (Erase All Content & Settings)
; - act_p7_cold_poweroff: full power-down decaying DRAM & clearing ANS key slots
(declare-const act_p7_destroy_apfs_vek Bool)
(declare-const act_p7_destroy_sep_media_key Bool)
(declare-const act_p7_cold_poweroff Bool)

(define-fun P7_CryptographicKeyDestruction () Bool
  (and (or act_p7_destroy_apfs_vek act_p7_destroy_sep_media_key)
       act_p7_cold_poweroff))

(define-fun LiveSurgicalP0ToP6 () Bool
  (and P0_QuiesceAndIsolate
       P1_PurgeClientArtifacts
       P2_SanitizeSQLiteStores
       P3_PurgeOSIndexesAndCaches
       P4_PurgeSystemLogsAndFSEvents
       P5_DeleteAPFSSnapshots
       P6_ReclaimSwapAndFreeSpace))

; -----------------------------------------------------------------------------
; 3. Post-State Physics: NVMe Flash Translation Layer (FTL) & Key Hierarchy
; -----------------------------------------------------------------------------
(declare-const post_container_logical_recoverable Bool)
(declare-const post_nand_lba_ciphertext_present Bool)
(declare-const post_nand_ftl_wear_leveled_present Bool)
(declare-const post_nand_overprovisioned_present Bool)
(declare-const post_nand_bad_block_remapped_present Bool)
(declare-const post_nand_cow_historical_present Bool)
(declare-const post_volatile_dram_plaintext Bool)
(declare-const post_dram_cached_unwrapped_vek Bool)
(declare-const post_sep_media_key_intact Bool)
(declare-const post_apfs_wrapped_vek_intact Bool)

; P0..P6 eliminates all logical & unallocated container artifacts at host LBA layer
(assert (= post_container_logical_recoverable
           (and init_container_logical_taint (not LiveSurgicalP0ToP6))))

; Host-level zero-fill / TRIM (P6) clears active LBA-mapped blocks,
; BUT NVMe controller FTL wear-leveling, over-provisioned spare blocks,
; retired bad-block tables (G-List), and un-compacted CoW flash pages CANNOT
; be deterministically erased by POSIX/APFS host LBA writes.
(assert (= post_nand_lba_ciphertext_present
           (and init_nand_lba_mapped_ciphertext (not P6_ReclaimSwapAndFreeSpace))))
(assert (= post_nand_ftl_wear_leveled_present
           init_nand_ftl_wear_leveled_pages))
(assert (= post_nand_overprovisioned_present
           init_nand_overprovisioned_spare_blocks))
(assert (= post_nand_bad_block_remapped_present
           init_nand_bad_block_remapped_pages))
(assert (= post_nand_cow_historical_present
           init_nand_cow_historical_flash_pages))

; Volatile DRAM state survives warm reboot / sleep unless cold power-off executes
(assert (= post_volatile_dram_plaintext
           (and init_volatile_dram_plaintext (not act_p7_cold_poweroff))))
(assert (= post_dram_cached_unwrapped_vek
           (and init_dram_cached_unwrapped_vek (not act_p7_cold_poweroff))))

; Non-volatile cryptographic key survival in SEP & APFS Volume Keybag
(assert (= post_sep_media_key_intact
           (and init_sep_media_key_intact (not act_p7_destroy_sep_media_key))))
(assert (= post_apfs_wrapped_vek_intact
           (and init_apfs_wrapped_vek_intact
                (not act_p7_destroy_apfs_vek)
                (not act_p7_destroy_sep_media_key))))

; Adversary can obtain effective Volume Encryption Key (VEK) iff either:
; (a) Unwrapped VEK remains resident in warm DRAM / ANS controller slots, OR
; (b) Wrapped VEK keybag AND SEP Media Key remain intact AND passphrase/PRK unwraps KEK.
(define-fun effective_vek_available () Bool
  (or post_dram_cached_unwrapped_vek
      (and post_apfs_wrapped_vek_intact
           post_sep_media_key_intact
           init_sep_hardware_uid_present
           adversary_knows_passphrase_or_recovery_key)))

; Per-region physical NAND plaintext recoverability under XTS-AES soundness:
; A physical flash region yields secret plaintext iff historical flash pages exist
; AND either FileVault was disabled (plaintext written to NAND) or VEK is available.
(define-fun can_read_flash_ciphertext () Bool
  (or (not filevault_xts_aes_enabled) effective_vek_available))

(declare-const nand_lba_decryptable Bool)
(declare-const nand_ftl_wear_leveled_decryptable Bool)
(declare-const nand_overprovisioned_decryptable Bool)
(declare-const nand_bad_block_decryptable Bool)
(declare-const nand_cow_historical_decryptable Bool)

(assert (= nand_lba_decryptable
           (and post_nand_lba_ciphertext_present can_read_flash_ciphertext)))
(assert (= nand_ftl_wear_leveled_decryptable
           (and post_nand_ftl_wear_leveled_present can_read_flash_ciphertext)))
(assert (= nand_overprovisioned_decryptable
           (and post_nand_overprovisioned_present can_read_flash_ciphertext)))
(assert (= nand_bad_block_decryptable
           (and post_nand_bad_block_remapped_present can_read_flash_ciphertext)))
(assert (= nand_cow_historical_decryptable
           (and post_nand_cow_historical_present can_read_flash_ciphertext)))

; Tier-2 Physical Chip-Off + Lab Adversary Recovery Predicate
(define-fun RecoverablePhysicalNAND () Bool
  (or post_container_logical_recoverable
      post_volatile_dram_plaintext
      nand_lba_decryptable
      nand_ftl_wear_leveled_decryptable
      nand_overprovisioned_decryptable
      nand_bad_block_decryptable
      nand_cow_historical_decryptable))

; Compile-Time Exclude-P7 Profile (P0..P6 only; P7 excluded from control flow)
(define-fun CompileTimeExcludeP7Profile () Bool
  (and LiveSurgicalP0ToP6
       (not act_p7_destroy_apfs_vek)
       (not act_p7_destroy_sep_media_key)))

; Host Boot/Data Disk Cryptographic Bricking Predicate:
; True iff either the APFS Wrapped VEK or SEP Media Key is destroyed.
(define-fun HostDiskCryptographicallyBricked () Bool
  (or (not post_apfs_wrapped_vek_intact)
      (not post_sep_media_key_intact)))

; =============================================================================
; 4. Formal Proof Obligations via Push/Pop Scopes
; =============================================================================

; [1] Base Axiom Consistency (MUST be sat)
(push 1)
(assert filevault_xts_aes_enabled)
(echo "OBLIGATION:nand_base_axioms_consistent")
(check-sat)

; [2] P0..P6 Alone Without P7 Against Chip-Off + Unlocked VEK Adversary (MUST be sat)
; Proves formally why host-level erasure without cryptographic key destruction
; cannot eliminate wear-leveled, over-provisioned, or remapped bad-block NAND pages.
(push 1)
(assert LiveSurgicalP0ToP6)
(assert (not act_p7_destroy_apfs_vek))
(assert (not act_p7_destroy_sep_media_key))
(assert act_p7_cold_poweroff)
(assert RecoverablePhysicalNAND)
(echo "OBLIGATION:nand_p0_p6_alone_vulnerable_to_chipoff")
(check-sat)
(get-value (post_container_logical_recoverable nand_ftl_wear_leveled_decryptable nand_overprovisioned_decryptable nand_bad_block_decryptable effective_vek_available))
(pop 1)

; [3] Full P0..P7 (APFS VEK Destruction + Cold Power-Off) Hypotheses Consistent (MUST be sat)
(push 1)
(assert LiveSurgicalP0ToP6)
(assert act_p7_destroy_apfs_vek)
(assert act_p7_cold_poweroff)
(echo "OBLIGATION:nand_p0_p7_vek_destruction_hypotheses_consistent")
(check-sat)

; [4] Full P0..P7 (APFS VEK Destruction + Cold Power-Off) Blocks Chip-Off (MUST be unsat)
(push 1)
(assert RecoverablePhysicalNAND)
(echo "OBLIGATION:nand_p0_p7_vek_destruction_blocks_chipoff")
(check-sat)
(pop 1)
(pop 1)

; [5] Full P0..P7 (SEP Media Key Destruction + Cold Power-Off) Hypotheses Consistent (MUST be sat)
(push 1)
(assert LiveSurgicalP0ToP6)
(assert act_p7_destroy_sep_media_key)
(assert act_p7_cold_poweroff)
(echo "OBLIGATION:nand_p0_p7_sep_media_key_hypotheses_consistent")
(check-sat)

; [6] Full P0..P7 (SEP Media Key Destruction + Cold Power-Off) Blocks Chip-Off (MUST be unsat)
(push 1)
(assert RecoverablePhysicalNAND)
(echo "OBLIGATION:nand_p0_p7_sep_media_key_blocks_chipoff")
(check-sat)
(pop 1)
(pop 1)

; [7] Necessity of Cold Power-Off: Key Destruction Without Power-Off Leaves Warm DRAM Exposed (MUST be sat)
(push 1)
(assert LiveSurgicalP0ToP6)
(assert act_p7_destroy_sep_media_key)
(assert (not act_p7_cold_poweroff))
(assert RecoverablePhysicalNAND)
(echo "OBLIGATION:nand_p7_without_poweroff_dram_vulnerable")
(check-sat)
(get-value (post_volatile_dram_plaintext post_dram_cached_unwrapped_vek nand_ftl_wear_leveled_decryptable))
(pop 1)

; [8] Compile-Time EXCLUDE_P7 Profile (P0..P6 Only) Hypotheses Consistent (MUST be sat)
(push 1)
(assert CompileTimeExcludeP7Profile)
(echo "OBLIGATION:nand_exclude_p7_profile_consistent")
(check-sat)

; [9] Compile-Time EXCLUDE_P7 Eliminates 100% of Container Remanence (MUST be unsat)
(push 1)
(assert post_container_logical_recoverable)
(echo "OBLIGATION:nand_exclude_p7_blocks_container_recovery")
(check-sat)
(pop 1)

; [10] Compile-Time EXCLUDE_P7 Cannot Destroy Host FileVault VEK or SEP Media Key (MUST be unsat)
(push 1)
(assert HostDiskCryptographicallyBricked)
(echo "OBLIGATION:nand_exclude_p7_blocks_host_disk_key_destruction")
(check-sat)
(pop 1)
(pop 1)

(pop 1)

; [11] Necessity of Pre-Existing FileVault Encryption: Unencrypted SSD Retains Plaintext in FTL (MUST be sat)
(push 1)
(assert (not filevault_xts_aes_enabled))
(assert LiveSurgicalP0ToP6)
(assert P7_CryptographicKeyDestruction)
(assert RecoverablePhysicalNAND)
(echo "OBLIGATION:nand_unencrypted_ssd_ftl_plaintext_vulnerable")
(check-sat)
(get-value (nand_ftl_wear_leveled_decryptable nand_overprovisioned_decryptable))
(pop 1)
