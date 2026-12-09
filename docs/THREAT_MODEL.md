# macOS Forensic Remanence & Threat Model

`obliterate-macos` is designed to **ablate and permanently erase consequential sensitive data on macOS in a provably comprehensive manner**—removing target files and every residual trace they leave across apps, shared databases, caches, system logs, snapshots, and disk storage without damaging surrounding user data.

**Target Environment**: Apple Silicon (M1–M4) and Intel T2 macOS workstations running `APFS` over `FileVault`-encrypted internal NVMe SSD storage  
**Reference Standards**: Apple Platform Security Guide, Apple File System Reference, NIST SP 800-88 Rev. 1 (*Guidelines for Media Sanitization*), and Tier-1 Laboratory Digital Forensics (FBI CART / Cellebrite / BlackBag / Raw APFS & NAND Carving)

---

## 1. Problem Statement & Security Objective

When sensitive material—whether credentials, cryptographic keys, confidential legal or financial documents, proprietary source code, investigative files, or regulated personal data (`PII` / `PHI`)—lands on a macOS workstation, it never resides solely inside a single file in `~/Downloads` or `~/Documents`.

Within moments of file creation, preview, or application processing, macOS copies fragments of the content, filename, origin URL, and path history across **more than 30 distinct storage locations**, including Spotlight indexes, QuickLook preview bitmaps, SQLite activity databases, compressed filesystem event journals, local snapshots, and Copy-on-Write disk blocks.

The goal of this framework is **provable host-level non-recoverability with collateral-free surgical precision**: ensuring that after running the sanitization protocol (plus any loaded **Surgical Ablation Pack** under `elective_packs/public/<name>/` or `elective_packs/private/<name>/`), a forensic examiner cannot reconstruct either:
1. **Target Content** (files, document text, credentials, staging buffers, or rendered thumbnail images thereof), or
2. **Activity & Provenance Metadata** (application session records, origin URLs, quarantine events, filesystem journal paths, or open-file history),

while **preserving 100% of surrounding user and multi-tenant data** inside shared SQLite tables, binary `.plist` preference files, and structured logs (`FP = 0`, `FN = 0`, `Precision = 1.000`, `Accuracy = 1.000`).

### Surgical Forensic Ablation: Scope, Depth, Precision & Accuracy

Blunt whole-directory deletion (`rm -rf`) fails operationally on multi-purpose workstations and multi-tenant services because destroying an entire shared SQLite keystore, preference plist, or audit log causes severe collateral data loss (`blunt_wipe_violates_ablation_precision`). Conversely, naive record-level deletion leaves raw byte remnants in SQLite freelists/WALs, `bplist00` string tables, and APFS Copy-on-Write unallocated extents.

This framework solves both simultaneously across four formal dimensions (demonstrated end-to-end by [`elective_packs/public/vault_ipc_ablation/`](../elective_packs/public/vault_ipc_ablation/)):
- **Scope**: Coordinates sanitization across 33 host OS/APFS/NAND vectors plus heterogeneous application & UNIX IPC surfaces (`P0`..`P7`).
- **Depth**: Operates at sub-file structural depth—excising target SQLite rows followed by `wal_checkpoint(TRUNCATE)` + `VACUUM`, AST-pruning matching keys/blobs from `bplist00` files and re-serializing clean string tables, and compacting `.jsonl`/`.gz` logs before sweeping resulting APFS CoW shadow extents in `P5`–`P6`.
- **Precision (`FP = 0`)**: Co-resident benign tenant/user records inside the *exact same* SQLite tables, `bplist00` dictionaries, and compacted logs remain bit-for-bit intact (`BenignStatePreserved`).
- **Accuracy (`FN = 0`)**: Zero target bytes survive across logical queries, raw binary pages, gzipped journals, snapshots, CoW free space, or (under `P7`) physical NAND flash.

---

## 2. Adversary Taxonomy: Tier 1 vs. Tier 2

Forensic obliteration guarantees depend strictly on the physical and cryptographic layer accessible to the examiner. This repository formalizes two nested adversary models in both Lean 4 (`lean/Obliterate/Model.lean`) and Z3 SMT-LIB2 (`proofs/smt/attack_tree_container.smt2` and `proofs/smt/attack_tree_physical_nand.smt2`):

| Dimension | Tier 1: Unlocked APFS Container Adversary (`live-surgical`) | Tier 2: Physical NAND Chip-Off + SEP Lab Adversary (`crypto-obliterate`) |
| :--- | :--- | :--- |
| **Lean 4 Predicate** | `RecoverableContainer (s : SysState) : Prop` | `RecoverablePhysicalNAND (s : SysState) : Prop` |
| **SMT Proof Module** | `proofs/smt/attack_tree_container.smt2` | `proofs/smt/attack_tree_physical_nand.smt2` + `key_hierarchy_mincut.smt2` |
| **Access Layer** | Root logical filesystem + raw unlocked APFS block device (`/dev/diskXsY`) | Tier 1 + raw NAND flash chip-off / interposer + NVMe FTL bypass + DRAM cold-boot inspection |
| **Forensic Capabilities** | Raw block carving of unallocated APFS container space; `nx_superblock_t` checkpoint ring rollback; `omap` B-tree carving; APFS snapshot mounting; raw SQLite page/freelist/WAL carving; gzipped `.fseventsd` & `.tracev3` parsing; QuickLook bitmap extraction; VM swap/sleepimage carving | Direct physical read of over-provisioned SSD blocks, wear-leveled historical flash pages, GC staging blocks, and bad-block spare tables invisible to host LBA reads; future compulsion or compromise of user FileVault credentials |
| **Why Lower Tiers Fail** | POSIX `rm`, `srm`, `shred`, and un-vacuumed SQLite `DELETE` leave CoW extents, WAL frames, snapshots, caches, and logs intact | Host-level zero-fill (`P6`) cannot deterministically overwrite retired/over-provisioned physical NAND pages hidden behind the SSD Flash Translation Layer (FTL) if the Volume Encryption Key (VEK) survives |
| **Required Protocol** | Phases `P0_QuiesceAndIsolate` .. `P6_ReclaimSwapAndFreeSpace` | Phases `P0_QuiesceAndIsolate` .. `P7_CryptographicKeyDestruction` (VEK / Secure Enclave Media Key destruction + cold power-off) |
| **Host OS Survival** | **Yes** — preserves live macOS installation and unrelated user data | **Volume or Full-Host Reset** — destroys target APFS volume VEK or effaces Secure Enclave Media Key via Erase All Content and Settings (EACAS) / DFU |
| **Security Basis** | Information-theoretic / logical removal across all LBA-addressable container blocks | Computational indistinguishability under XTS-AES-128 / AES-256 Key Wrap ($< 2^{-128}$ advantage) once VEK / SEP Media Key is destroyed |

> [!IMPORTANT]
> **Theorem `live_plan_alone_nand_caveat` (`lean/Obliterate/Soundness.lean`)**: Both the Lean 4 kernel proof and `proofs/smt/attack_tree_physical_nand.smt2` prove that `P0..P6` (`live-surgical`) is **necessary and sufficient against Tier 1**, but **insufficient alone against Tier 2** if an adversary performs physical NAND chip-off *and* later obtains the unwrapped APFS Volume Encryption Key (e.g., via coerced FileVault passphrase when the Secure Enclave Media Key was never destroyed). Against Apple/FBI laboratory hardware capabilities, `P7_CryptographicKeyDestruction` is mandatory.

### 2.1 `P7` Whole-Disk Destruction Blast Radius vs. `EXCLUDE_P7=1` Compile-Time Exclusion

> [!CAUTION]
> **Does `P7_CryptographicKeyDestruction` destroy the entire hard disk of the machine? YES on the boot/Data volume (`/System/Volumes/Data`).**
> - **Erase All Content and Settings (EACAS)**: Effacing the Secure Enclave Media Key destroys the cryptographic root unwrapping **every encrypted extent on `Macintosh HD - Data`**, permanently bricking **all user files, applications, accounts, and settings across the machine**.
> - **DFU IPSW Restore**: Re-flashes firmware, effaces all SEP media keys, and wipes/repartitions the **entire internal NVMe SSD**.
> - **Secondary Encrypted Volume Exception**: *Only* if the secret was strictly confined *from creation* inside an isolated, secondary encrypted APFS volume (`diskutil apfs addVolume ... -passphrase`) does `diskutil apfs deleteVolume <secondaryVol>` destroy solely that secondary volume's VEK without wiping `Macintosh HD - Data` (while OS-wide caches on `/System/Volumes/Data` rely on `P0..P6`).
> - **Compile-Time `P7` Exclusion (`EXCLUDE_P7=1` / `make build-no-p7`)**: When preserving the host macOS installation and FileVault keys is a hard operational constraint, compiling with `EXCLUDE_P7=1` (`lake --dir lean -R -K excludeP7=true build`) **physically excludes `P7_CryptographicKeyDestruction` from the compiled control-flow sequence (`P0..P6` only)**, omits `P7` from emitted manifests/commands, hard-rejects `crypto-obliterate` (`exit 64`), and proves `verifiedNoP7ControlFlow_preserves_disk_and_keys`.

---

## 3. Why Legacy POSIX Erasure Catastrophically Fails on macOS

Tools designed for legacy overwrite-in-place rotational platter filesystems—such as `rm`, `srm` (removed by Apple in macOS 10.12 Sierra), `shred`, `dd conv=notrunc`, and naive SQLite `DELETE` queries—fail systematically on modern macOS across four independent architectural layers:

### 3.1 APFS Copy-on-Write (`omap`) & Redirect-on-Write Semantics
APFS never overwrites allocated file extents or metadata B-tree nodes in place. Every file data extent (`j_file_extent_val_t`) and object map node (`omap_phys_t`) is associated with a monotonically increasing transaction identifier (`xid`).
- When an operator runs `shred -n 3 -z secret.txt` or `dd if=/dev/zero of=secret.txt conv=notrunc`, APFS allocates **new physical blocks** inside the container for the zero bytes, updates the file's extent records in the current `xid` epoch, and marks the **original plaintext physical blocks** as unallocated in the container space manager (`spaceman_phys_t`)—unless pinned by a snapshot.
- Even after `unlink()`, prior transaction `nx_superblock_t` checkpoint descriptors in the container superblock ring continue referencing older object map roots until rolled over by subsequent checkpoint epochs.

### 3.2 APFS Local Snapshots (`com.apple.TimeMachine.*.local`)
macOS `backupd` and software update services automatically create read-only point-in-time APFS snapshots even when no external Time Machine drive is attached. If a snapshot was captured while the secret payload, staging files, or unsanitized SQLite WAL existed on disk, APFS pins every underlying physical extent (`j_snap_metadata_val_t`). Free-space zeroing (`P6`) **cannot reclaim or overwrite** snapshot-pinned extents until all snapshots are deleted (`P5`) and the asynchronous kernel APFS snapshot reaper finishes unpinning extents.

### 3.3 NVMe Flash Translation Layer (FTL) & Over-Provisioned NAND
Internal Apple Silicon / T2 SSDs maintain an out-of-place Flash Translation Layer mapping host Logical Block Addresses (LBAs) to physical NAND pages across multiple dies.
- NAND flash pages (typically 16 KiB) are programmed individually but erased only in multi-megabyte erase blocks.
- Drives reserve 7%–28% **over-provisioned physical capacity** for wear-leveling, garbage collection, and bad-block remapping. Host LBA writes cannot address physical pages sitting in unmapped wear-leveling or retired-block pools.
- Consequently, against a laboratory adversary capable of raw NAND readout, **cryptographic key destruction (`P7`)** is the sole physically sound mechanism guaranteed by NIST SP 800-88 Rev. 1.

### 3.4 SQLite B-Tree Freelists, Cell Slack & Write-Ahead Logs (`-wal`)
macOS stores provenance and activity telemetry in SQLite 3 databases configured with `PRAGMA journal_mode = WAL`.
1. Executing `DELETE FROM LSQuarantineEvent WHERE ...;` without `PRAGMA secure_delete = ON` merely marks the deleted cell's offset in the 4 KiB B-tree leaf page header (`cell content area` remains byte-for-byte intact in slack space) or moves whole pages onto the database **freelist** (trunk/leaf pages).
2. Even with `secure_delete = ON`, historical pre-deletion page images remain verbatim inside the append-only `<db>-wal` file until `PRAGMA wal_checkpoint(TRUNCATE)` and a full database reconstruction via `VACUUM` are executed.
3. Because `VACUUM` writes a fresh database file on APFS, the *old* database pages become unallocated APFS CoW extents—requiring `P2_SanitizeSQLiteStores` to precede `P5_DeleteAPFSSnapshots` and `P6_ReclaimSwapAndFreeSpace`.

### 3.5 Concurrent Background Daemon Re-Tainting (TOCTOU)
Deleting files while transfer clients, `mds`/`mds_stores`, `QuickLookSatellite`, `cfprefsd`, or `fseventsd` remain active creates severe Time-of-Check-to-Time-of-Use (TOCTOU) races:
- Transfer applications hold in-memory session state and flush resume databases, configuration files, and logs upon periodic timer ticks or graceful `SIGTERM` exit—**re-creating** deleted metadata if purged before process termination (`P0`).
- `cfprefsd` caches `~/Library/Preferences/*.plist` domains in RAM; `rm` on a `.plist` file without `defaults delete` / `cfprefsd` eviction causes macOS to flush the cached plist straight back to disk.
- `QuickLookSatellite` and `mds` can hold open file descriptors to the payload file and write rendered thumbnails (`thumbnails.data`) or inverted index postings (`.Spotlight-V100`) *after* directory unlinking.

---

## 4. Complete 33-Vector macOS + APFS + Surgical Ablation Artifact Taxonomy

Every host vector below is formalized in `proofs/smt/attack_tree_container.smt2`, `proofs/smt/attack_tree_physical_nand.smt2`, `lean/Obliterate/Model.lean`, `scripts/obliterate.zsh`, and `auditor/forensic_audit.py`. Application-specific and multi-tenant IPC vectors (#4–#12) are parameterized cleanly in core and concretely instantiated by pluggable **Surgical Ablation Packs** (`elective_packs/public/<name>/` tracked on `main`, such as `vault_ipc_ablation`, and gitignored `elective_packs/private/<name>/`).

| # | Formal Vector Category | Subsystem | Canonical macOS Path / Kernel Structure | Forensic Remanence Content | Elimination Phase |
| :- | :--- | :--- | :--- | :--- | :--- |
| 1 | `open_daemon_fds` | Kernel / VFS | Open `vnode` descriptors in client processes, `mds`, `QuickLookSatellite`, `fseventsd` | Keeps unlinked inodes alive (`st_nlink = 0` but blocks retained) and enables async cache re-tainting | `P0_QuiesceAndIsolate` |
| 2 | `pasteboard_ram` | AppKit / `pbs` | `NSPasteboard` general clipboard server memory | Plaintext seed phrase, WIF key, origin URI, or file URL copied by operator | `P0_QuiesceAndIsolate` |
| 3 | `payload_file` | Primary Payload | `~/Downloads/<target>` (or custom destination path) | Full plaintext cryptographic secret / BIP-39 mnemonic / wallet keystore | `P1_PurgeClientArtifacts` |
| 4 | `client_module_partial` | Elective Client | Application incomplete/staging/temp buffers | Partially written transfer buffers containing plaintext secret fragments | `P1` (`module_p1_purge`) |
| 5 | `client_module_descriptor` | Elective Client | Source transfer descriptor / metainfo files in `~/Downloads` | Structured metadata containing exact filenames, byte lengths, cryptographic piece/chunk hashes, origin URIs | `P1` (`module_p1_purge`) |
| 6 | `client_module_backup_meta` | Elective Client | `~/Library/Application Support/<Client>/` archived descriptors | Persistent copy of transfer descriptor archived automatically by client engine | `P1` (`module_p1_purge`) |
| 7 | `client_module_session_state` | Elective Client | `~/Library/Application Support/<Client>/` session resume state | Structured state dictionary storing save paths, mapped files, peer/endpoint history, completion timestamps | `P1` (`module_p1_purge`) |
| 8 | `client_module_logs` | Elective Client | `~/Library/Application Support/<Client>/logs/`, `~/Library/Logs/<Client>/` | Timestamped plaintext execution logs recording transfer addition, target paths, and network endpoints | `P1` (`module_p1_purge`) |
| 9 | `client_module_conf` | Elective Client | `~/.config/<Client>/`, `~/Library/Preferences/<Client>/` | Recent save paths, last-used directories, watched folders, session statistics | `P1` (`module_p1_purge`) |
| 10 | `client_module_plist` | `cfprefsd` / AppKit | `~/Library/Preferences/<bundle-id>.plist` | Binary plist storing `NSNavLastRootDirectory`, file dialog history, recent URL bookmarks | `P1` (`module_p1_purge`) |
| 11 | `client_module_cache` | URLCache / App | `~/Library/Caches/<bundle-id>/` | HTTP/session responses, WebKit/Qt caches, temporary metadata buffers | `P1` (`module_p1_purge`) |
| 12 | `client_module_saved_state` | AppKit Resume | `~/Library/Saved Application State/<bundle-id>.savedState/` | `windows.plist` & `data.data`: serialized GUI window titles and restoration bitmaps | `P1` (`module_p1_purge`) |
| 13 | `sqlite_quarantine_row` | LaunchServices | `~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2` (`LSQuarantineEvent`) | Active SQLite rows logging transfer agent name, origin URL, data URL, timestamp, UUID | `P2_SanitizeSQLiteStores` |
| 14 | `sqlite_quarantine_wal` | SQLite WAL | `QuarantineEventsV2-wal`, `QuarantineEventsV2-shm` | Uncheckpointed Write-Ahead Log page frames containing deleted/prior `LSQuarantineEvent` records | `P2_SanitizeSQLiteStores` |
| 15 | `sqlite_quarantine_freelist` | SQLite B-Tree | `QuarantineEventsV2` freelist trunk/leaf pages & cell slack | Residual binary strings inside 4 KiB SQLite pages when `DELETE` runs without `secure_delete` + `VACUUM` | `P2_SanitizeSQLiteStores` |
| 16 | `sqlite_knowledgec_row` | CoreDuet | `~/Library/Application Support/Knowledge/knowledgeC.db`, `/private/var/db/CoreDuet/Knowledge/knowledgeC.db` | `ZOBJECT` & `ZSTRUCTUREDMETADATA`: second-by-second application focus, opened file intents, activity streams | `P2_SanitizeSQLiteStores` |
| 17 | `sqlite_knowledgec_wal` | SQLite WAL / Pages | `knowledgeC.db-wal`, `-shm`, and internal B-tree freelist pages | Historical CoreDuet telemetry frames surviving standard table row deletion | `P2_SanitizeSQLiteStores` |
| 18 | `sqlite_quicklook_index` | QuickLook | `$TMPDIR/../C/com.apple.QuickLook.thumbnailcache/index.sqlite` (`files`, `thumbnails`) | Maps target filename, APFS inode (`fs_id`), and volume UUID directly to offsets in `thumbnails.data` | `P2_SanitizeSQLiteStores` |
| 19 | `quicklook_thumbnails_data` | QuickLook | `/var/folders/<xx>/<yy>/C/com.apple.QuickLook.thumbnailcache/thumbnails.data` | **High-severity vector**: raw rendered bitmap pixels of plaintext BIP-39 words generated on Finder preview/icon render! | `P3_PurgeOSIndexesAndCaches` |
| 20 | `spotlight_store_v2` | Spotlight (`mds`) | `/System/Volumes/Data/.Spotlight-V100/Store-V2/<UUID>/` | Compressed inverted full-text lexicon indexing every English BIP-39 word and file attribute (`kMDItem*`) | `P3_PurgeOSIndexesAndCaches` |
| 21 | `finder_ds_store` | Finder | `.DS_Store` in `~/Downloads`, parent, and target directories | Proprietary Buddy Allocator B-tree retaining deleted filenames, icon coordinates, and Finder comments | `P3_PurgeOSIndexesAndCaches` |
| 22 | `sharedfilelist_sfl3` | LaunchServices | `~/Library/Application Support/com.apple.sharedfilelist/*.sfl2`, `*.sfl3` | `NSKeyedArchiver` binary plists (`RecentDocuments.sfl3`, `ApplicationRecentDocuments/*.sfl3`) with inode bookmarks | `P3_PurgeOSIndexesAndCaches` |
| 23 | `biome_stream` | Biome (`biomed`) | `~/Library/Biome/streams/` (`SEGB` binary segments) | Append-only Biome event streams recording app launches, Finder selections, and contextual actions | `P3_PurgeOSIndexesAndCaches` |
| 24 | `cocoa_autosave` | DocumentRevisions | `~/Library/Autosave Information/`, `~/Library/Containers/*/Data/Library/Autosave Information/`, `/.DocumentRevisions-V100` | Unsaved Cocoa text buffers and APFS document version generations if opened in TextEdit/Preview | `P3_PurgeOSIndexesAndCaches` |
| 25 | `dynamic_lexicon` | TextInput / NLP | `~/Library/Spelling/`, `~/Library/LanguageModeling/`, `~/Library/KeyboardServices/` | Learned n-gram language models and spellcheck caches capturing typed non-dictionary keys/passphrases | `P3_PurgeOSIndexesAndCaches` |
| 26 | `shell_history_sessions` | Shell / REPL | `~/.zsh_history`, `~/.zsh_sessions/`, `~/.bash_history`, `~/.python_history`, `~/.lesshst`, `~/.viminfo` | Interactive CLI commands, file paths, editor search registers, and Terminal.app session state | `P3_PurgeOSIndexesAndCaches` |
| 27 | `trash_bins` | User / Volume Trash | `~/.Trash/`, `/System/Volumes/Data/.Trashes/<UID>/` | Files moved to Trash via Finder (`Cmd+Delete`) rather than unlinked | `P3_PurgeOSIndexesAndCaches` |
| 28 | `unified_logs_tracev3` | `logd` / Diagnostics | `/private/var/db/diagnostics/*.tracev3`, `/private/var/db/uuidtext/`, `DiagnosticReports/` | Compressed binary Unified Logs recording XPC calls, LaunchServices events, sandbox denials, and crash dumps | `P4_PurgeSystemLogsAndFSEvents` |
| 29 | `fseventsd_gzip` | FSEvents (`fseventsd`) | `/System/Volumes/Data/.fseventsd/0000000000*` (`1SLD` / `2SLD` / `3SLD` gzip streams) | Kernel-fed gzipped C-string path journals recording every file create, rename, modify, and unlink on the volume | `P4_PurgeSystemLogsAndFSEvents` |
| 30 | `apfs_local_snapshots` | APFS / Time Machine | `com.apple.TimeMachine.<date>.local` & OS update snapshots | Read-only filesystem snapshots pinning historical `omap` roots and CoW data extents against reclamation | `P5_DeleteAPFSSnapshots` |
| 31 | `apfs_cow_unallocated_extents` | APFS Space Manager | Unallocated physical blocks inside `/dev/diskXsY` APFS container | Orphaned CoW data extents from unlinked payloads, staging buffers, and pre-`VACUUM` SQLite pages | `P6_ReclaimSwapAndFreeSpace` |
| 32 | `apfs_superblock_checkpoint_ring` | APFS Container | `nx_superblock_t` checkpoint descriptor ring (`nx_xp_desc_blocks`) | Historical container superblock transactions (`xid`) allowing forensic parsers to mount recent deleted B-trees | `P6_ReclaimSwapAndFreeSpace` |
| 33 | `vm_swap_sleepimage` & `nand_wear_leveling_pages` | XNU VM & NVMe FTL | `/private/var/vm/swapfile*`, `/private/var/vm/sleepimage`, DRAM, and SSD over-provisioned NAND pages | Paged-out process memory, hibernation images, and FTL wear-leveled physical NAND ciphertext | `P6` (VM/LBA) + `P7` (VEK/SEP + Cold Off) |

---

## 5. FileVault & Secure Enclave Cryptographic Architecture (`P7`)

On Apple Silicon (M-series) and Intel T2 Macs with FileVault enabled, storage encryption is enforced in hardware by a dedicated AES engine inline with the NVMe DMA path and anchored in the **Secure Enclave Processor (SEP)**:

1. **Per-Extent / Per-File Keys**: APFS encrypts file extents using 128-bit XTS-AES (256 bits of key material per key).
2. **Volume Encryption Key (VEK)**: Wraps all per-file/per-extent keys inside a given APFS volume using RFC 3394 AES-256 Key Wrap.
3. **Wrapped VEK & Key Encryption Key (KEK)**: The VEK is never stored in plaintext on NAND. It is stored in the APFS Volume Keybag wrapped under a KEK derived from the combination of:
   - User passphrase or 28-character Personal/Institutional Recovery Key processed inside the SEP (hardware rate-limited and bound to the SEP **UID** fused in silicon at manufacture), **AND**
   - The **Secure Enclave Media Key** stored in hardware **Effaceable Storage**.
4. **Cryptographic Cut-Set Property (`proofs/smt/key_hierarchy_mincut.smt2`)**:
   - **Volume-Scoped Obliteration**: Running `diskutil apfs deleteVolume` on a dedicated encrypted APFS volume destroys that volume's keybag and VEK.
   - **Full-Host Hardware Obliteration (`Erase All Content and Settings` / DFU)**: Invoking `EraseAssistant` (EACAS) commands the Secure Enclave to cryptographically efface the **Media Key** in effaceable storage. Even if an adversary has already imaged every raw NAND die via physical chip-off *and* subsequently obtains the user's FileVault login password and Recovery Key, **the KEK/Media-Key unwrapping chain is permanently severed inside the SEP**. Every physical NAND page—including over-provisioned, wear-leveled, and bad-block spare sectors—becomes computationally unrecoverable ciphertext.
5. **Volatile DRAM Remanence Closure**: Immediately powering down (`shutdown -h now`) and removing external power extinguishes volatile unified memory (LPDDR4X/LPDDR5/LPDDR5X), preventing cold-boot or live DMA extraction of unwrapped keys or process buffers.

---

## 6. Explicit Out-of-Host Boundary Disclosures

A rigorous threat model must state its exact system boundary. No host-resident sanitization protocol—formal or physical—can retroactively erase information that crossed an external network or storage boundary *prior* to Phase `P0_QuiesceAndIsolate`.

### 6.1 Pre-`P0` Network Peer & Protocol Exposure
Before network isolation in `P0`:
- **Remote Endpoints & Peer-to-Peer Overlays**: Any network transfer daemon, peer overlay, directory/discovery service, or remote server contacted prior to `P0` network cutoff may have logged the host's external IP:port, session identifiers, content digests, or payload chunks.
- **Mandatory Cryptographic Operational Consequence**: Host obliteration (`P0..P7`) proves **non-recoverability from the macOS machine itself**. Whenever a cryptographic key or BIP-39 mnemonic phrase traversed an untrusted network channel prior to `P0`, **the secret itself must be assumed compromised at the network boundary**. All funds or capabilities controlled by the exposed secret MUST be rotated/swept immediately to a freshly generated keypair on an independent, air-gapped hardware device. (Elective remediation modules document protocol-specific WAN/overlay boundary assumptions in `elective_packs/<name>/README.md`.)

### 6.2 iCloud Drive (`CloudDocs` / `bird`) Synchronization
If macOS **iCloud Drive -> Desktop & Documents Folders** was enabled and the payload file was placed inside `~/Desktop`, `~/Documents`, or `~/Library/Mobile Documents/com~apple~CloudDocs/`, the `bird` daemon may have chunked and uploaded file segments and metadata records to Apple CloudKit servers before `P0` severed network connectivity. `scripts/preflight_check.zsh` explicitly audits `CloudDocs` linkage on user directories.

### 6.3 External Time Machine Volumes & Network Shares
`P5_DeleteAPFSSnapshots` destroys all **local** APFS snapshots inside the internal container. If an external USB/Thunderbolt Time Machine drive or SMB network backup target (`tmutil destinationinfo`) was mounted while the artifact resided on disk, that external medium constitutes an independent storage domain requiring separate cryptographic/physical destruction.

### 6.4 Upstream Network Infrastructure
Local routers, enterprise NAT gateways, DNS resolvers, and ISP NetFlow collectors outside the macOS host retain independent packet/flow metadata unaffected by endpoint sanitization.
