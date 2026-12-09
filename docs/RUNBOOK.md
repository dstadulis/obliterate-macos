# Operational Runbook: macOS Forensic Obliteration & Surgical Ablation

This runbook walks step by step through **ablating and permanently erasing consequential sensitive data on a macOS machine**—removing target files (such as credentials, confidential documents, regulated data spills, or source archives) alongside all residual traces across apps, databases, caches, logs, and disk blocks without damaging unrelated user data.

> [!NOTE]
> **Alpha Software & Tolerated Application Dysfunction (`v0.1.0-alpha.1`)**: Aggressive host-wide and client-level sweeps of shared logs, caches, preferences, saved window states, and runtime metadata carry an Alpha risk of leaving third-party desktop services and applications (such as **Keybase** or desktop transfer and sync clients) in a degraded state requiring re-authentication or reinstallation. This operational cost is explicitly tolerated compared against whole-volume `FileVault` cryptographic erasure (`EACAS` / `DFU`) or physical destruction of the workstation. Always run default `--dry-run` preview first and prefer targeted surgical mode when neighboring application state must remain operational.

### Pre-Execution OpSec Invariants

> [!CAUTION]
> **Mandatory OpSec Rules — Read Before Typing Any Command**
> 1. **NEVER pass sensitive content, secrets, or private filenames on command-line `argv`.** Every process invocation's `argv` vector is broadcast to XNU EndpointSecurity (`eslogger`), persisted by `logd` into `/private/var/db/diagnostics/*.tracev3`, visible in `ps aux`, and recorded in `~/.zsh_history`. Pass target paths or search tokens exclusively via file descriptors (`--target-path-fd`), interactive no-echo `stdin` (`--prompt-stdin`), or SHA-256 digests.
> 2. **Do NOT open, preview, press `Spacebar` (QuickLook), select in Finder Column View, or copy-paste the target file.** Finder previews trigger `QuickLookSatellite` to render document contents into persistent pixel bitmaps inside `/var/folders/.../com.apple.QuickLook.thumbnailcache/thumbnails.data`.
> 3. **Do NOT reboot or close the MacBook lid prior to completing `P0`–`P6`.** Sleeping writes volatile RAM into `/private/var/vm/sleepimage`, and an unquiesced reboot allows active applications and `cfprefsd` to flush in-memory state cleanly to disk.

---

## Phase-by-Phase Operational Checklist

```mermaid
flowchart LR
    Airgap["1. Airgap & Lock Shell"] --> Preflight["2. Preflight Check"]
    Preflight --> Verify["3. Verify Lean & Module Packs"]
    Verify --> DryRun["4. Dry-Run Inspection"]
    DryRun --> Execute["5. Execute P0..P6 (Tier 1)"]
    Execute --> Audit["6. Adversarial Forensic Audit"]
    Audit --> Crypto["7. Execute P7 VEK/SEP Wipe + Cold Off (Tier 2)"]
```

---

## Step 1: Immediate Shell Lockdown & Physical Network Airgap

Open a local `Terminal` window (avoid remote SSH sessions) and immediately disable shell history, session persistence, and core dumps in the active shell:

```zsh
unset HISTFILE
export HISTSIZE=0
export SAVEHIST=0
setopt HIST_IGNORE_ALL_DUPS HIST_IGNORE_SPACE
ulimit -c 0
```

Immediately sever all network interfaces **before** terminating or interacting with active transfer clients (preventing shutdown status beacons or final network flushes):

1. Unplug all Ethernet, Thunderbolt, and USB network adapters physically.
2. Disable Wi-Fi, AWDL, and Bluetooth radios:
   ```zsh
   networksetup -setairportpower en0 off
   sudo ifconfig awdl0 down 2>/dev/null || true
   ```
3. **Out-of-Host Cryptographic Remediation**: If the secret traversed an untrusted network peer overlay or remote server prior to network cutoff, assume the secret itself may have been observed externally. On a **separate, clean, air-gapped hardware wallet**, generate a new seed/keypair and sweep any funds controlled by the exposed key.

---

## Step 2: Non-Destructive Preflight Surface Inspection

Run `scripts/preflight_check.zsh` in read-only mode (optionally loading any applicable surgical ablation pack via `--ablation-pack elective_packs/<public|private>/<name>`) to inventory FileVault status, APFS snapshots, external backup exposure, iCloud `CloudDocs` sync linkage, hibernation settings, live daemons/open FDs, and artifact counts **without printing sensitive filenames to stdout**:

```zsh
# Core host read-only inspection
zsh scripts/preflight_check.zsh

# Host + surgical ablation pack read-only inspection
zsh scripts/preflight_check.zsh --ablation-pack elective_packs/public/vault_ipc_ablation

# Isolated sandbox directory inspection during testing
zsh scripts/preflight_check.zsh --sandbox-root /path/to/sandbox
```

Review the preflight output carefully:
- **FileVault Status (`fdesetup status` / `diskutil apfs list`)**: Confirm the APFS data volume is `FileVault: Yes (Unlocked)`. If FileVault was *disabled* when the payload hit the SSD, plaintext blocks reached physical NAND directly—making full hardware destruction mandatory against a Tier-2 chip-off lab adversary.
- **iCloud `CloudDocs` Check**: Verify whether `~/Desktop`, `~/Downloads`, or `~/Documents` was synced to `~/Library/Mobile Documents/com~apple~CloudDocs/`.
- **External Time Machine Destinations (`tmutil destinationinfo`)**: Identify any external backup drives that were mounted during the exposure window so they can be sanitized separately.
- **Active Processes & Open FDs**: Note whether client applications, `mds`, `mds_stores`, or `QuickLookSatellite` currently hold open file descriptors (`lsof`).

---

## Step 3: Select Build Profile (`EXCLUDE_P7=1` vs. Full) & Verify Packs

Before dry-run or execution, select whether `P7_CryptographicKeyDestruction` should even exist in the compiled control flow:

```zsh
# Option A (Host-Disk-Safe Build): Physically exclude P7 from compiled Lean binary & manifests (P0..P6 only)
make build-no-p7
make verify-no-p7

# Option B (Full Suite Verification): Verify P0..P7, Z3, LTL, Sandbox, vault_ipc_ablation & EXCLUDE_P7=1
make verify

# Verify any specific public or private surgical ablation pack
make verify-ablation PACK=elective_packs/public/vault_ipc_ablation
make verify-ablation PACK=elective_packs/private/<pack-name>
```

When `make lean` or `make verify` runs, Lake builds **both** `lean/.lake/build/bin/obliterate-lean` (full 8-phase `P0..P7`) **and** `lean/.lake/build/bin/obliterate-lean-no-p7` (7-phase `P0..P6` binary with `P7` physically absent from compiled control flow). In addition, `make build-no-p7` (`lake --dir lean -R -K excludeP7=true build`) compiles `obliterate-lean` itself as a `P7`-excluded binary (`"compile_time_exclude_p7": true`, verified strictly via `scripts/verify_lean_manifest.py --require-compiled-no-p7`). Passing `--exclude-p7` to `scripts/obliterate.zsh` works seamlessly whether `--verify-lean` points to `obliterate-lean`, `obliterate-lean-no-p7`, or is passed with no path (which auto-selects `obliterate-lean-no-p7` when present).

---

## Step 4: Safe Preview Inspection (`DRY-RUN` Is the Default)

`scripts/obliterate.zsh` is **safe-by-default**: even if you omit `--dry-run`, the script stays in `DRY-RUN` preview mode and modifies zero files or databases unless **both** `--execute` and `--confirm-host-obliterate OBLITERATE-LIVE-HOST` are explicitly passed.

> [!IMPORTANT]
> **Omitting `--dry-run` Still Previews Without Deleting Anything**
> - Running `zsh scripts/obliterate.zsh ...` without `--execute --confirm-host-obliterate OBLITERATE-LIVE-HOST` performs a read-only dry-run preview and prints `[DRY-RUN PREVIEW ONLY] No files or databases were modified` at completion.
> - **Flexible Path Input**: When entering `TARGET_PATH` via `read -rs` or `--prompt-stdin`, `~/...` home prefixes, surrounding `'...'` / `"..."` quotes, and Finder drag-and-drop backslash-escaped spaces (`\ `) are normalized automatically. If the primary file was already deleted beforehand, `[Phase 1]` reports `[INFO]` and still registers its filename token to ablate residual entries across SQLite stores, `.plist` files, logs, and caches.

Pass the target path via an unlogged file descriptor (`--target-path-fd`) or `--prompt-stdin`:

```zsh
# Read target path silently into an in-memory zsh variable (accepts ~/..., quoted, or Finder-escaped paths)
printf "Target path: " && read -rs TARGET_PATH && printf "\n"

# Preview planned actions (stays in DRY-RUN automatically until --execute + confirmation token are added)
zsh scripts/obliterate.zsh \
  --dry-run \
  --tier live-surgical \
  --exclude-p7 \
  --verify-lean lean/.lake/build/bin/obliterate-lean \
  --ablation-pack elective_packs/public/vault_ipc_ablation \
  --target-path-fd 3 3<<<"${TARGET_PATH}"
```

Verify that:
1. `--verify-lean` confirms 100% phase ID, topological order, and `depends_on` alignment between `scripts/obliterate.zsh` and `obliterate-lean`.
2. Every target path, surgical ablation hook (`ablation_p0_quiesce`, `ablation_p1_purge`, `ablation_p2_sqlite`), sub-file rewrite (`obliterate_ablate_bplist`, `obliterate_ablate_structured_log`, `obliterate_sanitize_sqlite_db`), cache store, snapshot set, and free-space reclamation step matches expectations.

---

## Step 5: Execute Tier-1 Surgical Obliteration (`P0`..`P6`)

To actually execute sanitization on the Mac while preserving the macOS installation and co-resident benign user/tenant records (defeating the **Tier 1 Unlocked APFS Container Adversary**), pass `--execute --confirm-host-obliterate OBLITERATE-LIVE-HOST` and prefix with `sudo`:

- **Why `sudo` Works Seamlessly on User Files (`SUDO_USER` & `uid:gid` Preservation)**: When invoked via `sudo`, `scripts/obliterate.zsh` and `scripts/preflight_check.zsh` automatically resolve the invoking user's real home directory (`~${SUDO_USER}` via `dscl`) and preserve original user `uid:gid` ownership and file permissions across rewritten SQLite databases, `.plist` files, and logs—sanitizing your `~/Library/...` stores alongside root-only phases (Spotlight `.Spotlight-V100` rebuild, Unified Logs `log erase --all`, `/System/Volumes/Data/.fseventsd`, local APFS snapshots, `/private/var/vm/sleepimage`, and container free space).
- **Container Free-Space Zero-Fill Duration (`--skip-freespace-erase`)**: By default under `sudo --execute`, Phase 6 runs `diskutil secureErase freespace 0 /System/Volumes/Data` to overwrite unallocated APFS Copy-on-Write extents (which can take 10–30 minutes on multi-terabyte SSDs). Pass `--skip-freespace-erase` if you need a fast surgical file/database/cache pass first.

```zsh
# Execute live surgical removal on this Mac (modifies files/databases; preserves host OS & FileVault keys)
sudo zsh scripts/obliterate.zsh \
  --execute \
  --confirm-host-obliterate OBLITERATE-LIVE-HOST \
  --tier live-surgical \
  --exclude-p7 \
  --verify-lean lean/.lake/build/bin/obliterate-lean \
  --ablation-pack elective_packs/public/vault_ipc_ablation \
  --target-path-fd 3 3<<<"${TARGET_PATH}"

# Immediately unset the in-memory shell variable once complete
unset TARGET_PATH
```

### What `P0`..`P6` Executes & Postconditions to Confirm

| Phase ID | Actions Performed | Verification Check |
| :--- | :--- | :--- |
| `P0_QuiesceAndIsolate` | Disables shell history & core dumps (`ulimit -c 0`); clears clipboard (`pbcopy < /dev/null`); isolates network; runs `module_p0_quiesce` & terminates `QuickLookSatellite`; verifies zero open target FDs (`lsof`); disables Spotlight indexing (`mdutil -a -i off`). | Zero open FDs on target paths; `mdutil -s /` shows indexing disabled. |
| `P1_PurgeClientArtifacts` | Unlinks primary payload, staging buffers, source descriptors, and runs `module_p1_purge` across client session backups, logs, configs, `cfprefsd` plist domains, caches, and `savedState`. | Client support, log, cache, and saved-state directories contain zero target artifacts. |
| `P2_SanitizeSQLiteStores` | Runs `module_p2_sqlite` and sanitizes `QuarantineEventsV2`, `knowledgeC.db`, QuickLook `index.sqlite`, and `sharedfilelist`: enforces `PRAGMA secure_delete = ON;`, deletes matching provenance rows, runs `PRAGMA wal_checkpoint(TRUNCATE);`, executes full `VACUUM;`, and unlinks residual `-wal` / `-shm` sidecars. | `PRAGMA freelist_count;` returns `0`; zero `-wal` files contain target byte patterns. |
| `P3_PurgeOSIndexesAndCaches` | Erases `.Spotlight-V100` (`mdutil -a -E`), resets QuickLook cache (`qlmanage -r cache`) & removes `thumbnails.data`, purges `.DS_Store`, `.sfl2`/`.sfl3`, `Biome` segments, Cocoa Autosave, dynamic keyboard/spellcheck caches, shell histories/sessions, and `~/.Trash` / `.Trashes`. | `thumbnails.data` and `.Spotlight-V100` rebuilt empty. |
| `P4_PurgeSystemLogsAndFSEvents` | Runs `log erase --all`, clears `DiagnosticReports`, and purges gzipped `/System/Volumes/Data/.fseventsd` event journals. | Prior `.tracev3` and `.fseventsd` gzip segments removed. |
| `P5_DeleteAPFSSnapshots` | Enumerates and deletes all local APFS snapshots (`tmutil deletelocalsnapshots /` & `diskutil apfs deleteSnapshot -wait`) and waits for the APFS snapshot reaper to unpin historical extents. | `tmutil listlocalsnapshots /` and `diskutil apfs listSnapshots /` return zero snapshots. |
| `P6_ReclaimSwapAndFreeSpace` | Disables hibernation & removes `/private/var/vm/sleepimage`, cycles ephemeral VM swap, zeros/reclaims unallocated APFS container extents (`diskutil secureErase freespace 0` / bounded zero-fill + `sync`), and rolls the `nx_superblock` checkpoint ring. | Unallocated container extents overwritten/reclaimed; `/private/var/vm/sleepimage` absent. |

---

## Step 6: Post-Erasure Adversarial Forensic Audit

Before declaring Tier-1 remediation complete—or prior to initiating Tier-2 cryptographic wipe—run the red-team forensic auditor (`auditor/forensic_audit.py`, passing `--module elective_packs/<name>` to load client-specific binary carvers) to scan raw files, raw SQLite 4 KiB B-tree pages (including unallocated freelist pages and cell slack), `-wal`/`-shm` frames, gzipped `.fseventsd` v2/v3 logs, binary/XML `.plist` files, QuickLook `thumbnails.data`, and `.DS_Store` structures.

Supply search indicators via **SHA-256 digests or `stdin`**—never on CLI `argv`:

```zsh
# Pass sensitive search token(s) via stdin without echoing to terminal or shell history
python3 auditor/forensic_audit.py --scan-root /path/to/target --stdin
```

- **Expected Result**: `PASS` with `0` forensic findings across all core and elective binary carvers.
- If `FAIL` is reported, inspect the exact artifact vector classification and byte offset emitted by `forensic_audit.py`, remediate the vector, and re-run `P5` -> `P6` -> `Audit`.

---

## Step 7: Execute Tier-2 Cryptographic Obliteration (`P7_CryptographicKeyDestruction`)

> [!CAUTION]
> **Whole-Disk Destruction Blast Radius (`P7_CryptographicKeyDestruction`)**
> - **Does `P7` destroy the entire hard disk of the machine? YES when executed against the boot/Data volume (`/System/Volumes/Data`).**
>   - **Option B (Erase All Content and Settings / EACAS)** effaces the Secure Enclave Media Key wrapping the **entire `Macintosh HD - Data` volume**, permanently rendering **100% of user files, applications, accounts, and settings on the machine cryptographically unrecoverable**.
>   - **Option C (DFU IPSW Restore)** wipes and repartitions the **entire internal NVMe SSD**.
>   - **Option A (`diskutil apfs deleteVolume`)** avoids wiping `Macintosh HD - Data` **ONLY** if the secret was strictly confined *from creation* inside a separate, secondary encrypted APFS volume.
> - **Do NOT execute Step 7 if you intend to preserve the host macOS installation.** Instead, compile with `make build-no-p7` (`EXCLUDE_P7=1`) and stop after Step 6 (`live-surgical`, `P0..P6`).

Against a **Tier 2 Physical NAND Chip-Off + Apple/FBI Lab Adversary**, host LBA writes (`P6`) cannot deterministically overwrite historical ciphertext sitting inside NVMe over-provisioned wear-leveling flash blocks. As proved in `verifiedCryptoPlan_nand_unrecoverable` (`lean/Obliterate/Soundness.lean`) and `proofs/smt/key_hierarchy_mincut.smt2`, total physical non-recoverability requires destroying the **APFS Volume Encryption Key (VEK)** or **Secure Enclave Media Key**, followed by **cold power-off**.

Run `--tier crypto-obliterate` to execute `P0..P6` and emit/trigger the verified `P7` cryptographic key-destruction sequence:

```zsh
zsh scripts/obliterate.zsh \
  --dry-run \
  --tier crypto-obliterate \
  --verify-lean lean/.lake/build/bin/obliterate-lean
```

Choose the `P7` hardware mechanism matching your deployment scope:

### Option A: Dedicated Encrypted APFS Volume Obliteration (Volume-Scoped VEK Wipe)
If the transfer client and payload were confined strictly to a dedicated FileVault/APFS encrypted volume (`/dev/diskXsY`) separate from the macOS Data volume:
```zsh
diskutil apfs deleteVolume /dev/diskXsY
```
`deleteVolume` destroys the volume's keybag and wrapped VEK inside the APFS container, rendering all extents belonging to that volume permanently undecipherable. *(Note: System-wide logs/caches on `/System/Volumes/Data` still rely on `P0..P6` unless Option B or C is used.)*

### Option B: Apple Silicon / T2 Erase All Content and Settings (Hardware SEP Media Key Effacement — Recommended)
On any Apple Silicon Mac (M1/M2/M3/M4) or Intel Mac with Apple T2 Security Chip running macOS Monterey (12.0) or later:
1. Open **System Settings -> General -> Transfer or Reset -> Erase All Content and Settings...** (or launch `/System/Library/CoreServices/Erase Assistant.app`).
2. Authenticate with local administrator credentials to invoke hardware obliteration.
3. The **Secure Enclave Processor (SEP)** cryptographically effaces the **Media Key** in hardware effaceable storage, instantaneously severing the KEK -> VEK unwrapping chain for **100% of physical NAND blocks** (including FTL over-provisioning, wear-leveling, swap, and bad-block pools).
4. Once the machine resets to the activation/language screen, immediately perform **Cold Power-Off** (hold Touch ID / Power button for 10 seconds until completely powered off).

### Option C: Apple Configurator 2 DFU Full Restore (Maximum Laboratory Assurance)
For maximum assurance where even OS-level `EraseAssistant` software is distrusted:
1. Boot the target Mac into **Device Firmware Upgrade (DFU)** mode and connect via USB-C to a clean secondary Mac running **Apple Configurator 2**.
2. Execute **Actions -> Restore** (full IPSW restore, *not* Revive).
3. DFU Restore re-flashes System Firmware and SEP firmware, effaces all Secure Enclave media keys, and formats a fresh APFS container.

### Mandatory Final Step: Cold Power-Off & Volatile DRAM Decay
Immediately after cryptographic key destruction:
```zsh
sudo shutdown -h now
```
1. Disconnect all MagSafe / USB-C power cables and Thunderbolt peripherals.
2. Leave the machine completely powered off for **at least 5 minutes** at ambient temperature so unified LPDDR DRAM capacitors discharge completely, eliminating any volatile key material or memory page remanence.
