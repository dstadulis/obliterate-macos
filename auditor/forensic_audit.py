#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Storage Remanence & Metadata Compliance Auditor for macOS (APFS / SQLite / Caches).

Scans a target root directory or mounted image for residual byte patterns, SHA-256 digests,
raw SQLite B-tree/freelist/WAL frames, compressed .fseventsd streams, binary/XML plists,
QuickLook caches, .DS_Store records, simulated APFS snapshot/CoW pools, keybag-gated
NAND extents, and optional Elective Remediation Module carvers (--module <pack_dir>).

OpSec invariant: Never accepts plaintext secrets or filenames on command-line argv.
"""

from __future__ import annotations

import argparse
import getpass
import gzip
import hashlib
import importlib.util
import json
import os
import plistlib
import struct
import sys
import zlib
from pathlib import Path
from typing import Any

FORBIDDEN_ARGV_FLAGS = {
    "--secret",
    "--seed",
    "--mnemonic",
    "--phrase",
    "--plaintext",
    "--keyword",
    "--filename",
    "--pattern",
}


def xor_keystream(data: bytes, key: bytes, nonce: bytes) -> bytes:
    """Deterministic SHA-256 counter-mode stream transform for simulated VEK NAND pages."""
    out = bytearray(len(data))
    block_idx = 0
    offset = 0
    while offset < len(data):
        counter = struct.pack(">Q", block_idx)
        digest = hashlib.sha256(key + nonce + counter).digest()
        chunk = min(32, len(data) - offset)
        for i in range(chunk):
            out[offset + i] = data[offset + i] ^ digest[i]
        offset += chunk
        block_idx += 1
    return bytes(out)


def decompress_gzip_members(raw: bytes) -> bytes:
    """Decompress single or concatenated multi-member gzip streams in memory."""
    try:
        return gzip.decompress(raw)
    except Exception:  # noqa: BLE001
        out = bytearray()
        pos = 0
        while pos < len(raw):
            idx = raw.find(b"\x1f\x8b\x08", pos)
            if idx == -1:
                break
            decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            try:
                out.extend(decomp.decompress(raw[idx:]))
                consumed = len(raw[idx:]) - len(decomp.unused_data)
                pos = idx + max(consumed, 1)
            except zlib.error:
                pos = idx + 3
        return bytes(out)


def parse_fsevents_records(stream: bytes) -> list[tuple[int, str]]:
    """Parse Apple FSEvents v2 (2SLD) and v3 (3SLD) cstring path entries with offsets."""
    records: list[tuple[int, str]] = []
    pos = 0
    n = len(stream)
    while pos + 12 <= n:
        magic = stream[pos : pos + 4]
        if magic not in (b"2SLD", b"3SLD"):
            next_2 = stream.find(b"2SLD", pos + 1)
            next_3 = stream.find(b"3SLD", pos + 1)
            candidates = [c for c in (next_2, next_3) if c != -1]
            if not candidates:
                break
            pos = min(candidates)
            continue

        version = 2 if magic == b"2SLD" else 3
        _unknown, page_size = struct.unpack("<II", stream[pos + 4 : pos + 12])
        end_page = min(n, pos + max(page_size, 12))
        cur = pos + 12
        meta_len = 12 if version == 2 else 20
        while cur < end_page:
            nul = stream.find(b"\x00", cur, end_page)
            if nul == -1:
                break
            raw_path = stream[cur:nul]
            if raw_path:
                records.append((cur, raw_path.decode("utf-8", errors="replace")))
            cur = nul + 1 + meta_len
        pos = max(end_page, pos + 12)
    return records


def collect_plist_strings(obj: Any, depth: int = 0) -> list[str]:
    if depth > 12:
        return []
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, bytes):
        if obj.startswith((b"bplist00", b"<?xml")):
            try:
                nested = plistlib.loads(obj)
                out.extend(collect_plist_strings(nested, depth + 1))
            except Exception:  # noqa: BLE001
                pass
        out.append(obj.decode("utf-8", errors="ignore"))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            out.append(str(k))
            out.extend(collect_plist_strings(v, depth + 1))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            out.extend(collect_plist_strings(item, depth + 1))
    return out


def build_encoded_needles(indicators: dict[str, Any]) -> tuple[list[tuple[bytes, str]], set[str]]:
    """Return encoded byte needles (UTF-8, UTF-16LE, UTF-16BE) and lowercase SHA-256 digests."""
    needles: list[tuple[bytes, str]] = []
    seen: set[bytes] = set()

    def add_variants(text: str, category: str) -> None:
        clean = text.strip()
        if len(clean) < 3:
            return
        for enc_name, enc in (("utf8", "utf-8"), ("utf16le", "utf-16-le"), ("utf16be", "utf-16-be")):
            raw_pat = clean.lower().encode(enc)
            if raw_pat not in seen:
                seen.add(raw_pat)
                needles.append((raw_pat, f"{category}:{enc_name}:{len(clean)}ch"))

    for sec in indicators.get("secrets", []):
        if isinstance(sec, str) and sec.strip():
            add_variants(sec, "secret_payload")
            words = sec.strip().split()
            if len(words) >= 4:
                add_variants(" ".join(words[:4]), "secret_prefix")
                add_variants(" ".join(words[-4:]), "secret_suffix")

    for tok in indicators.get("tokens", []):
        if isinstance(tok, str):
            add_variants(tok, "search_token")

    for fname in indicators.get("filenames", []):
        if isinstance(fname, str):
            add_variants(fname, "target_filename")

    sha_set: set[str] = set()
    for d in indicators.get("sha256_digests", []):
        if isinstance(d, str) and len(d.strip()) == 64:
            dl = d.strip().lower()
            sha_set.add(dl)
            asc = dl.encode("ascii")
            if asc not in seen:
                seen.add(asc)
                needles.append((asc, f"sha256_ascii:{dl[:12]}"))

    for d in indicators.get("content_digests", []):
        if isinstance(d, str) and len(d.strip()) in (40, 64):
            dl = d.strip().lower()
            if len(dl) == 64:
                sha_set.add(dl)
            asc = dl.encode("ascii")
            if asc not in seen:
                seen.add(asc)
                needles.append((asc, f"digest_ascii:{dl[:12]}"))
            try:
                raw_bin = bytes.fromhex(dl)
                if raw_bin not in seen:
                    seen.add(raw_bin)
                    needles.append((raw_bin, f"digest_raw:{dl[:12]}"))
            except ValueError:
                pass

    # Compute SHA-256 of any provided secret strings so exact-line/chunk digest checks match too
    for sec in indicators.get("secrets", []):
        if isinstance(sec, str) and sec.strip():
            sha_set.add(hashlib.sha256(sec.encode("utf-8")).hexdigest().lower())
            sha_set.add(hashlib.sha256(sec.strip().encode("utf-8")).hexdigest().lower())

    return needles, sha_set


def find_needle_in_buffer(
    buf: bytes,
    needles: list[tuple[bytes, str]],
    sha_set: set[str],
) -> tuple[int, str] | None:
    if not buf:
        return None
    if sha_set:
        full_sha = hashlib.sha256(buf).hexdigest().lower()
        if full_sha in sha_set:
            return 0, f"sha256_exact:{full_sha[:12]}"
        for line in buf.splitlines():
            stripped = line.strip()
            if stripped:
                lsha = hashlib.sha256(stripped).hexdigest().lower()
                if lsha in sha_set:
                    off = buf.find(stripped)
                    return max(off, 0), f"sha256_line:{lsha[:12]}"

    lower_buf = buf.lower()
    # Check UTF-8 / ASCII / raw binary needles on lower_buf, and UTF-16 needles on both raw and lower
    for pat, label in needles:
        pos = lower_buf.find(pat)
        if pos != -1:
            return pos, label
        if ":utf16" in label:
            # Decode UTF-16BE / UTF-16LE case-insensitively when misaligned with byte-level .lower()
            enc = "utf-16-be" if "utf16be" in label else "utf-16-le"
            try:
                target_str = pat.decode(enc)
                for shift in (0, 1):
                    sub = buf[shift:]
                    usable = sub[: len(sub) - (len(sub) % 2)]
                    decoded_lower = usable.decode(enc, errors="ignore").lower()
                    cpos = decoded_lower.find(target_str)
                    if cpos != -1:
                        return shift + cpos * 2, label
            except Exception:  # noqa: BLE001
                pass
    return None


def scan_sqlite_raw_binary(
    fpath: Path,
    raw: bytes,
    needles: list[tuple[bytes, str]],
    sha_set: set[str],
) -> list[tuple[str, int, str, str]]:
    """Inspect raw SQLite 3 pages: freelist trunk/leaf pages, intra-page slack, B-tree/overflow."""
    hits: list[tuple[str, int, str, str]] = []
    if len(raw) < 100 or raw[:16] != b"SQLite format 3\x00":
        return hits

    page_size = struct.unpack(">H", raw[16:18])[0]
    if page_size == 1:
        page_size = 65536
    if page_size < 512:
        page_size = 4096

    first_trunk_page, total_freelist_pages = struct.unpack(">II", raw[32:40])
    total_pages = len(raw) // page_size

    # 1. Walk the SQLite freelist trunk -> leaf chain directly from binary page frames
    freelist_pages: set[int] = set()
    trunk = first_trunk_page
    visited_trunks: set[int] = set()
    while trunk != 0 and trunk <= total_pages and trunk not in visited_trunks:
        visited_trunks.add(trunk)
        freelist_pages.add(trunk)
        p_off = (trunk - 1) * page_size
        page = raw[p_off : p_off + page_size]
        if len(page) < 8:
            break
        next_trunk, leaf_count = struct.unpack(">II", page[:8])
        max_leaves = min(leaf_count, (len(page) - 8) // 4)
        for i in range(max_leaves):
            leaf_pg = struct.unpack(">I", page[8 + i * 4 : 12 + i * 4])[0]
            if 1 <= leaf_pg <= total_pages:
                freelist_pages.add(leaf_pg)
        trunk = next_trunk

    # Scan every page and classify exact SQLite binary region
    for pg_num in range(1, total_pages + 1):
        p_off = (pg_num - 1) * page_size
        page = raw[p_off : p_off + page_size]

        if pg_num in freelist_pages:
            m = find_needle_in_buffer(page, needles, sha_set)
            if m is not None:
                hits.append(
                    (
                        "sqlite_freelist_page",
                        p_off + m[0],
                        m[1],
                        f"SQLite unallocated freelist page #{pg_num} (declared_free={total_freelist_pages})",
                    )
                )
            continue

        hdr_off = 100 if pg_num == 1 else 0
        if hdr_off + 8 <= len(page):
            pg_type = page[hdr_off]
            # B-tree page types: 0x02, 0x05 (interior, 12B hdr), 0x0a, 0x0d (leaf, 8B hdr)
            if pg_type in (0x02, 0x05, 0x0A, 0x0D):
                bhdr_len = 12 if pg_type in (0x02, 0x05) else 8
                if hdr_off + bhdr_len <= len(page):
                    first_freeblock = struct.unpack(">H", page[hdr_off + 1 : hdr_off + 3])[0]
                    cell_count = struct.unpack(">H", page[hdr_off + 3 : hdr_off + 5])[0]
                    cell_content_off = struct.unpack(">H", page[hdr_off + 5 : hdr_off + 7])[0]
                    if cell_content_off == 0:
                        cell_content_off = 65536

                    ptr_array_end = hdr_off + bhdr_len + (cell_count * 2)
                    # Inspect unallocated gap between cell pointer array and cell content area
                    if ptr_array_end < cell_content_off <= len(page):
                        unalloc_gap = page[ptr_array_end:cell_content_off]
                        m_gap = find_needle_in_buffer(unalloc_gap, needles, sha_set)
                        if m_gap is not None:
                            hits.append(
                                (
                                    "sqlite_intra_page_unallocated",
                                    p_off + ptr_array_end + m_gap[0],
                                    m_gap[1],
                                    f"SQLite B-tree page #{pg_num} unallocated slack ({ptr_array_end}..{cell_content_off})",
                                )
                            )
                            continue

                    # Walk intra-page fragmented freeblock linked list (deleted rows with secure_delete=OFF!)
                    fb = first_freeblock
                    seen_fb: set[int] = set()
                    found_fb = False
                    while fb != 0 and fb + 4 <= len(page) and fb not in seen_fb:
                        seen_fb.add(fb)
                        next_fb, fb_size = struct.unpack(">HH", page[fb : fb + 4])
                        fb_slice = page[fb : min(len(page), fb + max(fb_size, 4))]
                        m_fb = find_needle_in_buffer(fb_slice, needles, sha_set)
                        if m_fb is not None:
                            hits.append(
                                (
                                    "sqlite_freeblock_deleted_cell",
                                    p_off + fb + m_fb[0],
                                    m_fb[1],
                                    f"SQLite B-tree page #{pg_num} deleted freeblock at intra-page offset {fb} ({fb_size}B)",
                                )
                            )
                            found_fb = True
                            break
                        fb = next_fb
                    if found_fb:
                        continue

        # Fallback: active B-tree cell or payload overflow page
        m_any = find_needle_in_buffer(page, needles, sha_set)
        if m_any is not None:
            pg_kind = "sqlite_active_or_overflow_page"
            if "quicklook" in str(fpath).lower() and fpath.name == "index.sqlite":
                pg_kind = "quicklook_index_sqlite"
            hits.append(
                (
                    pg_kind,
                    p_off + m_any[0],
                    m_any[1],
                    f"SQLite raw page #{pg_num} ({fpath.name})",
                )
            )
    return hits


def scan_sqlite_wal_binary(
    fpath: Path,
    raw: bytes,
    needles: list[tuple[bytes, str]],
    sha_set: set[str],
) -> list[tuple[str, int, str, str]]:
    """Parse SQLite Write-Ahead Log (-wal) 32B header + 24B frame headers + page frames."""
    hits: list[tuple[str, int, str, str]] = []
    if len(raw) >= 32:
        magic = struct.unpack(">I", raw[:4])[0]
        page_size = struct.unpack(">I", raw[8:12])[0]
        if magic in (0x377F0682, 0x377F0683) and 512 <= page_size <= 65536:
            pos = 32
            frame_idx = 0
            while pos + 24 + page_size <= len(raw):
                db_page_no = struct.unpack(">I", raw[pos : pos + 4])[0]
                frame_payload = raw[pos + 24 : pos + 24 + page_size]
                m = find_needle_in_buffer(frame_payload, needles, sha_set)
                if m is not None:
                    hits.append(
                        (
                            "sqlite_wal_frame",
                            pos + 24 + m[0],
                            m[1],
                            f"SQLite WAL frame #{frame_idx} (target db page #{db_page_no}) in {fpath.name}",
                        )
                    )
                pos += 24 + page_size
                frame_idx += 1
            if hits:
                return hits

    m_raw = find_needle_in_buffer(raw, needles, sha_set)
    if m_raw is not None:
        hits.append(
            (
                "sqlite_wal_or_shm_sidecar",
                m_raw[0],
                m_raw[1],
                f"SQLite sidecar journal/WAL/SHM file ({fpath.name})",
            )
        )
    return hits


def load_indicators_from_stream(text: str, dest: dict[str, list[str]]) -> None:
    stripped = text.strip()
    if not stripped:
        return
    if stripped.startswith("{"):
        data = json.loads(stripped)
        if isinstance(data, dict):
            for src_key, dst_key in (
                ("secrets", "secrets"),
                ("tokens", "tokens"),
                ("filenames", "filenames"),
                ("sha256", "sha256_digests"),
                ("sha256_digests", "sha256_digests"),
                ("content_digests", "content_digests"),
                ("digests", "content_digests"),
            ):
                vals = data.get(src_key)
                if isinstance(vals, list):
                    for v in vals:
                        if isinstance(v, str) and v.strip():
                            dest[dst_key].append(v.strip())
            # Pass through any additional module-defined keys cleanly
            for k, v in data.items():
                if k not in dest and isinstance(v, list):
                    dest[k] = [str(x) for x in v if str(x).strip()]
            return

    for line in stripped.splitlines():
        item = line.strip()
        if item:
            dest["secrets"].append(item)
            dest["tokens"].append(item)


def run_core_audit(
    root: Path,
    indicators: dict[str, Any],
    module_dirs: list[Path],
    include_physical_nand: bool = True,
) -> list[dict[str, Any]]:
    root = root.resolve()
    needles, sha_set = build_encoded_needles(indicators)
    findings: list[dict[str, Any]] = []
    seen_records: set[tuple[str, str, int]] = set()

    def add_finding(vector: str, path: Path, offset: int, indicator: str, detail: str) -> None:
        try:
            rel = str(path.relative_to(root))
        except ValueError:
            rel = str(path)
        rec_key = (vector, rel, int(offset))
        if rec_key in seen_records:
            return
        seen_records.add(rec_key)
        findings.append(
            {
                "vector": vector,
                "path": rel,
                "offset": max(int(offset), 0),
                "indicator": indicator,
                "detail": detail,
            }
        )

    if not root.exists():
        return findings

    # Check simulated FileVault VEK / SEP Media Key availability for physical NAND pool inspection
    vek_bytes: bytes | None = None
    vek_file = root / ".apfs_keybag" / "vek.key"
    sep_file = root / ".sep_effaceable_storage" / "media_key.bin"
    if vek_file.is_file():
        raw_vek = vek_file.read_bytes()
        if raw_vek and any(b != 0 for b in raw_vek):
            if sep_file.exists():
                raw_sep = sep_file.read_bytes()
                if raw_sep and any(b != 0 for b in raw_sep):
                    vek_bytes = hashlib.sha256(raw_vek + raw_sep).digest()
            else:
                vek_bytes = hashlib.sha256(raw_vek).digest()

    for fpath in sorted(root.rglob("*")):
        if not fpath.is_file() or fpath.is_symlink():
            continue

        rel_parts = [p.lower() for p in fpath.relative_to(root).parts]
        name_lower = fpath.name.lower()

        # Skip keybag key material files from direct text matching
        if ".apfs_keybag" in rel_parts or ".sep_effaceable_storage" in rel_parts:
            continue

        try:
            raw = fpath.read_bytes()
        except OSError:
            continue

        # 1. Physical SSD wear-leveled / over-provisioned NAND pool (gated by VEK/SEP key hierarchy)
        if ".nand_wear_level_pool" in rel_parts:
            if not include_physical_nand:
                continue
            # Check raw unencrypted NAND remanence first (e.g., if FileVault was off!)
            m_plain = find_needle_in_buffer(raw, needles, sha_set)
            if m_plain is not None:
                add_finding(
                    "physical_nand_unencrypted_extent",
                    fpath,
                    m_plain[0],
                    m_plain[1],
                    "Cleartext secret recovered from physical NAND page",
                )
            elif vek_bytes is not None and len(raw) > 16 and raw[:4] == b"NAND":
                nonce = raw[4:16]
                ciphertext = raw[16:]
                decrypted = xor_keystream(ciphertext, vek_bytes, nonce)
                m_dec = find_needle_in_buffer(decrypted, needles, sha_set)
                if m_dec is not None:
                    add_finding(
                        "physical_nand_wear_leveled_extent",
                        fpath,
                        16 + m_dec[0],
                        m_dec[1],
                        "Historical ciphertext on over-provisioned NAND decrypted via intact VEK/SEP key",
                    )
            continue

        # 2. Simulated APFS Local Snapshots
        if ".apfs_snapshots" in rel_parts:
            m_snap = find_needle_in_buffer(raw, needles, sha_set)
            if m_snap is not None:
                add_finding(
                    "apfs_snapshot",
                    fpath,
                    m_snap[0],
                    m_snap[1],
                    f"Pinned APFS local snapshot file ({fpath.name})",
                )
            continue

        # 3. Simulated APFS Copy-on-Write unallocated container block extents & checkpoint ring
        if ".apfs_cow_unallocated_pool" in rel_parts or ".apfs_checkpoint_ring" in rel_parts:
            vec = (
                "apfs_superblock_checkpoint"
                if ".apfs_checkpoint_ring" in rel_parts
                else "apfs_cow_unallocated_extent"
            )
            m_cow = find_needle_in_buffer(raw, needles, sha_set)
            if m_cow is not None:
                add_finding(
                    vec,
                    fpath,
                    m_cow[0],
                    m_cow[1],
                    f"Unreclaimed APFS Copy-on-Write block extent ({fpath.name})",
                )
            continue

        # 4. Gzipped .fseventsd binary v2/v3 event logs
        if ".fseventsd" in rel_parts:
            stream = decompress_gzip_members(raw) if raw[:2] == b"\x1f\x8b" else raw
            matched_fsevent = False
            for rec_off, rec_path in parse_fsevents_records(stream):
                m_rec = find_needle_in_buffer(rec_path.encode("utf-8"), needles, sha_set)
                if m_rec is not None:
                    add_finding(
                        "fseventsd_gzip_record",
                        fpath,
                        rec_off + m_rec[0],
                        m_rec[1],
                        f"Decompressed .fseventsd binary path record ({len(stream)}B stream)",
                    )
                    matched_fsevent = True
                    break
            if not matched_fsevent:
                m_stream = find_needle_in_buffer(stream, needles, sha_set)
                if m_stream is not None:
                    add_finding(
                        "fseventsd_gzip_record",
                        fpath,
                        m_stream[0],
                        m_stream[1],
                        f"Decompressed .fseventsd event stream ({len(stream)}B)",
                    )
            continue

        # 5. SQLite WAL / SHM / Journal sidecar files
        if name_lower.endswith(("-wal", "-shm", "-journal")):
            for vec, off, ind, det in scan_sqlite_wal_binary(fpath, raw, needles, sha_set):
                add_finding(vec, fpath, off, ind, det)
            continue

        # 6. Raw SQLite 3 database files (pages, freelist, intra-page slack, overflow)
        if raw[:16] == b"SQLite format 3\x00":
            for vec, off, ind, det in scan_sqlite_raw_binary(fpath, raw, needles, sha_set):
                add_finding(vec, fpath, off, ind, det)
            continue

        # 7. QuickLook thumbnails.data cache
        if name_lower == "thumbnails.data" or "quicklook.thumbnailcache" in "/".join(rel_parts):
            m_ql = find_needle_in_buffer(raw, needles, sha_set)
            if m_ql is not None:
                add_finding(
                    "quicklook_thumbnails_data",
                    fpath,
                    m_ql[0],
                    m_ql[1],
                    f"QuickLook rendered bitmap/text buffer in {fpath.name}",
                )
            continue

        # 8. Finder .DS_Store binary Buddy Allocator (Bud1 + UTF-16BE entries)
        if name_lower == ".ds_store":
            m_ds = find_needle_in_buffer(raw, needles, sha_set)
            if m_ds is not None:
                add_finding(
                    "finder_ds_store",
                    fpath,
                    m_ds[0],
                    m_ds[1],
                    "Finder .DS_Store B-tree metadata record",
                )
            continue

        # 9. Binary (bplist00) and XML .plist files (including .sfl2 / .sfl3 NSKeyedArchiver plists)
        if name_lower.endswith((".plist", ".sfl2", ".sfl3")) or raw[:8] == b"bplist00":
            vec = "sharedfilelist_sfl" if name_lower.endswith((".sfl2", ".sfl3")) else "macos_plist"
            matched_pl = False
            try:
                pl_obj = plistlib.loads(raw)
                extracted = "\n".join(collect_plist_strings(pl_obj)).encode("utf-8")
                m_pl = find_needle_in_buffer(extracted, needles, sha_set)
                if m_pl is not None:
                    raw_hit = find_needle_in_buffer(raw, needles, sha_set)
                    byte_off = raw_hit[0] if raw_hit else m_pl[0]
                    add_finding(
                        vec,
                        fpath,
                        byte_off,
                        m_pl[1],
                        f"Decoded binary/XML property list ({fpath.name})",
                    )
                    matched_pl = True
            except Exception:  # noqa: BLE001
                pass
            if not matched_pl:
                m_raw_pl = find_needle_in_buffer(raw, needles, sha_set)
                if m_raw_pl is not None:
                    add_finding(vec, fpath, m_raw_pl[0], m_raw_pl[1], f"Raw plist bytes ({fpath.name})")
            continue

        # 10. All remaining regular & hidden files (including gzipped .gz logs, histories, swap, Biome)
        scan_buf = decompress_gzip_members(raw) if raw[:2] == b"\x1f\x8b" else raw
        m_gen = find_needle_in_buffer(scan_buf, needles, sha_set) or (
            find_needle_in_buffer(raw, needles, sha_set) if scan_buf is not raw else None
        )
        if m_gen is not None:
            if name_lower in (".zsh_history", ".bash_history") or ".zsh_sessions" in rel_parts:
                vec = "shell_history"
            elif "diagnostics" in rel_parts or "diagnosticreports" in rel_parts or "logs" in rel_parts:
                vec = "system_or_app_log"
            elif "vm" in rel_parts and ("sleepimage" in name_lower or "swapfile" in name_lower):
                vec = "vm_swap_or_sleepimage"
            elif "biome" in rel_parts:
                vec = "biome_stream"
            elif "autosave information" in "/".join(rel_parts):
                vec = "cocoa_autosave"
            elif "spelling" in rel_parts:
                vec = "dynamic_lexicon"
            elif ".trash" in rel_parts or ".trashes" in rel_parts:
                vec = "trash_bin"
            elif ".spotlight-v100" in rel_parts:
                vec = "spotlight_store"
            else:
                vec = "filesystem_file"
            add_finding(
                vec,
                fpath,
                m_gen[0],
                m_gen[1],
                f"Residual pattern in file {fpath.name} ({len(raw)}B)",
            )

    # 11. Invoke any Elective Remediation Module carver plugins (--module <pack_dir>)
    for mod_dir in module_dirs:
        plugin_path = mod_dir / "audit_plugin.py"
        if not plugin_path.is_file():
            continue
        spec = importlib.util.spec_from_file_location(
            f"elective_audit_{mod_dir.name}", str(plugin_path)
        )
        if spec is None or spec.loader is None:
            continue
        module_obj = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module_obj)
        scan_fn = getattr(module_obj, "audit_scan", None) or getattr(module_obj, "scan", None)
        if callable(scan_fn):
            mod_findings = scan_fn(root, indicators) or []
            for mf in mod_findings:
                if isinstance(mf, dict):
                    p_val = Path(str(mf.get("path", "")))
                    add_finding(
                        str(mf.get("vector", f"module_{mod_dir.name}")),
                        p_val,
                        int(mf.get("offset", 0)),
                        str(mf.get("indicator", "module_indicator")),
                        str(mf.get("detail", "Elective module finding")),
                    )

    return findings


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    for token in raw_argv:
        flag_head = token.split("=", 1)[0]
        if flag_head in FORBIDDEN_ARGV_FLAGS:
            print(
                f"[OPSEC-ERROR] Forbidden CLI flag '{flag_head}': never pass plaintext secrets "
                "or sensitive filenames on argv (captured by ps/eslogger/Unified Logs). "
                "Use --stdin, --indicators-fd, or --sha256.",
                file=sys.stderr,
            )
            return 64

    parser = argparse.ArgumentParser(
        description=(
            "macOS multi-layer storage & metadata remanence carver across APFS CoW extents, "
            "raw SQLite B-tree/freelist/WAL frames, binary plists, .fseventsd, and QuickLook caches."
        )
    )
    parser.add_argument(
        "positional_root",
        nargs="?",
        help="Target directory or mounted volume root to inspect.",
    )
    parser.add_argument(
        "--root",
        "--scan-root",
        dest="scan_root",
        help="Target directory or mounted volume root to inspect.",
    )
    parser.add_argument(
        "--stdin",
        "--indicators-stdin",
        dest="use_stdin",
        action="store_true",
        help="Read search indicators (JSON or newline-delimited) from stdin.",
    )
    parser.add_argument(
        "--indicators-fd",
        type=int,
        help="Read search indicators (JSON or newline-delimited) from an open file descriptor.",
    )
    parser.add_argument(
        "--sha256",
        action="append",
        default=[],
        dest="sha256_list",
        help="64-character hex SHA-256 digest to match (repeatable).",
    )
    parser.add_argument(
        "--artifact-digest",
        action="append",
        default=[],
        dest="artifact_digests",
        help="40- or 64-character hex content/metadata digest to match (repeatable).",
    )
    parser.add_argument(
        "--ablation-pack",
        "--module",
        action="append",
        default=[],
        dest="modules",
        help="Load a surgical ablation / elective module pack directory (repeatable).",
    )
    parser.add_argument(
        "--container-only",
        action="store_true",
        help="Exclude simulated physical NAND chip-off pool (evaluate Tier-1 container scope only).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit pure structured JSON report to stdout.",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "both"),
        default="both",
        help="Output format (default: both human-readable table and JSON summary).",
    )
    parser.add_argument(
        "--json-out",
        help="Optional file path to write JSON audit report.",
    )

    args = parser.parse_args(raw_argv)
    target_str = args.scan_root or args.positional_root
    if not target_str:
        parser.error("Target root is required (--scan-root <path> or --root <path>).")

    root_path = Path(target_str)
    if not root_path.exists():
        print(f"[ERROR] Target scan root does not exist: {root_path}", file=sys.stderr)
        return 2

    # Strictly validate hex digests so nobody smuggles plaintext via --sha256 / --artifact-digest
    for h in args.sha256_list:
        if len(h) != 64 or any(c not in "0123456789abcdefABCDEF" for c in h):
            print("[OPSEC-ERROR] --sha256 requires a 64-character hexadecimal digest.", file=sys.stderr)
            return 64
    for h in args.artifact_digests:
        if len(h) not in (40, 64) or any(c not in "0123456789abcdefABCDEF" for c in h):
            print(
                "[OPSEC-ERROR] --artifact-digest requires a 40- or 64-character hexadecimal digest.",
                file=sys.stderr,
            )
            return 64

    indicators: dict[str, list[str]] = {
        "secrets": [],
        "tokens": [],
        "filenames": [],
        "sha256_digests": [h.lower() for h in args.sha256_list],
        "content_digests": [h.lower() for h in args.artifact_digests],
    }

    if args.indicators_fd is not None:
        with os.fdopen(args.indicators_fd, "r", encoding="utf-8", closefd=False) as fd_stream:
            load_indicators_from_stream(fd_stream.read(), indicators)

    if args.use_stdin:
        if sys.stdin.isatty():
            secret_line = getpass.getpass("Search indicator (echo disabled): ")
            load_indicators_from_stream(secret_line, indicators)
        else:
            load_indicators_from_stream(sys.stdin.read(), indicators)

    module_paths: list[Path] = []
    for m in args.modules:
        mp = Path(m).resolve()
        if not mp.is_dir():
            print(f"[ERROR] Elective module directory not found: {m}", file=sys.stderr)
            return 2
        module_paths.append(mp)

    findings = run_core_audit(
        root=root_path,
        indicators=indicators,
        module_dirs=module_paths,
        include_physical_nand=not args.container_only,
    )

    status = "PASS" if len(findings) == 0 else "FAIL"
    vectors_hit = sorted({f["vector"] for f in findings})
    report = {
        "status": status,
        "scan_root": str(root_path.resolve()),
        "scope": "container-only" if args.container_only else "full-nand-and-container",
        "ablation_packs_loaded": [m.name for m in module_paths],
        "modules_loaded": [m.name for m in module_paths],
        "finding_count": len(findings),
        "vectors_detected": vectors_hit,
        "findings": findings,
    }

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    out_fmt = "json" if args.json else args.format
    if out_fmt in ("text", "both"):
        print("==============================================================================")
        print(f" FORENSIC REMANENCE AUDIT REPORT : {status} (findings={len(findings)})")
        print(f" Scan Root                       : {report['scan_root']}")
        print(f" Inspection Scope                : {report['scope']}")
        print(f" Elective Modules                : {', '.join(report['modules_loaded']) or 'none'}")
        print("==============================================================================")
        for idx, f in enumerate(findings, start=1):
            print(
                f"  [{idx:02d}] vector={f['vector']} offset={f['offset']} "
                f"indicator={f['indicator']} path={f['path']}"
            )
            print(f"       detail: {f['detail']}")
    if out_fmt in ("json", "both"):
        if out_fmt == "both":
            print("--- BEGIN_AUDIT_JSON ---")
        print(json.dumps(report, indent=2))
        if out_fmt == "both":
            print("--- END_AUDIT_JSON ---")

    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
