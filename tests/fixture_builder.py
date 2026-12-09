#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Synthetic temporary directory fixture builder for unit testing storage hygiene."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import plistlib
import sqlite3
import struct
from pathlib import Path
from typing import Any


def _stream_transform(data: bytes, key: bytes, nonce: bytes) -> bytes:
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


def build_fsevents_v2(paths: list[str]) -> bytes:
    body = bytearray()
    for idx, p in enumerate(paths, start=1):
        body.extend(p.encode("utf-8") + b"\x00")
        body.extend(struct.pack("<QI", 0x1000 + idx, 0x00000100))
    header = b"2SLD" + struct.pack("<II", 1, 12 + len(body))
    return gzip.compress(header + bytes(body))


def build_fsevents_v3(paths: list[str]) -> bytes:
    body = bytearray()
    for idx, p in enumerate(paths, start=1):
        body.extend(p.encode("utf-8") + b"\x00")
        body.extend(struct.pack("<QIQ", 0x2000 + idx, 0x00010000, 0x9000 + idx))
    header = b"3SLD" + struct.pack("<II", 1, 12 + len(body))
    return gzip.compress(header + bytes(body))


def build_ds_store_bytes(filename: str) -> bytes:
    name_utf16be = filename.encode("utf-16-be")
    header = struct.pack(">I4sIII", 1, b"Bud1", 64, 512, 64)
    record = struct.pack(">I", len(filename)) + name_utf16be + b"Ilocblob" + (b"\x00" * 16)
    return header + (b"\x00" * 44) + record


def create_wal_sqlite_fixture(db_path: Path, table_ddl: str, insert_sql: str, rows: list[tuple[Any, ...]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute("PRAGMA page_size = 4096;")
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA wal_autocheckpoint = 0;")
    conn.execute(table_ddl)
    if rows:
        conn.execute(insert_sql, rows[0])
        conn.commit()
        conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
    for row in rows[1:]:
        conn.execute(insert_sql, row)
    conn.commit()

    wal_file = Path(f"{db_path}-wal")
    shm_file = Path(f"{db_path}-shm")
    db_bytes = db_path.read_bytes()
    wal_bytes = wal_file.read_bytes() if wal_file.exists() else b""
    shm_bytes = shm_file.read_bytes() if shm_file.exists() else b""
    conn.close()

    db_path.write_bytes(db_bytes)
    if wal_bytes:
        wal_file.write_bytes(wal_bytes)
    if shm_bytes:
        shm_file.write_bytes(shm_bytes)


def populate_core_sandbox(sandbox_root: Path) -> dict[str, Any]:
    sb = sandbox_root.resolve()
    uhome = sb / "Users" / "tester"
    downloads = uhome / "Downloads"
    downloads.mkdir(parents=True, exist_ok=True)

    sample_phrase = " ".join(["abandon"] * 23 + ["art"])
    sample_filename = "synthetic_test_vector_doc.txt"
    payload_path = downloads / sample_filename
    payload_bytes = f"TEST_FIXTURE_HEADER\nvector: {sample_phrase}\n".encode("utf-8")
    payload_path.write_bytes(payload_bytes)

    benign_sibling = downloads / "benign_reference_notes.txt"
    benign_sibling.write_text("BENIGN_SIBLING_CONTENT_DO_NOT_DELETE\n", encoding="utf-8")

    staging_dir = uhome / ".cache" / "staging"
    staging_dir.mkdir(parents=True, exist_ok=True)
    (staging_dir / f"{sample_filename}.part").write_bytes(payload_bytes)

    prefs_dir = uhome / "Library" / "Preferences"
    prefs_dir.mkdir(parents=True, exist_ok=True)
    nested_bplist = plistlib.dumps(
        {
            "BenignNestedKey": "KEEP_NESTED_BENIGN_VALUE",
            "TargetNestedKey": sample_filename,
        },
        fmt=plistlib.FMT_BINARY,
    )
    plist_obj = {
        "BenignWorkspaceRoot": "/Users/tester/Documents/Engineering",
        "RecentDocument": sample_filename,
        "SessionRecords": [
            {"id": "benign-01", "doc": "benign_reference_notes.txt"},
            {"id": "target-02", "doc": sample_filename},
        ],
        "EmbeddedState": nested_bplist,
    }
    recent_plist = prefs_dir / "com.apple.recentitems.plist"
    recent_plist.write_bytes(plistlib.dumps(plist_obj, fmt=plistlib.FMT_BINARY))

    # SQLite stores in WAL mode with co-resident benign rows + target rows in B-tree & -wal
    quarantine_db = prefs_dir / "com.apple.LaunchServices.QuarantineEventsV2"
    create_wal_sqlite_fixture(
        quarantine_db,
        "CREATE TABLE LSQuarantineEvent (LSQuarantineEventIdentifier TEXT PRIMARY KEY, LSQuarantineDataURLString TEXT, LSQuarantineOriginTitle TEXT);",
        "INSERT INTO LSQuarantineEvent VALUES (?, ?, ?);",
        [
            ("BENIGN-Q1", "https://developer.apple.com/docs.pdf", "docs.pdf"),
            ("EVT-001", f"https://mirror.example.invalid/{sample_filename}", sample_filename),
            ("EVT-002", f"file://{payload_path}", sample_phrase),
        ],
    )

    knowledge_db = uhome / "Library" / "Application Support" / "Knowledge" / "knowledgeC.db"
    create_wal_sqlite_fixture(
        knowledge_db,
        "CREATE TABLE ZOBJECT (Z_PK INTEGER PRIMARY KEY, ZVALUESTRING TEXT, ZMETADATA TEXT);",
        "INSERT INTO ZOBJECT VALUES (?, ?, ?);",
        [
            (1, "/Applications/Calculator.app", "BENIGN_KNOWLEDGE_RECORD"),
            (2, str(payload_path), sample_filename),
            (3, sample_filename, sample_phrase),
        ],
    )

    ql_dir = uhome / "Library" / "Caches" / "com.apple.QuickLook.thumbnailcache"
    ql_db = ql_dir / "index.sqlite"
    create_wal_sqlite_fixture(
        ql_db,
        "CREATE TABLE files (rowid INTEGER PRIMARY KEY, folder TEXT, file_name TEXT);",
        "INSERT INTO files VALUES (?, ?, ?);",
        [
            (1, str(downloads), sample_filename),
            (2, str(downloads), f"preview:{sample_phrase}"),
        ],
    )
    (ql_dir / "thumbnails.data").write_bytes(b"QL_BITMAP_BUFFER\x00" + payload_bytes)

    # Gzipped FSEvents v2 and v3 streams
    fsevents_dir = sb / ".fseventsd"
    fsevents_dir.mkdir(parents=True, exist_ok=True)
    (fsevents_dir / "0000000000000001").write_bytes(build_fsevents_v2([str(payload_path)]))
    (fsevents_dir / "0000000000000002").write_bytes(
        build_fsevents_v3([str(downloads / sample_filename)])
    )

    # .DS_Store, SharedFileList .sfl3, Biome, Autosave, Spelling, Logs, History, Swap
    (downloads / ".DS_Store").write_bytes(build_ds_store_bytes(sample_filename))

    sfl_dir = uhome / "Library" / "Application Support" / "com.apple.sharedfilelist"
    sfl_dir.mkdir(parents=True, exist_ok=True)
    (sfl_dir / "com.apple.LSSharedFileList.RecentDocuments.sfl3").write_bytes(
        plistlib.dumps({"Items": [str(payload_path)]}, fmt=plistlib.FMT_BINARY)
    )

    biome_dir = uhome / "Library" / "Biome" / "streams"
    biome_dir.mkdir(parents=True, exist_ok=True)
    (biome_dir / "segment_0001.seg").write_bytes(b"SEGB" + payload_bytes)

    autosave_dir = uhome / "Library" / "Autosave Information"
    autosave_dir.mkdir(parents=True, exist_ok=True)
    (autosave_dir / "Unsaved_Document.autosave").write_bytes(payload_bytes)

    spelling_dir = uhome / "Library" / "Spelling"
    spelling_dir.mkdir(parents=True, exist_ok=True)
    (spelling_dir / "LocalDictionary").write_text(sample_phrase + "\n", encoding="utf-8")

    logs_dir = uhome / "Library" / "Logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    jsonl_log = logs_dir / "transfer_activity.jsonl"
    jsonl_log.write_text(
        json.dumps({"seq": 1, "tenant": "benign_alpha", "file": "benign_reference_notes.txt"}) + "\n"
        + json.dumps({"seq": 2, "tenant": "target_op", "file": str(payload_path)}) + "\n",
        encoding="utf-8",
    )
    gz_log = logs_dir / "rotated_activity.log.gz"
    gz_log.write_bytes(
        gzip.compress(
            (
                "2026-11-22T18:00:00Z INFO tenant=benign_alpha status=ok\n"
                f"2026-11-22T18:05:00Z INFO saved={payload_path}\n"
            ).encode("utf-8"),
            mtime=0,
        )
    )

    diag_dir = sb / "private" / "var" / "db" / "diagnostics"
    diag_dir.mkdir(parents=True, exist_ok=True)
    (diag_dir / "00000001.tracev3").write_bytes(b"TRACEV3\x00" + str(payload_path).encode("utf-8"))

    (uhome / ".zsh_history").write_text(f": 1732233600:0;cat {sample_filename}\n", encoding="utf-8")

    vm_dir = sb / "private" / "var" / "vm"
    vm_dir.mkdir(parents=True, exist_ok=True)
    (vm_dir / "sleepimage").write_bytes(b"VM_SLEEPIMAGE\x00" + payload_bytes)

    # Simulated APFS snapshot & CoW unallocated extent pool
    snap_dir = sb / ".apfs_snapshots" / "com.apple.TimeMachine.2026-11-22-190000.local"
    snap_dir.mkdir(parents=True, exist_ok=True)
    (snap_dir / sample_filename).write_bytes(payload_bytes)

    cow_dir = sb / ".apfs_cow_unallocated_pool"
    cow_dir.mkdir(parents=True, exist_ok=True)
    (cow_dir / "extent_0x0042a000.bin").write_bytes(
        payload_bytes.ljust(4096, b"\x00")
    )

    # Simulated FileVault VEK + SEP Media Key + encrypted wear-leveled NAND page
    keybag_dir = sb / ".apfs_keybag"
    sep_dir = sb / ".sep_effaceable_storage"
    nand_dir = sb / ".nand_wear_level_pool"
    keybag_dir.mkdir(parents=True, exist_ok=True)
    sep_dir.mkdir(parents=True, exist_ok=True)
    nand_dir.mkdir(parents=True, exist_ok=True)

    raw_vek = os.urandom(32)
    raw_sep = os.urandom(32)
    (keybag_dir / "vek.key").write_bytes(raw_vek)
    (sep_dir / "media_key.bin").write_bytes(raw_sep)
    derived_key = hashlib.sha256(raw_vek + raw_sep).digest()
    nonce = b"NVME_PAGE_01"
    enc_nand = b"NAND" + nonce + _stream_transform(payload_bytes, derived_key, nonce)
    (nand_dir / "die0_block19_page04.enc").write_bytes(enc_nand)

    return {
        "user_home": str(uhome),
        "payload_path": str(payload_path),
        "benign_sibling": str(benign_sibling),
        "recent_plist": str(recent_plist),
        "jsonl_log": str(jsonl_log),
        "gz_log": str(gz_log),
        "filename": sample_filename,
        "secret": sample_phrase,
        "quarantine_db": str(quarantine_db),
        "knowledge_db": str(knowledge_db),
        "quicklook_db": str(ql_db),
    }
