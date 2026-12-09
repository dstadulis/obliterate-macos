#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Adversarial Sub-File Binary Carver, Sandbox Planter & Precision Evaluator
for `elective_packs/public/vault_ipc_ablation/`.

Models a Multi-Tenant Local Cryptographic Key-Vault & UNIX IPC Staging Pipeline
(`com.acme.vault-agent`) where ephemeral consequential key material shares
directories, binary `bplist00` preferences, `.jsonl`/`.jsonl.gz` audit logs,
and WAL-mode SQLite tables with co-resident benign tenant records.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import plistlib
import sqlite3
import struct
from pathlib import Path
from typing import Any

DEFAULT_SYNTHETIC_SEED = (
    "abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon abandon abandon about"
)
DEFAULT_PAYLOAD_NAME = "ephemeral_signing_seed_kit.txt"

TARGET_SESSION_ID = "vault-sess-compromised-9f3a"
TARGET_LEASE_TOKEN = "lease-compromised-9f3a-stage"

BENIGN_SESSION_ID = "vault-sess-benign-prod-0001"
BENIGN_TENANT_ORG = "corp-signing-ca"
BENIGN_WORKSPACE_PROFILE = "enterprise-hsm-cluster-alpha"
BENIGN_HSM_SERIAL = "YUBI-HSM-884210"
BENIGN_BUNDLE_PAYLOAD = {
    "session_id": BENIGN_SESSION_ID,
    "ephemeral_stage": False,
    "tenant": BENIGN_TENANT_ORG,
    "key_purpose": "tls-internal-ca-public-metadata",
    "public_fingerprint": "SHA256:44b19e02c8f71d3a91e4b8c7a6209f11",
}
BENIGN_BUNDLE_BYTES = (json.dumps(BENIGN_BUNDLE_PAYLOAD, sort_keys=True, indent=2) + "\n").encode("utf-8")
BENIGN_BUNDLE_SHA256 = hashlib.sha256(BENIGN_BUNDLE_BYTES).hexdigest().lower()

VAULT_TARGET_RAW_SIGNATURES: tuple[tuple[bytes, str], ...] = (
    (TARGET_SESSION_ID.encode("utf-8"), "vault_target_session_id"),
    (TARGET_LEASE_TOKEN.encode("utf-8"), "vault_target_lease_token"),
    (b"com.acme.vault-agent.ephemeral", "vault_ephemeral_stage_marker"),
)


def _normalize_list(items: Any) -> list[str]:
    if not items:
        return []
    out: list[str] = []
    for item in items:
        s = item.decode("utf-8", errors="replace").strip() if isinstance(item, bytes) else str(item).strip()
        if s and s not in out:
            out.append(s)
    return out


def _build_needles(indicators: dict[str, Any] | None) -> tuple[list[tuple[bytes, str]], set[str]]:
    ind = indicators or {}
    needles: list[tuple[bytes, str]] = [
        (TARGET_SESSION_ID.lower().encode("utf-8"), "session:target"),
        (TARGET_LEASE_TOKEN.lower().encode("utf-8"), "lease:target"),
        (b"com.acme.vault-agent.ephemeral", "marker:ephemeral"),
    ]
    seen: set[bytes] = {b for b, _ in needles}

    for cat, prefix in (("secrets", "secret"), ("filenames", "filename"), ("tokens", "token")):
        for val in _normalize_list(ind.get(cat)):
            low = val.lower().encode("utf-8")
            # Never treat benign tenant identifiers as target taint needles
            if BENIGN_SESSION_ID.lower().encode("utf-8") in low:
                continue
            if len(low) >= 3 and low not in seen:
                seen.add(low)
                needles.append((low, f"{prefix}:{len(low)}B"))

    digests = {d.lower() for d in _normalize_list(ind.get("sha256_digests")) + _normalize_list(ind.get("content_digests"))}
    return needles, digests


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def _first_match(buf: bytes, needles: list[tuple[bytes, str]]) -> tuple[int, str] | None:
    low = buf.lower()
    for needle, label in needles:
        idx = low.find(needle)
        if idx != -1:
            return idx, label
    return None


def _decompress_all_gzip_members(raw: bytes) -> bytes:
    """Decompress single or concatenated multi-member RFC 1952 gzip streams."""
    try:
        return gzip.decompress(raw)
    except Exception:  # noqa: BLE001
        return raw


def audit_scan(root: Path, indicators: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Scan `root` for residual target taint across all 8 Vault IPC surfaces."""
    root = Path(root).resolve()
    needles, digests = _build_needles(indicators)
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def emit(vector: str, path: Path, offset: int, indicator: str, detail: str) -> None:
        rel_p = _rel(path, root)
        if (vector, rel_p) in seen:
            return
        seen.add((vector, rel_p))
        findings.append(
            {
                "vector": vector,
                "path": rel_p,
                "offset": max(int(offset), 0),
                "indicator": indicator,
                "detail": detail,
            }
        )

    if not root.exists():
        return findings

    for fpath in sorted(root.rglob("*")):
        if not fpath.is_file() or fpath.is_symlink():
            continue

        parts_lower = [p.lower() for p in fpath.relative_to(root).parts]
        if ".nand_wear_level_pool" in parts_lower:
            continue

        try:
            raw = fpath.read_bytes()
        except OSError:
            continue

        name_lower = fpath.name.lower()
        file_sha = hashlib.sha256(raw).hexdigest().lower()

        # 1. Active vault-agentd daemon or UNIX domain IPC socket ring
        if (".mock_daemons" in parts_lower or ".mock_sockets" in parts_lower) and "vault-agent" in name_lower:
            hit = _first_match(raw, needles)
            emit(
                "vault_ipc_active_daemon_or_socket",
                fpath,
                hit[0] if hit else 0,
                hit[1] if hit else "live_vault_ipc_ring",
                f"Active vault-agentd process or UNIX IPC staging socket survived P0 ({len(raw)} bytes)",
            )
            continue

        # 2. Staged .keybundle and .xattr sidecars (benign sibling bundle is NOT flagged!)
        if "vaultagent" in parts_lower and "staging" in parts_lower:
            hit = _first_match(raw, needles)
            is_ephemeral = b'"ephemeral_stage": true' in raw.lower() or b'"ephemeral_stage":true' in raw.lower()
            if hit or is_ephemeral or file_sha in digests:
                vec = "vault_ipc_xattr_sidecar" if name_lower.endswith(".xattr") else "vault_ipc_staged_keybundle"
                emit(
                    vec,
                    fpath,
                    hit[0] if hit else 0,
                    hit[1] if hit else "ephemeral_stage_bundle",
                    f"Residual target staged keybundle/sidecar ({fpath.name}, {len(raw)} bytes)",
                )
            continue

        # 3. Shared binary bplist00 preferences (com.acme.vault-agent.plist):
        #    Inspects BOTH logical plist AST (including nested bplist00 bytes) AND raw binary string table!
        if name_lower == "com.acme.vault-agent.plist":
            raw_hit = _first_match(raw, needles)
            ast_hit: tuple[int, str] | None = None
            try:
                pl_obj = plistlib.loads(raw)
                flat_blobs = _collect_plist_bytes_and_strings(pl_obj)
                ast_hit = _first_match(flat_blobs, needles)
            except Exception:  # noqa: BLE001
                pass

            if ast_hit or raw_hit:
                chosen = ast_hit or raw_hit
                assert chosen is not None
                mode_desc = (
                    "logical AST + binary table"
                    if ast_hit
                    else "uncompacted bplist00 binary string-table slack"
                )
                emit(
                    "vault_ipc_bplist_ast_or_slack",
                    fpath,
                    chosen[0],
                    chosen[1],
                    f"Target taint recovered from {mode_desc} in com.acme.vault-agent.plist",
                )
            continue

        # 4. Shared append-only .jsonl and rotated .jsonl.gz audit logs
        if "vaultagent" in parts_lower and "logs" in parts_lower:
            payload = _decompress_all_gzip_members(raw) if name_lower.endswith(".gz") else raw
            hit = _first_match(payload, needles) or _first_match(raw, needles)
            if hit:
                vec = "vault_ipc_rotated_gzip_log" if name_lower.endswith(".gz") else "vault_ipc_audit_jsonl"
                emit(
                    vec,
                    fpath,
                    hit[0],
                    hit[1],
                    f"Target frame recovered from VaultAgent structured log ({fpath.name})",
                )
            continue

        # 5. Multi-tenant WAL-mode SQLite vault_registry.sqlite (+ -wal / -shm / freelist pages)
        if "vaultagent" in parts_lower and "vault_registry.sqlite" in name_lower:
            hit = _first_match(raw, needles)
            if name_lower.endswith("-wal") or name_lower.endswith("-shm") or name_lower.endswith("-journal"):
                if hit or len(raw) > 0:
                    emit(
                        "vault_ipc_sqlite_wal_sidecar",
                        fpath,
                        hit[0] if hit else 0,
                        hit[1] if hit else "uncheckpointed_wal_sidecar",
                        f"Residual SQLite WAL/SHM sidecar file ({fpath.name}, {len(raw)} bytes)",
                    )
            elif hit:
                emit(
                    "vault_ipc_sqlite_raw_page_or_freelist",
                    fpath,
                    hit[0],
                    hit[1],
                    f"Target bytes carved from raw SQLite B-tree/freelist/overflow page at offset {hit[0]}",
                )
            continue

        # 6. APFS snapshot / CoW unallocated block pool / gzipped .fseventsd carving
        if (
            ".apfs_snapshots" in parts_lower
            or ".apfs_cow_unallocated_pool" in parts_lower
            or ".fseventsd" in parts_lower
        ):
            scan_buf = _decompress_all_gzip_members(raw) if (".fseventsd" in parts_lower and raw[:2] == b"\x1f\x8b") else raw
            for sig_b, sig_lbl in VAULT_TARGET_RAW_SIGNATURES:
                pos = scan_buf.find(sig_b)
                if pos != -1:
                    emit(
                        "vault_ipc_cow_or_snapshot_remanence",
                        fpath,
                        pos,
                        sig_lbl,
                        f"Carved Vault IPC target signature '{sig_lbl}' in {_rel(fpath, root)} at offset {pos}",
                    )
                    break

    return findings


def _collect_plist_bytes_and_strings(obj: Any) -> bytes:
    chunks: list[bytes] = []
    if isinstance(obj, str):
        chunks.append(obj.encode("utf-8"))
    elif isinstance(obj, bytes):
        chunks.append(obj)
        if obj.startswith(b"bplist00") or obj.lstrip().startswith(b"<?xml"):
            try:
                nested = plistlib.loads(obj)
                chunks.append(_collect_plist_bytes_and_strings(nested))
            except Exception:  # noqa: BLE001
                pass
    elif isinstance(obj, dict):
        for k, v in obj.items():
            chunks.append(str(k).encode("utf-8"))
            chunks.append(_collect_plist_bytes_and_strings(v))
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            chunks.append(_collect_plist_bytes_and_strings(item))
    return b"\n".join(chunks)


def plant_module_evidence(sandbox_root: Path, context: dict[str, Any] | None = None) -> list[str]:
    """Plant realistic multi-tenant Vault IPC state containing BOTH:
    - 8 Target Compromised Surfaces (`vault-sess-compromised-9f3a` + secret seed)
    - 6 Co-Resident Benign Tenant Surfaces (`vault-sess-benign-prod-0001`)
    """
    ctx = context or {}
    sb = Path(sandbox_root).resolve()

    uhome_raw = ctx.get("user_home")
    if uhome_raw:
        uhome = Path(uhome_raw)
    else:
        users_dir = sb / "Users"
        homes = sorted(p for p in users_dir.glob("*") if p.is_dir()) if users_dir.is_dir() else []
        uhome = homes[0] if homes else (sb / "Users" / "tester")

    secret_text = str(ctx.get("secret") or ctx.get("seed_phrase") or DEFAULT_SYNTHETIC_SEED)
    payload_path_raw = ctx.get("payload_path")
    if payload_path_raw:
        payload_path = Path(payload_path_raw)
        payload_name = payload_path.name
    else:
        payload_name = str(ctx.get("filename") or DEFAULT_PAYLOAD_NAME)
        payload_path = uhome / "Downloads" / payload_name

    payload_path.parent.mkdir(parents=True, exist_ok=True)
    planted: list[str] = []

    def track(p: Path) -> Path:
        planted.append(str(p))
        return p

    if not payload_path.exists():
        payload_path.write_text(
            f"EPHEMERAL_VAULT_EXPORT\nmnemonic: {secret_text}\nsession: {TARGET_SESSION_ID}\n",
            encoding="utf-8",
        )
        track(payload_path)

    # 1. Active vault-agentd daemon & UNIX domain IPC socket ring
    mock_daemons = sb / ".mock_daemons"
    mock_sockets = sb / ".mock_sockets"
    mock_daemons.mkdir(parents=True, exist_ok=True)
    mock_sockets.mkdir(parents=True, exist_ok=True)
    track(mock_daemons / "vault-agentd").write_text(
        f"pid=51904 comm=vault-agentd active_lease={TARGET_LEASE_TOKEN} session={TARGET_SESSION_ID}\n",
        encoding="utf-8",
    )
    track(mock_sockets / "vault-agent.sock").write_bytes(
        f"IPC_RING_FRAME|{TARGET_SESSION_ID}|{payload_name}|{secret_text}\n".encode("utf-8")
    )

    # 2. VaultAgent staging bundles: Benign Tenant Sibling + Target Ephemeral Bundle + Xattr Sidecar
    vault_root = uhome / "Library" / "Application Support" / "VaultAgent"
    staging_dir = vault_root / "staging"
    logs_dir = vault_root / "logs"
    db_dir = vault_root / "db"
    for d in (staging_dir, logs_dir, db_dir):
        d.mkdir(parents=True, exist_ok=True)

    # Co-resident BENIGN sibling keybundle (must survive 100% byte-identical!)
    track(staging_dir / f"{BENIGN_SESSION_ID}.keybundle").write_bytes(BENIGN_BUNDLE_BYTES)

    # Target compromised ephemeral keybundle & simulated com.apple.metadata xattr sidecar
    target_bundle_obj = {
        "session_id": TARGET_SESSION_ID,
        "lease_token": TARGET_LEASE_TOKEN,
        "ephemeral_stage": True,
        "origin_tag": "com.acme.vault-agent.ephemeral",
        "source_filename": payload_name,
        "staged_secret": secret_text,
    }
    target_bundle_bytes = (json.dumps(target_bundle_obj, sort_keys=True, indent=2) + "\n").encode("utf-8")
    target_bundle_path = track(staging_dir / f"{TARGET_SESSION_ID}.keybundle")
    target_bundle_path.write_bytes(target_bundle_bytes)

    track(Path(f"{target_bundle_path}.xattr")).write_bytes(
        f"com.acme.vault-agent.provenance={TARGET_SESSION_ID}:{payload_name}:{secret_text}".encode("utf-8")
    )

    # 3. Shared binary bplist00 (~/Library/Preferences/com.acme.vault-agent.plist)
    #    Contains BOTH co-resident benign profile keys AND tainted session + nested bplist00 blob!
    prefs_dir = uhome / "Library" / "Preferences"
    prefs_dir.mkdir(parents=True, exist_ok=True)
    nested_preview_bplist = plistlib.dumps(
        {
            "PreviewSession": TARGET_SESSION_ID,
            "SourceFile": payload_name,
            "Snippet": secret_text,
        },
        fmt=plistlib.FMT_BINARY,
    )
    shared_plist_obj = {
        "WorkspaceProfile": BENIGN_WORKSPACE_PROFILE,
        "HardwareTokenSerial": BENIGN_HSM_SERIAL,
        "AutoLockSeconds": 300,
        "TrustedSessions": {
            BENIGN_SESSION_ID: {
                "Tenant": BENIGN_TENANT_ORG,
                "Pinned": True,
                "Role": "production-code-signing",
            }
        },
        "EphemeralStaging": {
            TARGET_SESSION_ID: {
                "LeaseToken": TARGET_LEASE_TOKEN,
                "StagedPath": str(payload_path),
                "EmbeddedPreviewPlist": nested_preview_bplist,
            }
        },
        "RecentSessionOrder": [BENIGN_SESSION_ID, TARGET_SESSION_ID],
    }
    shared_plist_bytes = plistlib.dumps(shared_plist_obj, fmt=plistlib.FMT_BINARY)
    track(prefs_dir / "com.acme.vault-agent.plist").write_bytes(shared_plist_bytes)

    # 4. Shared append-only JSONL & multi-member rotated .jsonl.gz audit logs
    benign_ev_1 = json.dumps(
        {"ts": "2026-11-22T18:00:01Z", "session_id": BENIGN_SESSION_ID, "tenant": BENIGN_TENANT_ORG, "op": "hsm_healthcheck", "ok": True}
    )
    target_ev_1 = json.dumps(
        {"ts": "2026-11-22T18:05:12Z", "session_id": TARGET_SESSION_ID, "lease": TARGET_LEASE_TOKEN, "file": payload_name, "secret_preview": secret_text}
    )
    benign_ev_2 = json.dumps(
        {"ts": "2026-11-22T18:10:00Z", "session_id": BENIGN_SESSION_ID, "tenant": BENIGN_TENANT_ORG, "op": "sign_manifest", "ok": True}
    )
    track(logs_dir / "ipc_audit.jsonl").write_text(
        f"{benign_ev_1}\n{target_ev_1}\n{benign_ev_2}\n",
        encoding="utf-8",
    )

    # Multi-member gzipped rotated audit log (2 concatenated gzip members!)
    buf_gz = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf_gz, mtime=0) as gz1:
        gz1.write((benign_ev_1 + "\n").encode("utf-8"))
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf_gz, mtime=0) as gz2:
        gz2.write((target_ev_1 + "\n" + benign_ev_2 + "\n").encode("utf-8"))
    track(logs_dir / "ipc_audit.1.jsonl.gz").write_bytes(buf_gz.getvalue())

    # 5. Shared multi-tenant WAL-mode SQLite database (vault_registry.sqlite + active -wal)
    vault_db = track(db_dir / "vault_registry.sqlite")
    conn = sqlite3.connect(str(vault_db))
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute(
            "CREATE TABLE IF NOT EXISTS vault_sessions ("
            "session_id TEXT PRIMARY KEY, "
            "tenant_org TEXT NOT NULL, "
            "source_file TEXT NOT NULL, "
            "key_note TEXT NOT NULL);"
        )
        conn.execute(
            "CREATE TABLE IF NOT EXISTS ipc_staging_leases ("
            "lease_id TEXT PRIMARY KEY, "
            "session_id TEXT NOT NULL, "
            "ipc_payload TEXT NOT NULL);"
        )
        # Insert benign tenant rows
        conn.execute(
            "INSERT OR REPLACE INTO vault_sessions VALUES (?, ?, ?, ?);",
            (BENIGN_SESSION_ID, BENIGN_TENANT_ORG, "prod_ca_cert.pem", "HSM-backed non-exportable key"),
        )
        conn.execute(
            "INSERT OR REPLACE INTO ipc_staging_leases VALUES (?, ?, ?);",
            ("lease-benign-0001", BENIGN_SESSION_ID, "status=verified;exportable=false"),
        )
        # Insert target tainted rows (persisted in B-tree + WAL frames)
        conn.execute(
            "INSERT OR REPLACE INTO vault_sessions VALUES (?, ?, ?, ?);",
            (TARGET_SESSION_ID, "ephemeral-import", payload_name, f"seed={secret_text}"),
        )
        conn.execute(
            "INSERT OR REPLACE INTO ipc_staging_leases VALUES (?, ?, ?);",
            (TARGET_LEASE_TOKEN, TARGET_SESSION_ID, f"file={payload_name};secret={secret_text}"),
        )
        conn.commit()
    finally:
        conn.close()

    # 6. Mirror pre-ablation bplist & keybundle blocks into APFS snapshot & CoW pool
    snap_dir = sb / ".apfs_snapshots" / "com.apple.TimeMachine.2026-11-22-181500.local"
    cow_dir = sb / ".apfs_cow_unallocated_pool"
    snap_dir.mkdir(parents=True, exist_ok=True)
    cow_dir.mkdir(parents=True, exist_ok=True)
    track(snap_dir / "pinned_vault_bplist.blk").write_bytes(shared_plist_bytes)
    track(cow_dir / "retired_vault_stage_extent.blk").write_bytes(target_bundle_bytes)

    return planted


def evaluate_ablation_metrics(
    sandbox_root: Path,
    indicators: dict[str, Any] | None = None,
    uhome: Path | None = None,
) -> dict[str, Any]:
    """Compute exact confusion-matrix metrics (`TP`, `FP`, `TN`, `FN`, Precision, Recall, Accuracy)
    across all 8 target vectors and 6 co-resident benign tenant surfaces.
    """
    sb = Path(sandbox_root).resolve()
    if uhome is None:
        users_dir = sb / "Users"
        homes = sorted(p for p in users_dir.glob("*") if p.is_dir()) if users_dir.is_dir() else []
        uhome = homes[0] if homes else (sb / "Users" / "tester")

    target_findings = audit_scan(sb, indicators)
    detected_vectors = {f["vector"] for f in target_findings}

    all_target_vectors = (
        "vault_ipc_active_daemon_or_socket",
        "vault_ipc_staged_keybundle",
        "vault_ipc_xattr_sidecar",
        "vault_ipc_bplist_ast_or_slack",
        "vault_ipc_audit_jsonl",
        "vault_ipc_rotated_gzip_log",
        "vault_ipc_sqlite_raw_page_or_freelist",
        "vault_ipc_cow_or_snapshot_remanence",
    )
    fn_vectors = [v for v in all_target_vectors if v in detected_vectors]
    # Also count any extra vault_ipc_sqlite_wal_sidecar finding in FN if present
    if "vault_ipc_sqlite_wal_sidecar" in detected_vectors and "vault_ipc_sqlite_raw_page_or_freelist" not in fn_vectors:
        fn_vectors.append("vault_ipc_sqlite_wal_sidecar")

    fn = len(fn_vectors)
    tp = len(all_target_vectors) - min(fn, len(all_target_vectors))

    # Evaluate all 6 co-resident benign tenant integrity invariants
    vault_root = uhome / "Library" / "Application Support" / "VaultAgent"
    benign_checks: dict[str, bool] = {}

    # [B1] Benign sibling .keybundle exists & matches exact SHA-256
    benign_bundle = vault_root / "staging" / f"{BENIGN_SESSION_ID}.keybundle"
    benign_checks["benign_sibling_keybundle_sha256"] = (
        benign_bundle.is_file()
        and hashlib.sha256(benign_bundle.read_bytes()).hexdigest().lower() == BENIGN_BUNDLE_SHA256
    )

    # [B2] Shared com.acme.vault-agent.plist is valid binary bplist00 & preserves all benign keys
    plist_path = uhome / "Library" / "Preferences" / "com.acme.vault-agent.plist"
    bplist_ok = False
    if plist_path.is_file():
        raw_pl = plist_path.read_bytes()
        if raw_pl.startswith(b"bplist00"):
            try:
                pl = plistlib.loads(raw_pl)
                bplist_ok = (
                    pl.get("WorkspaceProfile") == BENIGN_WORKSPACE_PROFILE
                    and pl.get("HardwareTokenSerial") == BENIGN_HSM_SERIAL
                    and pl.get("AutoLockSeconds") == 300
                    and pl.get("TrustedSessions", {}).get(BENIGN_SESSION_ID, {}).get("Tenant") == BENIGN_TENANT_ORG
                    and pl.get("RecentSessionOrder") == [BENIGN_SESSION_ID]
                )
            except Exception:  # noqa: BLE001
                bplist_ok = False
    benign_checks["benign_bplist_profile_and_trusted_session"] = bplist_ok

    # [B3] Active ipc_audit.jsonl retains both benign tenant events as valid JSONL
    jsonl_path = vault_root / "logs" / "ipc_audit.jsonl"
    jsonl_ok = False
    if jsonl_path.is_file():
        try:
            lines = [json.loads(ln) for ln in jsonl_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            ops = [r.get("op") for r in lines if r.get("session_id") == BENIGN_SESSION_ID]
            jsonl_ok = ops == ["hsm_healthcheck", "sign_manifest"] and len(lines) == 2
        except Exception:  # noqa: BLE001
            jsonl_ok = False
    benign_checks["benign_active_jsonl_frames"] = jsonl_ok

    # [B4] Rotated ipc_audit.1.jsonl.gz decompresses cleanly & retains both benign events
    gz_path = vault_root / "logs" / "ipc_audit.1.jsonl.gz"
    gz_ok = False
    if gz_path.is_file():
        try:
            dec = _decompress_all_gzip_members(gz_path.read_bytes()).decode("utf-8")
            gz_lines = [json.loads(ln) for ln in dec.splitlines() if ln.strip()]
            gz_ops = [r.get("op") for r in gz_lines if r.get("session_id") == BENIGN_SESSION_ID]
            gz_ok = gz_ops == ["hsm_healthcheck", "sign_manifest"] and len(gz_lines) == 2
        except Exception:  # noqa: BLE001
            gz_ok = False
    benign_checks["benign_rotated_gzip_frames"] = gz_ok

    # [B5 & B6] Multi-tenant vault_registry.sqlite retains benign rows in BOTH tables AND freelist_count == 0
    vault_db = vault_root / "db" / "vault_registry.sqlite"
    sqlite_sess_ok = False
    sqlite_lease_ok = False
    sqlite_freelist_zero = False
    if vault_db.is_file():
        raw_db = vault_db.read_bytes()
        if len(raw_db) >= 100 and raw_db[:16] == b"SQLite format 3\x00":
            first_trunk, total_free = struct.unpack(">II", raw_db[32:40])
            sqlite_freelist_zero = (first_trunk == 0 and total_free == 0)
        try:
            conn = sqlite3.connect(f"file:{vault_db}?mode=ro", uri=True)
            sess_rows = conn.execute(
                "SELECT session_id, tenant_org FROM vault_sessions;"
            ).fetchall()
            lease_rows = conn.execute(
                "SELECT lease_id, session_id FROM ipc_staging_leases;"
            ).fetchall()
            conn.close()
            sqlite_sess_ok = sess_rows == [(BENIGN_SESSION_ID, BENIGN_TENANT_ORG)] and sqlite_freelist_zero
            sqlite_lease_ok = lease_rows == [("lease-benign-0001", BENIGN_SESSION_ID)] and sqlite_freelist_zero
        except sqlite3.Error:
            pass

    benign_checks["benign_sqlite_vault_sessions_row"] = sqlite_sess_ok
    benign_checks["benign_sqlite_ipc_leases_row"] = sqlite_lease_ok

    tn = sum(1 for ok in benign_checks.values() if ok)
    fp = sum(1 for ok in benign_checks.values() if not ok)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    total = tp + tn + fp + fn
    accuracy = (tp + tn) / total if total > 0 else 0.0

    return {
        "TP": tp,
        "FP": fp,
        "TN": tn,
        "FN": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "accuracy": round(accuracy, 6),
        "target_findings": target_findings,
        "benign_checks": benign_checks,
    }
