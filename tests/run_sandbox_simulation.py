#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Automated temporary-directory integration test suite for scripts and auditor."""

from __future__ import annotations

import argparse
import gzip
import importlib.util
import json
import os
import plistlib
import sqlite3
import stat
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
sys.dont_write_bytecode = True

TESTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TESTS_DIR.parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

from fixture_builder import create_wal_sqlite_fixture, populate_core_sandbox  # noqa: E402

PREFLIGHT_SCRIPT = REPO_ROOT / "scripts" / "preflight_check.zsh"
OBLITERATE_SCRIPT = REPO_ROOT / "scripts" / "obliterate.zsh"
VERIFY_LEAN_SCRIPT = REPO_ROOT / "scripts" / "verify_lean_manifest.py"
AUDITOR_SCRIPT = REPO_ROOT / "auditor" / "forensic_audit.py"
LEAN_BIN = REPO_ROOT / "lean" / ".lake" / "build" / "bin" / "obliterate-lean"
LEAN_NO_P7_BIN = REPO_ROOT / "lean" / ".lake" / "build" / "bin" / "obliterate-lean-no-p7"


def run_cmd(
    cmd: list[str],
    stdin_text: str | None = None,
    expect_rc: int | None = 0,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        input=stdin_text,
        text=True,
        capture_output=True,
        check=False,
    )
    if expect_rc is not None and proc.returncode != expect_rc:
        raise AssertionError(
            f"Command {cmd} returned {proc.returncode} (expected {expect_rc}).\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc


def run_auditor_json(
    scan_root: Path,
    indicators: dict[str, Any],
    modules: list[Path],
    container_only: bool = False,
) -> tuple[int, dict[str, Any]]:
    cmd = [sys.executable, str(AUDITOR_SCRIPT), "--scan-root", str(scan_root), "--stdin", "--json"]
    if container_only:
        cmd.append("--container-only")
    for mod in modules:
        cmd.extend(["--ablation-pack", str(mod)])
    proc = run_cmd(cmd, stdin_text=json.dumps(indicators), expect_rc=None)
    return proc.returncode, json.loads(proc.stdout)


def _lean_bin_is_full_profile() -> bool:
    if not LEAN_BIN.exists():
        return False
    proc = run_cmd(
        [sys.executable, str(VERIFY_LEAN_SCRIPT), "--query-exclude-p7", str(LEAN_BIN)],
        expect_rc=None,
    )
    return proc.returncode == 0 and proc.stdout.strip() == "0"


def _full_profile_lean_flags() -> list[str]:
    return ["--verify-lean", str(LEAN_BIN)] if _lean_bin_is_full_profile() else []


def check_syntax_and_guards(exclude_p7: bool = False) -> None:
    print("[Test 0] Checking zsh syntax, CLI hygiene guards, and Lean manifest alignment...")
    run_cmd(["zsh", "-n", str(PREFLIGHT_SCRIPT)], expect_rc=0)
    run_cmd(["zsh", "-n", str(OBLITERATE_SCRIPT)], expect_rc=0)

    # Reject sensitive CLI flags on argv
    run_cmd(["zsh", str(PREFLIGHT_SCRIPT), "--secret", "val"], expect_rc=64)
    run_cmd(["zsh", str(OBLITERATE_SCRIPT), "--secret", "val"], expect_rc=64)
    run_cmd([sys.executable, str(AUDITOR_SCRIPT), "--scan-root", "/tmp", "--secret", "val"], expect_rc=64)

    # Refuse live execution without confirmation token
    run_cmd(["zsh", str(OBLITERATE_SCRIPT), "--execute"], expect_rc=2)

    if LEAN_BIN.exists():
        vcmd = [sys.executable, str(VERIFY_LEAN_SCRIPT)]
        if exclude_p7:
            vcmd.append("--require-compiled-no-p7")
        vcmd.append(str(LEAN_BIN))
        run_cmd(vcmd, expect_rc=0)
    if LEAN_NO_P7_BIN.exists():
        run_cmd(
            [sys.executable, str(VERIFY_LEAN_SCRIPT), "--require-compiled-no-p7", str(LEAN_NO_P7_BIN)],
            expect_rc=0,
        )


def check_stage3_sqlite_without_vacuum() -> None:
    print("[Stage 3] Verifying SQLite DELETE without VACUUM retains raw page / WAL data...")
    with tempfile.TemporaryDirectory(prefix="sim_sqlite_") as tmp_str:
        tmp = Path(tmp_str)
        db_file = tmp / "com.apple.LaunchServices.QuarantineEventsV2"
        phrase = " ".join(["abandon"] * 23 + ["art"])
        fname = "synthetic_test_vector_doc.txt"
        create_wal_sqlite_fixture(
            db_file,
            "CREATE TABLE LSQuarantineEvent (id TEXT PRIMARY KEY, url TEXT, note TEXT);",
            "INSERT INTO LSQuarantineEvent VALUES (?, ?, ?);",
            [
                ("ROW-1", f"https://example.invalid/{fname}", phrase),
                ("ROW-2", f"file:///tmp/{fname}", phrase),
            ],
        )

        # Delete rows with secure_delete=OFF and wal_autocheckpoint=0, omitting VACUUM
        conn = sqlite3.connect(str(db_file))
        conn.execute("PRAGMA wal_autocheckpoint = 0;")
        conn.execute("PRAGMA secure_delete = OFF;")
        conn.execute("DELETE FROM LSQuarantineEvent;")
        conn.commit()
        rem_rows = conn.execute("SELECT COUNT(*) FROM LSQuarantineEvent;").fetchone()[0]
        wal_path = Path(f"{db_file}-wal")
        raw_db = db_file.read_bytes()
        raw_wal = wal_path.read_bytes() if wal_path.exists() else b""
        conn.close()

        db_file.write_bytes(raw_db)
        if raw_wal:
            wal_path.write_bytes(raw_wal)

        assert rem_rows == 0, f"Expected 0 logical SQL rows, got {rem_rows}"

        rc, report = run_auditor_json(
            tmp,
            {"secrets": [phrase], "filenames": [fname], "tokens": [fname]},
            modules=[],
        )
        assert rc == 1 and report["status"] == "FAIL", "Auditor should detect unvacuumed SQLite data"
        detected = set(report["vectors_detected"])
        sqlite_vecs = {
            "sqlite_freeblock_deleted_cell",
            "sqlite_intra_page_unallocated",
            "sqlite_freelist_page",
            "sqlite_wal_frame",
            "sqlite_active_or_overflow_page",
        }
        assert detected & sqlite_vecs, f"Expected raw SQLite vector, got {detected}"
        print(f"  -> Confirmed: SQL count=0, raw SQLite vectors caught: {sorted(detected)}")


def run_end_to_end_pipeline(modules: list[Path]) -> None:
    label = f"core + {[m.name for m in modules]}" if modules else "core"
    print(f"[Stages 1, 2, 4] Running sandbox pipeline ({label})...")
    with tempfile.TemporaryDirectory(prefix="sim_e2e_") as tmp_str:
        sb = Path(tmp_str).resolve()
        ctx = populate_core_sandbox(sb)

        for mod in modules:
            plugin_file = mod / "audit_plugin.py"
            if plugin_file.is_file():
                spec = importlib.util.spec_from_file_location(f"plant_{mod.name}", str(plugin_file))
                if spec and spec.loader:
                    mod_obj = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod_obj)
                    planter = getattr(mod_obj, "plant_module_evidence", None)
                    if callable(planter):
                        planter(sb, ctx)

        mod_flags: list[str] = []
        for mod in modules:
            mod_flags.extend(["--ablation-pack", str(mod)])

        # Preflight check must exit 0 and redact sensitive filename from stdout
        pf_res = run_cmd(
            ["zsh", str(PREFLIGHT_SCRIPT), "--sandbox-root", str(sb), *mod_flags],
            expect_rc=0,
        )
        assert ctx["filename"] not in pf_res.stdout, "Preflight leaked sensitive filename to stdout"

        # Verify default --dry-run modifies nothing
        run_cmd(
            ["zsh", str(OBLITERATE_SCRIPT), "--sandbox-root", str(sb), *mod_flags],
            expect_rc=0,
        )
        assert Path(ctx["payload_path"]).exists(), "Default --dry-run must not unlink files"

        indicators = {
            "secrets": [ctx["secret"]],
            "filenames": [ctx["filename"]],
            "tokens": [ctx["filename"], Path(ctx["filename"]).stem],
        }

        # Stage 2: Unlink only primary payload file -> auditor must FAIL across residual vectors
        os.unlink(ctx["payload_path"])
        rc2, rep2 = run_auditor_json(sb, indicators, modules)
        assert rc2 == 1 and rep2["status"] == "FAIL", "Stage 2 single-file unlink must fail audit"
        vecs2 = set(rep2["vectors_detected"])
        required_core_vecs = {
            "fseventsd_gzip_record",
            "quicklook_thumbnails_data",
            "finder_ds_store",
            "shell_history",
            "apfs_snapshot",
            "apfs_cow_unallocated_extent",
            "physical_nand_wear_leveled_extent",
        }
        missing = required_core_vecs - vecs2
        assert not missing, f"Stage 2 missed expected core vectors: {missing} (saw {vecs2})"
        assert any(v.startswith("sqlite_") or v == "quicklook_index_sqlite" for v in vecs2), (
            f"Stage 2 missed SQLite vectors: {vecs2}"
        )
        print(f"  -> Stage 2 caught {rep2['finding_count']} residual findings across {len(vecs2)} vectors.")

        # Verify Tier-1 (live-surgical) clears all container vectors while leaving VEK-gated NAND caveat
        lean_flags = _full_profile_lean_flags()
        run_cmd(
            [
                "zsh",
                str(OBLITERATE_SCRIPT),
                "--sandbox-root",
                str(sb),
                "--tier",
                "live-surgical",
                "--execute",
                *lean_flags,
                *mod_flags,
            ],
            expect_rc=0,
        )
        rc_t1_cont, rep_t1_cont = run_auditor_json(sb, indicators, modules, container_only=True)
        assert rc_t1_cont == 0 and rep_t1_cont["finding_count"] == 0, (
            f"Tier-1 container-only audit failed: {rep_t1_cont}"
        )
        rc_t1_nand, rep_t1_nand = run_auditor_json(sb, indicators, modules, container_only=False)
        assert rc_t1_nand == 1 and rep_t1_nand["vectors_detected"] == ["physical_nand_wear_leveled_extent"], (
            f"Expected Tier-1 physical NAND caveat, got: {rep_t1_nand}"
        )

        # Stage 4: Execute Tier-2 (crypto-obliterate) -> auditor must PASS with 0 findings
        run_cmd(
            [
                "zsh",
                str(OBLITERATE_SCRIPT),
                "--sandbox-root",
                str(sb),
                "--tier",
                "crypto-obliterate",
                "--execute",
                *lean_flags,
                *mod_flags,
            ],
            expect_rc=0,
        )
        rc4, rep4 = run_auditor_json(sb, indicators, modules, container_only=False)
        assert rc4 == 0 and rep4["status"] == "PASS" and rep4["finding_count"] == 0, (
            f"Stage 4 full audit expected 0 findings, got: {rep4}"
        )

        # Confirm sanitized SQLite stores remain valid with 0 freelist pages and no WAL/SHM sidecars
        for db_key in ("quarantine_db", "knowledge_db", "quicklook_db"):
            dbp = Path(ctx[db_key])
            assert dbp.is_file(), f"Expected sanitized SQLite DB to remain valid: {dbp}"
            assert not Path(f"{dbp}-wal").exists(), f"Residual -wal file found: {dbp}-wal"
            assert not Path(f"{dbp}-shm").exists(), f"Residual -shm file found: {dbp}-shm"
            conn = sqlite3.connect(f"file:{dbp}?mode=ro&immutable=1", uri=True)
            fl = conn.execute("PRAGMA freelist_count;").fetchone()[0]
            ic = conn.execute("PRAGMA integrity_check;").fetchone()[0]
            conn.close()
            assert fl == 0 and ic == "ok", f"SQLite cleanliness check failed for {dbp}: fl={fl}, ic={ic}"

        print(f"  -> Stage 4 achieved PASS (0 findings across container, SQLite, FSEvents, and NAND).")


def check_surgical_benign_preservation() -> None:
    print("[Stage 5] Verifying surgical sub-file ablation preserves co-resident benign state...")
    with tempfile.TemporaryDirectory(prefix="sim_surgical_") as tmp_str:
        sb = Path(tmp_str).resolve()
        ctx = populate_core_sandbox(sb)
        lean_flags = _full_profile_lean_flags()

        # Pass target payload path via stdin (--prompt-stdin) -> surgical token registration
        run_cmd(
            [
                "zsh",
                str(OBLITERATE_SCRIPT),
                "--sandbox-root",
                str(sb),
                "--tier",
                "crypto-obliterate",
                "--execute",
                "--prompt-stdin",
                *lean_flags,
            ],
            stdin_text=ctx["payload_path"] + "\n",
            expect_rc=0,
        )

        # 1. Target secret & filename must achieve 0 findings across all raw carvers
        indicators = {
            "secrets": [ctx["secret"]],
            "filenames": [ctx["filename"]],
            "tokens": [ctx["filename"], Path(ctx["filename"]).stem],
        }
        rc, rep = run_auditor_json(sb, indicators, modules=[])
        assert rc == 0 and rep["finding_count"] == 0, (
            f"Expected 0 target findings after surgical ablation, got: {rep}"
        )

        # 2. Sibling benign file in Downloads must remain intact
        assert Path(ctx["benign_sibling"]).read_text(encoding="utf-8") == (
            "BENIGN_SIBLING_CONTENT_DO_NOT_DELETE\n"
        )

        # 3. Co-resident benign SQLite rows in QuarantineEventsV2 and knowledgeC.db must survive
        q_conn = sqlite3.connect(f"file:{ctx['quarantine_db']}?mode=ro&immutable=1", uri=True)
        q_rows = q_conn.execute(
            "SELECT LSQuarantineEventIdentifier FROM LSQuarantineEvent;"
        ).fetchall()
        q_conn.close()
        assert q_rows == [("BENIGN-Q1",)], f"Expected benign quarantine row preserved, got {q_rows}"

        k_conn = sqlite3.connect(f"file:{ctx['knowledge_db']}?mode=ro&immutable=1", uri=True)
        k_rows = k_conn.execute("SELECT ZMETADATA FROM ZOBJECT;").fetchall()
        k_conn.close()
        assert k_rows == [("BENIGN_KNOWLEDGE_RECORD",)], (
            f"Expected benign knowledgeC row preserved, got {k_rows}"
        )

        # 4. Binary bplist00 benign keys, benign list item, and nested bplist benign key must survive
        pl_raw = Path(ctx["recent_plist"]).read_bytes()
        assert pl_raw.startswith(b"bplist00"), "Expected binary plist format preserved"
        assert ctx["filename"].encode("utf-8") not in pl_raw, "Raw bplist00 retained target string"
        pl_parsed = plistlib.loads(pl_raw)
        assert pl_parsed.get("BenignWorkspaceRoot") == "/Users/tester/Documents/Engineering"
        assert "RecentDocument" not in pl_parsed
        assert pl_parsed.get("SessionRecords") == [
            {"id": "benign-01", "doc": "benign_reference_notes.txt"}
        ]
        nested_parsed = plistlib.loads(pl_parsed["EmbeddedState"])
        assert nested_parsed == {"BenignNestedKey": "KEEP_NESTED_BENIGN_VALUE"}

        # 5. Structured .jsonl and rotated .log.gz benign entries must survive byte-exact
        jsonl_lines = Path(ctx["jsonl_log"]).read_text(encoding="utf-8").splitlines()
        assert len(jsonl_lines) == 1 and "benign_alpha" in jsonl_lines[0]
        gz_text = gzip.decompress(Path(ctx["gz_log"]).read_bytes()).decode("utf-8")
        assert gz_text == "2026-11-22T18:00:00Z INFO tenant=benign_alpha status=ok\n"

        print("  -> Confirmed: TP=100%, FP=0%, TN=100%, FN=0% across SQLite, bplist00, and logs.")


def _build_synthetic_no_p7_manifest() -> dict[str, Any]:
    return {
        "schema_version": "1.0.0",
        "verified_by": "Lean 4 (EXCLUDE_P7 test fixture)",
        "zero_sorry": True,
        "compile_time_exclude_p7": True,
        "tiers": ["live-surgical"],
        "phases": [
            {"id": "P0_QuiesceAndIsolate", "order": 0, "tier": "live-surgical", "depends_on": []},
            {
                "id": "P1_PurgeClientArtifacts",
                "order": 1,
                "tier": "live-surgical",
                "depends_on": ["P0_QuiesceAndIsolate"],
            },
            {
                "id": "P2_SanitizeSQLiteStores",
                "order": 2,
                "tier": "live-surgical",
                "depends_on": ["P1_PurgeClientArtifacts"],
            },
            {
                "id": "P3_PurgeOSIndexesAndCaches",
                "order": 3,
                "tier": "live-surgical",
                "depends_on": ["P1_PurgeClientArtifacts", "P2_SanitizeSQLiteStores"],
            },
            {
                "id": "P4_PurgeSystemLogsAndFSEvents",
                "order": 4,
                "tier": "live-surgical",
                "depends_on": [
                    "P1_PurgeClientArtifacts",
                    "P2_SanitizeSQLiteStores",
                    "P3_PurgeOSIndexesAndCaches",
                ],
            },
            {
                "id": "P5_DeleteAPFSSnapshots",
                "order": 5,
                "tier": "live-surgical",
                "depends_on": [
                    "P1_PurgeClientArtifacts",
                    "P2_SanitizeSQLiteStores",
                    "P3_PurgeOSIndexesAndCaches",
                    "P4_PurgeSystemLogsAndFSEvents",
                ],
            },
            {
                "id": "P6_ReclaimSwapAndFreeSpace",
                "order": 6,
                "tier": "live-surgical",
                "depends_on": ["P5_DeleteAPFSSnapshots"],
            },
        ],
    }


def check_exclude_p7_profile(modules: list[Path], use_live_lean_no_p7: bool = False) -> None:
    print("[Stage 6] Verifying EXCLUDE_P7 profile (P0..P6 only; VEK & SEP keys preserved)...")
    with tempfile.TemporaryDirectory(prefix="sim_nop7_") as tmp_str:
        sb = Path(tmp_str).resolve()
        ctx = populate_core_sandbox(sb)

        for mod in modules:
            plugin_file = mod / "audit_plugin.py"
            if plugin_file.is_file():
                spec = importlib.util.spec_from_file_location(f"plant_nop7_{mod.name}", str(plugin_file))
                if spec and spec.loader:
                    mod_obj = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(mod_obj)
                    planter = getattr(mod_obj, "plant_module_evidence", None)
                    if callable(planter):
                        planter(sb, ctx)

        manifest_target: Path
        if use_live_lean_no_p7 and LEAN_BIN.exists():
            manifest_target = LEAN_BIN
            # Verify compiled Lean binary rejects crypto-obliterate command emission and passes live-surgical
            bad_emit = run_cmd(
                [str(LEAN_BIN), "--emit-commands", "crypto-obliterate"], expect_rc=None
            )
            assert bad_emit.returncode != 0, (
                "EXCLUDE_P7 obliterate-lean must reject --emit-commands crypto-obliterate"
            )
            good_emit = run_cmd([str(LEAN_BIN), "--emit-commands", "live-surgical"], expect_rc=0)
            assert "P7_CryptographicKeyDestruction" not in good_emit.stdout, (
                "EXCLUDE_P7 --emit-commands live-surgical must omit P7_CryptographicKeyDestruction"
            )
            run_cmd(["zsh", "-n"], stdin_text=good_emit.stdout, expect_rc=0)
        else:
            manifest_target = sb.parent / f"manifest_no_p7_{sb.name}.json"
            manifest_target.write_text(
                json.dumps(_build_synthetic_no_p7_manifest(), indent=2), encoding="utf-8"
            )

        try:
            # 1. Validate 7-phase manifest strictly with --require-compiled-no-p7, and reject tampered manifest
            run_cmd(
                [sys.executable, str(VERIFY_LEAN_SCRIPT), "--require-compiled-no-p7", str(manifest_target)],
                expect_rc=0,
            )
            tampered_path = sb.parent / f"tampered_nop7_{sb.name}.json"
            tampered_obj = _build_synthetic_no_p7_manifest()
            tampered_obj["tiers"] = ["live-surgical", "crypto-obliterate"]
            tampered_path.write_text(json.dumps(tampered_obj), encoding="utf-8")
            try:
                run_cmd(
                    [sys.executable, str(VERIFY_LEAN_SCRIPT), "--require-compiled-no-p7", str(tampered_path)],
                    expect_rc=1,
                )
            finally:
                tampered_path.unlink(missing_ok=True)

            mod_flags: list[str] = []
            for mod in modules:
                mod_flags.extend(["--ablation-pack", str(mod)])

            # 1b. Regression check: runtime --exclude-p7 + --verify-lean against FULL 8-phase binary/manifest MUST succeed!
            if _lean_bin_is_full_profile():
                # Strict --require-compiled-no-p7 rejects FULL binary, while runtime --exclude-p7 accepts FULL binary!
                run_cmd(
                    [sys.executable, str(VERIFY_LEAN_SCRIPT), "--require-compiled-no-p7", str(LEAN_BIN)],
                    expect_rc=1,
                )
                run_cmd(
                    [
                        "zsh",
                        str(OBLITERATE_SCRIPT),
                        "--sandbox-root",
                        str(sb),
                        "--exclude-p7",
                        "--verify-lean",
                        str(LEAN_BIN),
                        *mod_flags,
                    ],
                    expect_rc=0,
                )
            if LEAN_NO_P7_BIN.exists():
                run_cmd(
                    [
                        "zsh",
                        str(OBLITERATE_SCRIPT),
                        "--sandbox-root",
                        str(sb),
                        "--exclude-p7",
                        "--verify-lean",
                        str(LEAN_NO_P7_BIN),
                        *mod_flags,
                    ],
                    expect_rc=0,
                )
                # Bare --verify-lean with --exclude-p7 auto-selects obliterate-lean-no-p7
                run_cmd(
                    [
                        "zsh",
                        str(OBLITERATE_SCRIPT),
                        "--sandbox-root",
                        str(sb),
                        "--exclude-p7",
                        "--verify-lean",
                        *mod_flags,
                    ],
                    expect_rc=0,
                )

            # 2. Snapshot pre-execution FileVault VEK and SEP Media Key bytes
            vek_path = sb / ".apfs_keybag" / "vek.key"
            sep_path = sb / ".sep_effaceable_storage" / "media_key.bin"
            orig_vek = vek_path.read_bytes()
            orig_sep = sep_path.read_bytes()

            # 3. Attempting --tier crypto-obliterate under EXCLUDE_P7 must hard-fail with exit 64 BEFORE P0
            run_cmd(
                [
                    "zsh",
                    str(OBLITERATE_SCRIPT),
                    "--sandbox-root",
                    str(sb),
                    "--verify-lean",
                    str(manifest_target),
                    "--tier",
                    "crypto-obliterate",
                    "--execute",
                    *mod_flags,
                ],
                expect_rc=64,
            )
            assert Path(ctx["payload_path"]).exists(), "Rejected crypto-obliterate must abort before P0"

            # 4. Execute EXCLUDE_P7 (defaults to live-surgical P0..P6) via stdin target path
            exec_res = run_cmd(
                [
                    "zsh",
                    str(OBLITERATE_SCRIPT),
                    "--sandbox-root",
                    str(sb),
                    "--verify-lean",
                    str(manifest_target),
                    "--execute",
                    "--prompt-stdin",
                    *mod_flags,
                ],
                stdin_text=ctx["payload_path"] + "\n",
                expect_rc=0,
            )
            assert "[Phase 7]" not in exec_res.stdout, "EXCLUDE_P7 execution must omit [Phase 7]"

            # 5. Container audit must PASS with 0 findings
            indicators = {
                "secrets": [ctx["secret"]],
                "filenames": [ctx["filename"]],
                "tokens": [ctx["filename"], Path(ctx["filename"]).stem],
            }
            rc_cont, rep_cont = run_auditor_json(sb, indicators, modules, container_only=True)
            assert rc_cont == 0 and rep_cont["finding_count"] == 0, (
                f"EXCLUDE_P7 container audit expected 0 findings, got: {rep_cont}"
            )

            # 6. FileVault VEK & SEP Media Keys AND benign neighbors must remain 100% intact!
            assert vek_path.is_file() and vek_path.read_bytes() == orig_vek, "VEK must remain intact"
            assert sep_path.is_file() and sep_path.read_bytes() == orig_sep, "SEP key must remain intact"
            assert Path(ctx["benign_sibling"]).exists(), "Benign sibling file must survive"
            print("  -> Confirmed: P7 excluded, crypto-obliterate rejected (rc=64), 0 container findings, VEK/SEP intact.")
        finally:
            if manifest_target != LEAN_BIN:
                manifest_target.unlink(missing_ok=True)


def check_live_ux_and_path_normalization() -> None:
    print("[Stage 7] Verifying ~/ tilde, quotes, Finder '\\ ' escapes, SUDO_USER, and dry-run UX...")
    # 1. Verify live-host dry-run footer banner & --skip-freespace-erase option (read-only preview)
    live_dry = run_cmd(
        ["zsh", str(OBLITERATE_SCRIPT), "--tier", "live-surgical", "--skip-freespace-erase"],
        expect_rc=0,
    )
    assert "[DRY-RUN PREVIEW ONLY]" in live_dry.stdout, "Missing [DRY-RUN PREVIEW ONLY] footer"
    assert "--execute --confirm-host-obliterate OBLITERATE-LIVE-HOST" in live_dry.stdout, (
        "Missing live execution confirmation guidance in dry-run footer"
    )
    assert "--skip-freespace-erase set" in live_dry.stdout, "Missing --skip-freespace-erase feedback"

    with tempfile.TemporaryDirectory(prefix="sim_ux_") as tmp_str:
        sb = Path(tmp_str).resolve()
        # Create two user homes ('alice' and 'tester') to prove SUDO_USER selects 'tester' ahead of 'alice'
        (sb / "Users" / "alice" / "Downloads").mkdir(parents=True, exist_ok=True)
        inv_home = sb / "Users" / "tester"
        dl_dir = inv_home / "Downloads"
        dl_dir.mkdir(parents=True, exist_ok=True)

        f_tilde = dl_dir / "tilde_target_item.txt"
        f_quoted = dl_dir / "Quoted Draft (2026).txt"
        f_escaped = dl_dir / "Finder Dragged File (1).txt"
        f_benign = dl_dir / "keep_benign_doc.txt"
        for f in (f_tilde, f_quoted, f_escaped, f_benign):
            f.write_text(f"CONTENT:{f.name}\n", encoding="utf-8")

        # Also plant a QuarantineEventsV2 row for an already-deleted file 'Already Gone Doc.txt'
        q_db = inv_home / "Library" / "Preferences" / "com.apple.LaunchServices.QuarantineEventsV2"
        create_wal_sqlite_fixture(
            q_db,
            "CREATE TABLE LSQuarantineEvent (id TEXT PRIMARY KEY, title TEXT);",
            "INSERT INTO LSQuarantineEvent VALUES (?, ?);",
            [
                ("KEEP-1", "keep_benign_doc.txt"),
                ("GONE-2", "Already Gone Doc.txt"),
            ],
        )

        # Feed all 4 path styles via stdin with SUDO_USER=tester
        stdin_targets = "\n".join(
            [
                "~/Downloads/tilde_target_item.txt",
                "'~/Downloads/Quoted Draft (2026).txt'",
                r"~/Downloads/Finder\ Dragged\ File\ \(1\).txt",
                r"~/Downloads/Already\ Gone\ Doc.txt",
            ]
        ) + "\n"

        env = dict(os.environ)
        env["SUDO_USER"] = "tester"
        proc = subprocess.run(
            [
                "zsh",
                str(OBLITERATE_SCRIPT),
                "--sandbox-root",
                str(sb),
                "--tier",
                "live-surgical",
                "--execute",
                "--prompt-stdin",
            ],
            input=stdin_targets,
            text=True,
            capture_output=True,
            env=env,
            check=False,
        )
        assert proc.returncode == 0, f"UX normalization run failed:\n{proc.stdout}\n{proc.stderr}"

        # Assert [INFO] line emitted for the already-deleted explicit target path
        assert "Explicit target path not present on disk" in proc.stdout, (
            f"Expected [INFO] feedback for missing target, got:\n{proc.stdout}"
        )

        # Assert tilde, quoted, and Finder-escaped files were all resolved & removed, while benign survived
        assert not f_tilde.exists(), "Tilde ~/ path was not removed"
        assert not f_quoted.exists(), "Single-quoted path was not removed"
        assert not f_escaped.exists(), "Finder backslash-escaped path was not removed"
        assert f_benign.exists(), "Benign sibling file was mistakenly removed"

        # Assert missing file's unescaped basename token still surgically excised GONE-2 from SQLite!
        conn = sqlite3.connect(f"file:{q_db}?mode=ro&immutable=1", uri=True)
        rows = conn.execute("SELECT id FROM LSQuarantineEvent;").fetchall()
        conn.close()
        assert rows == [("KEEP-1",)], f"Expected GONE-2 excised and KEEP-1 preserved, got {rows}"
        print("  -> Confirmed: ~/, quotes, '\\ ' escapes, missing-path [INFO] + token ablation, and SUDO_USER all verified.")


def check_high_cardinality_sqlite_ast_and_tcc() -> None:
    print("[Stage 8] Verifying 65-column x 120-token SQLite function matcher & TCC graceful skip...")
    helpers_py = REPO_ROOT / "scripts" / "sanitize_helpers.py"
    with tempfile.TemporaryDirectory(prefix="sim_wide_sql_") as tmp_str:
        tmp = Path(tmp_str).resolve()
        wide_db = tmp / "knowledgeC.db"
        col_defs = ", ".join(
            ["Z_PK INTEGER PRIMARY KEY"] + [f"ZCOL_{i:02d} BLOB" for i in range(1, 65)]
        )
        placeholders = ", ".join(["?"] * 65)
        conn = sqlite3.connect(str(wide_db))
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute(f"CREATE TABLE ZOBJECT ({col_defs});")

        benign_row = [1] + [f"benign_val_{i}" for i in range(1, 65)]
        target_utf8_row = [2] + [None] * 62 + ["deep_needle_token_097", "tail"]
        target_utf16_row = [3] + [None] * 63 + ["deep_needle_token_114".encode("utf-16-le")]
        conn.execute(f"INSERT INTO ZOBJECT VALUES ({placeholders});", benign_row)
        conn.execute(f"INSERT INTO ZOBJECT VALUES ({placeholders});", target_utf8_row)
        conn.execute(f"INSERT INTO ZOBJECT VALUES ({placeholders});", target_utf16_row)
        conn.commit()
        conn.close()

        # 120 tokens x 65 columns = 7,800 column-token pairs (15,600 under legacy OR-tree!)
        tokens = [f"deep_needle_token_{i:03d}" for i in range(120)]
        nul_payload = "\0".join([str(wide_db), str(tmp), "0", "0", *tokens]) + "\0"
        res = run_cmd([sys.executable, str(helpers_py), "sanitize-sqlite"], stdin_text=nul_payload, expect_rc=0)
        parsed = json.loads(res.stdout)
        assert parsed["status"] == "sanitized" and parsed["deleted_rows"] == 2
        assert parsed["freelist_count"] == 0 and parsed["journal_mode"] == "delete"

        raw_after = wide_db.read_bytes()
        assert b"deep_needle_token_097" not in raw_after
        assert "deep_needle_token_114".encode("utf-16-le") not in raw_after

        vconn = sqlite3.connect(f"file:{wide_db}?mode=ro&immutable=1", uri=True)
        surviving = vconn.execute("SELECT Z_PK, ZCOL_01 FROM ZOBJECT;").fetchall()
        vconn.close()
        assert surviving == [(1, "benign_val_1")], f"Expected benign wide row preserved, got {surviving}"

        # Simulate TCC-locked DB in live-host mode (sandbox_root == "") -> must return skipped_permission (rc=0)
        tcc_db = tmp / "tcc_locked.db"
        tcc_db.write_bytes(raw_after)
        tcc_db.chmod(0o000)
        try:
            if os.geteuid() != 0:
                tcc_nul = "\0".join([str(tcc_db), "", "0", "0", "deep_needle_token_001"]) + "\0"
                tcc_res = run_cmd(
                    [sys.executable, str(helpers_py), "sanitize-sqlite"],
                    stdin_text=tcc_nul,
                    expect_rc=0,
                )
                assert json.loads(tcc_res.stdout)["status"] == "skipped_permission"
        finally:
            tcc_db.chmod(0o600)
        print("  -> Confirmed: 65-col x 120-token table sanitized (O(1) AST depth), UTF-16LE blob excised, TCC skip verified.")


def check_permissions_ownership_and_log_skeletons() -> None:
    print("[Stage 9] Verifying 0644 mode/UID/GID preservation & ~/Library/Logs/<App>/ skeleton survival...")
    scripts_dir = REPO_ROOT / "scripts"
    if str(scripts_dir) not in sys.path:
        sys.path.insert(0, str(scripts_dir))
    import sanitize_helpers  # noqa: PLC0415

    with tempfile.TemporaryDirectory(prefix="sim_perms_") as tmp_str:
        sb = Path(tmp_str).resolve()
        ctx = populate_core_sandbox(sb)
        uhome = Path(ctx["user_home"])

        # Set explicit 0644 permissions on SQLite DB, bplist00, .jsonl, and .log.gz (verifying umask 077 does not clobber to 0600)
        tracked_files = [
            Path(ctx["quarantine_db"]),
            Path(ctx["knowledge_db"]),
            Path(ctx["recent_plist"]),
            Path(ctx["jsonl_log"]),
            Path(ctx["gz_log"]),
        ]
        for tf in tracked_files:
            os.chmod(tf, 0o644)

        orig_uid = os.getuid()
        orig_gid = os.getgid()

        run_cmd(
            [
                "zsh",
                str(OBLITERATE_SCRIPT),
                "--sandbox-root",
                str(sb),
                "--tier",
                "live-surgical",
                "--execute",
                "--prompt-stdin",
            ],
            stdin_text=ctx["payload_path"] + "\n",
            expect_rc=0,
        )

        for tf in tracked_files:
            st = tf.stat()
            actual_mode = stat.S_IMODE(st.st_mode)
            assert actual_mode == 0o644, (
                f"Expected 0o644 preserved on {tf.name}, got {oct(actual_mode)}"
            )
            assert st.st_uid == orig_uid and st.st_gid == orig_gid

        # Unit-verify _capture_stat + _restore_stat invokes os.chmod and os.chown with exact (uid, gid, mode)
        chown_calls: list[tuple[str, int, int]] = []
        real_chown = sanitize_helpers.os.chown
        probe_file = sb / "probe_owner.bin"
        probe_file.write_bytes(b"abc")
        os.chmod(probe_file, 0o640)
        try:
            sanitize_helpers.os.chown = lambda p, u, g: chown_calls.append((str(p), u, g))  # type: ignore[assignment]
            sanitize_helpers._restore_stat(probe_file, (501, 20, 0o644))
        finally:
            sanitize_helpers.os.chown = real_chown  # type: ignore[assignment]
        assert stat.S_IMODE(probe_file.stat().st_mode) == 0o644
        assert chown_calls == [(str(probe_file), 501, 20)]

    # Verify blunt P4 log sweep removes log files while keeping ~/Library/Logs/<App>/ directory skeletons
    with tempfile.TemporaryDirectory(prefix="sim_logs_skel_") as tmp_str2:
        sb2 = Path(tmp_str2).resolve()
        ctx2 = populate_core_sandbox(sb2)
        kb_dir = Path(ctx2["user_home"]) / "Library" / "Logs" / "Keybase"
        kb_dir.mkdir(parents=True, exist_ok=True)
        kb_log = kb_dir / "keybase.service.log"
        kb_log.write_text("service started\n", encoding="utf-8")

        run_cmd(
            [
                "zsh",
                str(OBLITERATE_SCRIPT),
                "--sandbox-root",
                str(sb2),
                "--tier",
                "live-surgical",
                "--execute",
            ],
            expect_rc=0,
        )
        assert kb_dir.is_dir(), "Expected ~/Library/Logs/Keybase/ directory skeleton preserved"
        assert not kb_log.exists(), "Expected log file inside ~/Library/Logs/Keybase/ unlinked"
        print("  -> Confirmed: 0644 mode & UID/GID preserved across SQLite/plist/logs, and log directory skeletons intact.")


def run_module_standalone_tests(modules: list[Path]) -> None:
    for mod in modules:
        for test_script in sorted(mod.glob("test_*.py")):
            print(f"[Ablation Pack Test] Executing {test_script.name}...")
            run_cmd([sys.executable, str(test_script)], expect_rc=0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="macOS multi-layer secret erasure & surgical ablation sandbox test suite."
    )
    parser.add_argument(
        "--ablation-pack",
        "--module",
        action="append",
        default=[],
        dest="modules",
        help="Optional surgical ablation / elective module directory (repeatable).",
    )
    parser.add_argument(
        "--exclude-p7",
        action="store_true",
        help="Test against a compile-time EXCLUDE_P7 build (P0..P6 only; VEK & SEP keys preserved).",
    )
    args = parser.parse_args(argv)

    exclude_p7_mode = args.exclude_p7 or os.environ.get("EXCLUDE_P7") == "1"

    module_paths = [Path(m).resolve() for m in args.modules]
    for mp in module_paths:
        if not mp.is_dir():
            print(f"[ERROR] Ablation pack directory does not exist: {mp}", file=sys.stderr)
            return 2

    check_syntax_and_guards(exclude_p7=exclude_p7_mode)
    check_stage3_sqlite_without_vacuum()
    check_live_ux_and_path_normalization()
    check_high_cardinality_sqlite_ast_and_tcc()
    check_permissions_ownership_and_log_skeletons()

    if exclude_p7_mode:
        check_exclude_p7_profile([], use_live_lean_no_p7=True)
        if module_paths:
            check_exclude_p7_profile(module_paths, use_live_lean_no_p7=True)
    else:
        run_end_to_end_pipeline([])
        check_surgical_benign_preservation()
        check_exclude_p7_profile([], use_live_lean_no_p7=False)
        if module_paths:
            run_end_to_end_pipeline(module_paths)
            check_exclude_p7_profile(module_paths, use_live_lean_no_p7=False)
            run_module_standalone_tests(module_paths)

    print("\n[SIMULATION PASS] All stages verified with 0 residual findings and 100% benign precision.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
