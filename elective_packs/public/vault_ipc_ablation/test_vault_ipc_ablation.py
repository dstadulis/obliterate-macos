#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Comprehensive Adversarial Verification Suite for `elective_packs/public/vault_ipc_ablation/`.

Demonstrates the 4 pillars of Surgical Forensic Ablation inside an isolated sandbox:
  - Stage 1 (Static & Manifest Contracts): `zsh -n ablation.zsh` & manifest schema validation.
  - Stage 2 (Naive `rm` Failure — `FN > 0`): Unlinking only the staged file fails across
    8 binary carver vectors (`bplist00` AST/slack, `.jsonl`, `.jsonl.gz`, SQLite WAL/pages,
    `.xattr` sidecar, UNIX IPC socket, and APFS CoW/snapshot pools).
  - Stage 3 (Blunt `rm -rf` Precision Failure — `FP = 6, Precision < 1.0`): Deleting the
    `VaultAgent` directory and `.plist` eliminates target taint BUT destroys all 6 co-resident
    benign tenant records (`TN = 0, FP = 6`).
  - Stage 4 (Shallow Sub-File Deletion Failure — `FN > 0`): SQLite `DELETE` without `VACUUM`
    and in-place `bplist00` slack retention fail raw binary page / string-table carving even
    when logical SQL/plist queries appear empty!
  - Stage 5 (Verified Surgical Ablation — `TP=8, FP=0, TN=6, FN=0`): Executing
    `obliterate.zsh --ablation-pack elective_packs/public/vault_ipc_ablation` achieves
    **Precision = 1.000, Recall = 1.000, Accuracy = 1.000** (`0` forensic findings + `100%`
    bit-verified survival of every co-resident benign tenant record).
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent
REPO_ROOT = next(
    p for p in PACK_DIR.parents if (p / "scripts").is_dir() and (p / "Makefile").is_file()
)

if str(PACK_DIR) not in sys.path:
    sys.path.insert(0, str(PACK_DIR))

import audit_plugin  # noqa: E402

SYNTHETIC_SEED = audit_plugin.DEFAULT_SYNTHETIC_SEED
PAYLOAD_FILENAME = audit_plugin.DEFAULT_PAYLOAD_NAME


def _setup_sandbox(sb: Path) -> tuple[Path, Path, dict[str, list[str]]]:
    uhome = sb / "Users" / "tester"
    (uhome / "Downloads").mkdir(parents=True, exist_ok=True)
    (uhome / "Library" / "Preferences").mkdir(parents=True, exist_ok=True)
    (sb / ".fseventsd").mkdir(parents=True, exist_ok=True)
    (sb / ".apfs_keybag").mkdir(parents=True, exist_ok=True)
    (sb / ".apfs_keybag" / "vek_state.json").write_text(
        json.dumps({"filevault": True, "vek_intact": True, "sep_media_key_intact": True}),
        encoding="utf-8",
    )

    payload_path = uhome / "Downloads" / PAYLOAD_FILENAME
    audit_plugin.plant_module_evidence(
        sb,
        {
            "user_home": str(uhome),
            "secret": SYNTHETIC_SEED,
            "filename": PAYLOAD_FILENAME,
            "payload_path": str(payload_path),
        },
    )

    # Plant host QuarantineEventsV2 with BOTH a benign row and a target tainted row!
    qdb = uhome / "Library" / "Preferences" / "com.apple.LaunchServices.QuarantineEventsV2"
    conn = sqlite3.connect(str(qdb))
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute(
            "CREATE TABLE LSQuarantineEvent ("
            "LSQuarantineEventIdentifier TEXT PRIMARY KEY, "
            "LSQuarantineAgentBundleIdentifier TEXT, "
            "LSQuarantineDataURLString TEXT);"
        )
        conn.execute(
            "INSERT INTO LSQuarantineEvent VALUES (?, ?, ?);",
            ("EVT-BENIGN-01", "com.apple.Safari", "https://developer.apple.com/documentation/security"),
        )
        conn.execute(
            "INSERT INTO LSQuarantineEvent VALUES (?, ?, ?);",
            ("EVT-VAULT-99", "com.acme.vault-agent", f"vault-ipc://{audit_plugin.TARGET_SESSION_ID}/{PAYLOAD_FILENAME}"),
        )
        conn.commit()
    finally:
        conn.close()

    with gzip.open(sb / ".fseventsd" / "0000000000000099", "wb") as gz:
        gz.write(
            b"2SLD\x00\x00\x00\x01"
            + f"Users/tester/Library/Application Support/VaultAgent/staging/{audit_plugin.TARGET_SESSION_ID}.keybundle\x00".encode("utf-8")
        )

    indicators = {
        "secrets": [SYNTHETIC_SEED],
        "filenames": [PAYLOAD_FILENAME],
        "tokens": [audit_plugin.TARGET_SESSION_ID, PAYLOAD_FILENAME],
    }
    return uhome, payload_path, indicators


def _is_exclude_p7_active() -> bool:
    if "--exclude-p7" in sys.argv:
        return True
    if os.environ.get("EXCLUDE_P7") == "1" or os.environ.get("OBLITERATE_COMPILE_EXCLUDE_P7") == "1":
        return True
    lean_bin = REPO_ROOT / "lean" / ".lake" / "build" / "bin" / "obliterate-lean"
    if lean_bin.is_file() and os.access(lean_bin, os.X_OK):
        proc = subprocess.run([str(lean_bin), "--emit-json"], capture_output=True, text=True, check=False)
        if proc.returncode == 0 and '"compile_time_exclude_p7": true' in proc.stdout:
            return True
    return False


def _run_obliterate(
    sb: Path,
    payload_path: Path,
    execute: bool,
    tier: str | None = None,
    exclude_p7: bool = False,
) -> subprocess.CompletedProcess[str]:
    script = REPO_ROOT / "scripts" / "obliterate.zsh"
    effective_excl = exclude_p7 or _is_exclude_p7_active()
    effective_tier = tier or ("live-surgical" if effective_excl else "crypto-obliterate")

    r_fd, w_fd = os.pipe()
    try:
        os.write(w_fd, (str(payload_path) + "\n").encode("utf-8"))
        os.close(w_fd)
        w_fd = -1

        cmd = [
            "zsh",
            str(script),
            "--sandbox-root",
            str(sb),
            "--tier",
            effective_tier,
            "--ablation-pack",
            str(PACK_DIR),
            "--target-path-fd",
            str(r_fd),
        ]
        if effective_excl:
            cmd.append("--exclude-p7")
        cmd.append("--execute" if execute else "--dry-run")
        return subprocess.run(
            cmd,
            text=True,
            capture_output=True,
            pass_fds=(r_fd,),
            check=False,
        )
    finally:
        if w_fd >= 0:
            os.close(w_fd)
        os.close(r_fd)


def main() -> int:
    print("========================================================================")
    print(" PUBLIC SURGICAL ABLATION SUITE: vault_ipc_ablation (Precision & Depth)")
    print("========================================================================")

    # Stage 1: Static syntax & manifest check
    subprocess.run(["zsh", "-n", str(PACK_DIR / "ablation.zsh")], check=True)
    subprocess.run(["zsh", "-n", str(PACK_DIR / "module.zsh")], check=True)
    subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "scripts" / "verify_lean_manifest.py"),
            "--quiet",
            "--ablation-pack",
            str(PACK_DIR),
        ],
        check=True,
    )
    print("[PASS] Stage 1: ablation.zsh / module.zsh syntax & manifest contract verified")

    # Stage 2: Naive POSIX `rm` fails across all 8 Vault IPC persistence surfaces
    with tempfile.TemporaryDirectory(prefix="vault_naive_rm_") as tmp:
        sb = Path(tmp)
        uhome, payload_path, indicators = _setup_sandbox(sb)

        pf = subprocess.run(
            ["zsh", str(REPO_ROOT / "scripts" / "preflight_check.zsh"), "--sandbox-root", str(sb), "--ablation-pack", str(PACK_DIR)],
            capture_output=True,
            text=True,
            check=True,
        )
        assert PAYLOAD_FILENAME not in pf.stdout, "Preflight leaked sensitive filename!"

        dry = _run_obliterate(sb, payload_path, execute=False)
        assert dry.returncode == 0 and payload_path.exists(), "Dry-run must not mutate target files!"

        payload_path.unlink()
        m_naive = audit_plugin.evaluate_ablation_metrics(sb, indicators, uhome)
        assert m_naive["FN"] == 8, f"Expected all 8 Vault surfaces to fail naive rm, got: {m_naive}"
        assert m_naive["recall"] == 0.0
        print(f"[PASS] Stage 2: Naive `rm` failed across {len(m_naive['target_findings'])} artifacts (Recall={m_naive['recall']:.3f}, FN={m_naive['FN']})")

    # Stage 3: Blunt `rm -rf VaultAgent` + plist removal fails precision (destroys benign tenants!)
    with tempfile.TemporaryDirectory(prefix="vault_blunt_wipe_") as tmp:
        sb = Path(tmp)
        uhome, payload_path, indicators = _setup_sandbox(sb)

        payload_path.unlink()
        shutil.rmtree(uhome / "Library" / "Application Support" / "VaultAgent")
        (uhome / "Library" / "Preferences" / "com.acme.vault-agent.plist").unlink()

        m_blunt = audit_plugin.evaluate_ablation_metrics(sb, indicators, uhome)
        assert m_blunt["FP"] == 6 and m_blunt["TN"] == 0, f"Blunt wipe must fail all 6 benign checks: {m_blunt}"
        assert m_blunt["precision"] < 1.0
        print(f"[PASS] Stage 3: Blunt `rm -rf` rejected for collateral damage (FP={m_blunt['FP']}/6 benign surfaces destroyed, Precision={m_blunt['precision']:.3f})")

    # Stage 4: Shallow sub-file deletion (SQLite DELETE without VACUUM + uncompacted bplist slack)
    with tempfile.TemporaryDirectory(prefix="vault_shallow_subfile_") as tmp:
        sb = Path(tmp)
        uhome, _payload_path, indicators = _setup_sandbox(sb)

        vault_db = uhome / "Library" / "Application Support" / "VaultAgent" / "db" / "vault_registry.sqlite"
        conn = sqlite3.connect(str(vault_db))
        try:
            conn.execute("PRAGMA secure_delete = OFF;")
            conn.execute("DELETE FROM vault_sessions WHERE session_id = ?;", (audit_plugin.TARGET_SESSION_ID,))
            conn.execute("DELETE FROM ipc_staging_leases WHERE session_id = ?;", (audit_plugin.TARGET_SESSION_ID,))
            conn.commit()
            logical_cnt = conn.execute(
                "SELECT COUNT(*) FROM vault_sessions WHERE session_id = ?;", (audit_plugin.TARGET_SESSION_ID,)
            ).fetchone()[0]
            assert logical_cnt == 0
        finally:
            conn.close()

        # Simulate plist rewrite that cleared logical keys but left dead slack bytes appended at tail
        plist_path = uhome / "Library" / "Preferences" / "com.acme.vault-agent.plist"
        import plistlib

        clean_pl = plistlib.dumps({"WorkspaceProfile": audit_plugin.BENIGN_WORKSPACE_PROFILE}, fmt=plistlib.FMT_BINARY)
        plist_path.write_bytes(clean_pl + b"\x00SLACK:" + SYNTHETIC_SEED.encode("utf-8"))

        shallow_findings = audit_plugin.audit_scan(sb, indicators)
        shallow_vecs = {f["vector"] for f in shallow_findings}
        assert "vault_ipc_bplist_ast_or_slack" in shallow_vecs, f"Missed bplist slack: {shallow_vecs}"
        assert (
            "vault_ipc_sqlite_raw_page_or_freelist" in shallow_vecs
            or "vault_ipc_sqlite_wal_sidecar" in shallow_vecs
        ), f"Missed un-vacuumed SQLite raw page / WAL: {shallow_vecs}"
        print("[PASS] Stage 4: Shallow SQLite `DELETE` (SQL count=0) & uncompacted `bplist00` slack caught by raw binary carver")

    # Stage 5: Full verified Surgical Forensic Ablation -> TP=8, FP=0, TN=6, FN=0!
    with tempfile.TemporaryDirectory(prefix="vault_surgical_full_") as tmp:
        sb = Path(tmp)
        uhome, payload_path, indicators = _setup_sandbox(sb)

        res = _run_obliterate(sb, payload_path, execute=True)
        assert res.returncode == 0, f"Surgical obliteration failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"

        metrics = audit_plugin.evaluate_ablation_metrics(sb, indicators, uhome)
        assert metrics["FN"] == 0 and len(metrics["target_findings"]) == 0, (
            f"Residual target findings after surgical ablation: {metrics['target_findings']}"
        )
        assert metrics["FP"] == 0 and metrics["TN"] == 6, (
            f"Collateral loss in co-resident benign tenant state: {metrics['benign_checks']}"
        )
        assert metrics["precision"] == 1.0 and metrics["recall"] == 1.0 and metrics["accuracy"] == 1.0

        # Also verify host QuarantineEventsV2 preserved the benign Safari row while excising Vault row!
        qdb = uhome / "Library" / "Preferences" / "com.apple.LaunchServices.QuarantineEventsV2"
        conn = sqlite3.connect(f"file:{qdb}?mode=ro", uri=True)
        qrows = conn.execute("SELECT LSQuarantineEventIdentifier FROM LSQuarantineEvent;").fetchall()
        conn.close()
        assert qrows == [("EVT-BENIGN-01",)], f"Expected host benign quarantine row preserved, got: {qrows}"

        print(
            f"[PASS] Stage 5: Surgical Ablation achieved TP={metrics['TP']}, FP={metrics['FP']}, "
            f"TN={metrics['TN']}, FN={metrics['FN']} "
            f"(Precision={metrics['precision']:.3f}, Recall={metrics['recall']:.3f}, Accuracy={metrics['accuracy']:.3f})"
        )

    # Stage 6: EXCLUDE_P7 Profile Verification (rejects crypto-obliterate exit 64 & preserves host VEK/SEP keys)
    with tempfile.TemporaryDirectory(prefix="vault_exclude_p7_") as tmp:
        sb = Path(tmp)
        uhome, payload_path, indicators = _setup_sandbox(sb)

        rej = _run_obliterate(sb, payload_path, execute=True, tier="crypto-obliterate", exclude_p7=True)
        assert rej.returncode == 64, f"Expected exit 64 rejecting crypto-obliterate under --exclude-p7, got {rej.returncode}"
        assert payload_path.exists(), "Rejected --tier crypto-obliterate must abort prior to P0!"

        res_no_p7 = _run_obliterate(sb, payload_path, execute=True, tier="live-surgical", exclude_p7=True)
        assert res_no_p7.returncode == 0, f"exclude-p7 live-surgical failed: {res_no_p7.stderr}"

        m_no_p7 = audit_plugin.evaluate_ablation_metrics(sb, indicators, uhome)
        assert m_no_p7["FN"] == 0 and m_no_p7["FP"] == 0 and m_no_p7["TN"] == 6

        keybag_file = sb / ".apfs_keybag" / "vek_state.json"
        assert keybag_file.is_file(), "EXCLUDE_P7 must preserve .apfs_keybag/vek_state.json!"
        kb_state = json.loads(keybag_file.read_text(encoding="utf-8"))
        assert kb_state.get("vek_intact") is True and kb_state.get("sep_media_key_intact") is True, (
            f"EXCLUDE_P7 destroyed host disk keys: {kb_state}"
        )
        print("[PASS] Stage 6: EXCLUDE_P7 rejected `crypto-obliterate` (exit 64) & preserved host FileVault/SEP keys with 0 container findings")

    print("========================================================================")
    print(" [VERIFIED] Public Pack `vault_ipc_ablation` Passed All 6 Stages")
    print("========================================================================")
    return 0


if __name__ == "__main__":
    sys.exit(main())
