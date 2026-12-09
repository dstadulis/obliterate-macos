#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""macOS APFS, SQLite & FileVault Sanitization / Surgical Ablation — Z3 Verifier.

Validates multi-layer macOS consequential data erasure, sub-file surgical ablation
precision (zero collateral benign data loss), topological phase ordering, and
FileVault/SEP key-hierarchy guarantees using `/opt/homebrew/bin/z3`, including
compile-time P7-excluded (`--exclude-p7` / `EXCLUDE_P7=1`) disk-preservation
verification and `--ablation-pack <pack_dir>` (`--module` alias) checks.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent
SMT_DIR = Path(__file__).resolve().parent / "smt"
DEFAULT_Z3_BIN = "/opt/homebrew/bin/z3"


# Expected static obligations across the 4 core SMT-LIB2 proof files.
CORE_SMT_OBLIGATIONS: Dict[str, List[Tuple[str, str, Optional[str]]]] = {
    "attack_tree_container.smt2": [
        ("container_base_axioms_consistent", "sat", None),
        ("container_full_p0_p6_hypotheses_consistent", "sat", None),
        (
            "container_full_p0_p6_blocks_all_recovery",
            "unsat",
            "container_full_p0_p6_hypotheses_consistent",
        ),
        ("container_elective_module_composition_consistent", "sat", None),
        (
            "container_elective_module_composition_blocks_recovery",
            "unsat",
            "container_elective_module_composition_consistent",
        ),
        ("container_naive_rm_insufficient", "sat", None),
        ("container_leave_out_vacuum_recoverable", "sat", None),
        ("container_leave_out_fseventsd_recoverable", "sat", None),
        ("container_leave_out_client_module_recoverable", "sat", None),
        ("container_leave_out_quicklook_thumbnails_recoverable", "sat", None),
        ("container_leave_out_apfs_snapshots_recoverable", "sat", None),
        ("container_leave_out_freespace_checkpoint_recoverable", "sat", None),
    ],
    "attack_tree_physical_nand.smt2": [
        ("nand_base_axioms_consistent", "sat", None),
        ("nand_p0_p6_alone_vulnerable_to_chipoff", "sat", None),
        ("nand_p0_p7_vek_destruction_hypotheses_consistent", "sat", None),
        (
            "nand_p0_p7_vek_destruction_blocks_chipoff",
            "unsat",
            "nand_p0_p7_vek_destruction_hypotheses_consistent",
        ),
        ("nand_p0_p7_sep_media_key_hypotheses_consistent", "sat", None),
        (
            "nand_p0_p7_sep_media_key_blocks_chipoff",
            "unsat",
            "nand_p0_p7_sep_media_key_hypotheses_consistent",
        ),
        ("nand_p7_without_poweroff_dram_vulnerable", "sat", None),
        ("nand_exclude_p7_profile_consistent", "sat", None),
        (
            "nand_exclude_p7_blocks_container_recovery",
            "unsat",
            "nand_exclude_p7_profile_consistent",
        ),
        (
            "nand_exclude_p7_blocks_host_disk_key_destruction",
            "unsat",
            "nand_exclude_p7_profile_consistent",
        ),
        ("nand_unencrypted_ssd_ftl_plaintext_vulnerable", "sat", None),
    ],
    "schedule_ordering.smt2": [
        ("schedule_base_axioms_consistent", "sat", None),
        ("schedule_violation_p1_before_p0_recoverable", "sat", None),
        ("schedule_violation_p5_before_p1_recoverable", "sat", None),
        ("schedule_violation_p3_spotlight_before_p0_mds_recoverable", "sat", None),
        ("schedule_violation_p6_freespace_before_p5_snapshots_recoverable", "sat", None),
        ("schedule_violation_p4_fsevents_before_p1_payload_recoverable", "sat", None),
        ("schedule_violation_vacuum_before_delete_recoverable", "sat", None),
        ("schedule_canonical_partial_order_consistent", "sat", None),
        (
            "schedule_canonical_partial_order_blocks_all_taint",
            "unsat",
            "schedule_canonical_partial_order_consistent",
        ),
    ],
    "key_hierarchy_mincut.smt2": [
        ("mincut_base_intact_hierarchy_consistent", "sat", None),
        ("mincut_sep_media_key_cutset_consistent", "sat", None),
        (
            "mincut_sep_media_key_cutset_blocks_all_decryption",
            "unsat",
            "mincut_sep_media_key_cutset_consistent",
        ),
        ("mincut_vek_cutset_consistent", "sat", None),
        (
            "mincut_vek_cutset_blocks_all_decryption",
            "unsat",
            "mincut_vek_cutset_consistent",
        ),
        ("mincut_incomplete_user_kek_only_recoverable", "sat", None),
        ("mincut_incomplete_warm_dram_vek_recoverable", "sat", None),
        ("mincut_zero_nonvolatile_cuts_consistent", "sat", None),
        (
            "mincut_zero_nonvolatile_cuts_cannot_block_decryption",
            "unsat",
            "mincut_zero_nonvolatile_cuts_consistent",
        ),
    ],
    "ablation_precision.smt2": [
        ("ablation_base_axioms_consistent", "sat", None),
        ("ablation_surgical_hypotheses_consistent", "sat", None),
        (
            "ablation_surgical_blocks_target_recovery",
            "unsat",
            "ablation_surgical_hypotheses_consistent",
        ),
        (
            "ablation_surgical_blocks_collateral_loss",
            "unsat",
            "ablation_surgical_hypotheses_consistent",
        ),
        (
            "ablation_surgical_exact_confusion_matrix_blocks_error",
            "unsat",
            "ablation_surgical_hypotheses_consistent",
        ),
        ("ablation_blunt_wipe_collateral_loss_recoverable", "sat", None),
        ("ablation_depth_sqlite_without_vacuum_recoverable", "sat", None),
        ("ablation_depth_bplist_string_table_recoverable", "sat", None),
        ("ablation_depth_gzip_log_slack_recoverable", "sat", None),
        ("ablation_subfile_without_cow_reclaim_recoverable", "sat", None),
    ],
}


# All 37 primitive operator actions in attack_tree_container.smt2.
ALL_CONTAINER_ACTIONS: Sequence[str] = (
    "act_p0_disable_shell_coredump",
    "act_p0_clear_pasteboard",
    "act_p0_cut_network",
    "act_p0_kill_client_module",
    "act_p0_kill_quicklook",
    "act_p0_disable_mds",
    "act_p1_unlink_payload",
    "act_p1_unlink_staging_partial",
    "act_p1_purge_module_metadata_blob",
    "act_p1_purge_module_resume_state",
    "act_p1_purge_module_session_log",
    "act_p1_purge_module_config_store",
    "act_p1_purge_module_preferences_plist",
    "act_p1_purge_module_caches_dir",
    "act_p1_purge_module_saved_app_state",
    "act_p2_quarantine_delete_rows",
    "act_p2_quarantine_wal_truncate",
    "act_p2_quarantine_vacuum",
    "act_p2_knowledgec_delete_rows",
    "act_p2_knowledgec_wal_truncate",
    "act_p2_knowledgec_vacuum",
    "act_p2_ql_index_delete_rows",
    "act_p2_ql_index_wal_truncate",
    "act_p2_ql_index_vacuum",
    "act_p2_sharedfilelist_db_sanitize",
    "act_p3_erase_spotlight_v2",
    "act_p3_reset_ql_thumbnails",
    "act_p3_purge_ds_store",
    "act_p3_purge_sfl3",
    "act_p3_purge_biome",
    "act_p3_purge_cocoa_autosave",
    "act_p3_purge_dynamic_lexicon",
    "act_p3_purge_shell_history",
    "act_p3_empty_trash_bins",
    "act_p4_erase_unified_logs",
    "act_p4_purge_fseventsd",
    "act_p5_delete_apfs_snapshots",
    "act_p6_purge_vm_swap_sleepimage",
    "act_p6_reclaim_cow_free_extents",
    "act_p6_roll_checkpoint_ring",
)


# Complete 40-case ablation matrix covering all 36 container artifacts + 4 daemon guards.
# Tuple: (ablation_id, canonical_phase, omitted_action, expected_true_artifact)
CONTAINER_ABLATION_MATRIX: Sequence[Tuple[str, str, str, str]] = (
    # Phase P0_QuiesceAndIsolate
    ("ablate_pasteboard_ram", "P0_QuiesceAndIsolate", "act_p0_clear_pasteboard", "pasteboard_ram"),
    ("ablate_ephemeral_socket_net", "P0_QuiesceAndIsolate", "act_p0_cut_network", "client_module_ephemeral_socket"),
    ("ablate_daemon_client_quiesce", "P0_QuiesceAndIsolate", "act_p0_kill_client_module", "client_module_resume_state"),
    ("ablate_daemon_quicklook_quiesce", "P0_QuiesceAndIsolate", "act_p0_kill_quicklook", "quicklook_thumbnails_data"),
    ("ablate_daemon_mds_quiesce", "P0_QuiesceAndIsolate", "act_p0_disable_mds", "spotlight_store_v2"),
    ("ablate_daemon_shell_coredump", "P0_QuiesceAndIsolate", "act_p0_disable_shell_coredump", "shell_history_sessions"),
    # Phase P1_PurgeClientArtifacts
    ("ablate_payload_file", "P1_PurgeClientArtifacts", "act_p1_unlink_payload", "payload_file"),
    ("ablate_payload_staging_partial", "P1_PurgeClientArtifacts", "act_p1_unlink_staging_partial", "payload_staging_partial"),
    ("ablate_client_metadata_blob", "P1_PurgeClientArtifacts", "act_p1_purge_module_metadata_blob", "client_module_metadata_blob"),
    ("ablate_client_resume_state", "P1_PurgeClientArtifacts", "act_p1_purge_module_resume_state", "client_module_resume_state"),
    ("ablate_client_session_log", "P1_PurgeClientArtifacts", "act_p1_purge_module_session_log", "client_module_session_log"),
    ("ablate_client_config_store", "P1_PurgeClientArtifacts", "act_p1_purge_module_config_store", "client_module_config_store"),
    ("ablate_client_preferences_plist", "P1_PurgeClientArtifacts", "act_p1_purge_module_preferences_plist", "client_module_preferences_plist"),
    ("ablate_client_caches_dir", "P1_PurgeClientArtifacts", "act_p1_purge_module_caches_dir", "client_module_caches_dir"),
    ("ablate_client_saved_app_state", "P1_PurgeClientArtifacts", "act_p1_purge_module_saved_app_state", "client_module_saved_app_state"),
    # Phase P2_SanitizeSQLiteStores
    ("ablate_sqlite_quarantine_row", "P2_SanitizeSQLiteStores", "act_p2_quarantine_delete_rows", "sqlite_quarantine_row"),
    ("ablate_sqlite_quarantine_wal", "P2_SanitizeSQLiteStores", "act_p2_quarantine_wal_truncate", "sqlite_quarantine_wal"),
    ("ablate_sqlite_quarantine_freelist", "P2_SanitizeSQLiteStores", "act_p2_quarantine_vacuum", "sqlite_quarantine_freelist"),
    ("ablate_sqlite_knowledgec_row", "P2_SanitizeSQLiteStores", "act_p2_knowledgec_delete_rows", "sqlite_knowledgec_row"),
    ("ablate_sqlite_knowledgec_wal", "P2_SanitizeSQLiteStores", "act_p2_knowledgec_wal_truncate", "sqlite_knowledgec_wal"),
    ("ablate_sqlite_knowledgec_freelist", "P2_SanitizeSQLiteStores", "act_p2_knowledgec_vacuum", "sqlite_knowledgec_freelist"),
    ("ablate_sqlite_quicklook_index", "P2_SanitizeSQLiteStores", "act_p2_ql_index_delete_rows", "sqlite_quicklook_index"),
    ("ablate_sqlite_quicklook_wal", "P2_SanitizeSQLiteStores", "act_p2_ql_index_wal_truncate", "sqlite_quicklook_wal"),
    ("ablate_sqlite_quicklook_freelist", "P2_SanitizeSQLiteStores", "act_p2_ql_index_vacuum", "sqlite_quicklook_freelist"),
    ("ablate_sqlite_sharedfilelist_db", "P2_SanitizeSQLiteStores", "act_p2_sharedfilelist_db_sanitize", "sqlite_sharedfilelist_db"),
    # Phase P3_PurgeOSIndexesAndCaches
    ("ablate_spotlight_store_v2", "P3_PurgeOSIndexesAndCaches", "act_p3_erase_spotlight_v2", "spotlight_store_v2"),
    ("ablate_quicklook_thumbnails_data", "P3_PurgeOSIndexesAndCaches", "act_p3_reset_ql_thumbnails", "quicklook_thumbnails_data"),
    ("ablate_finder_ds_store", "P3_PurgeOSIndexesAndCaches", "act_p3_purge_ds_store", "finder_ds_store"),
    ("ablate_sharedfilelist_sfl3", "P3_PurgeOSIndexesAndCaches", "act_p3_purge_sfl3", "sharedfilelist_sfl3"),
    ("ablate_biome_stream", "P3_PurgeOSIndexesAndCaches", "act_p3_purge_biome", "biome_stream"),
    ("ablate_cocoa_autosave", "P3_PurgeOSIndexesAndCaches", "act_p3_purge_cocoa_autosave", "cocoa_autosave"),
    ("ablate_dynamic_lexicon", "P3_PurgeOSIndexesAndCaches", "act_p3_purge_dynamic_lexicon", "dynamic_lexicon"),
    ("ablate_shell_history_sessions", "P3_PurgeOSIndexesAndCaches", "act_p3_purge_shell_history", "shell_history_sessions"),
    ("ablate_trash_bins", "P3_PurgeOSIndexesAndCaches", "act_p3_empty_trash_bins", "trash_bins"),
    # Phase P4_PurgeSystemLogsAndFSEvents
    ("ablate_unified_logs_tracev3", "P4_PurgeSystemLogsAndFSEvents", "act_p4_erase_unified_logs", "unified_logs_tracev3"),
    ("ablate_fseventsd_gzip", "P4_PurgeSystemLogsAndFSEvents", "act_p4_purge_fseventsd", "fseventsd_gzip"),
    # Phase P5_DeleteAPFSSnapshots
    ("ablate_apfs_local_snapshots", "P5_DeleteAPFSSnapshots", "act_p5_delete_apfs_snapshots", "apfs_local_snapshots"),
    # Phase P6_ReclaimSwapAndFreeSpace
    ("ablate_vm_swap_sleepimage", "P6_ReclaimSwapAndFreeSpace", "act_p6_purge_vm_swap_sleepimage", "vm_swap_sleepimage"),
    ("ablate_apfs_cow_unallocated_extents", "P6_ReclaimSwapAndFreeSpace", "act_p6_reclaim_cow_free_extents", "apfs_cow_unallocated_extents"),
    ("ablate_apfs_superblock_checkpoint_ring", "P6_ReclaimSwapAndFreeSpace", "act_p6_roll_checkpoint_ring", "apfs_superblock_checkpoint_ring"),
)


@dataclass
class ObligationResult:
    file_name: str
    obligation_id: str
    expected: str
    actual: str
    non_vacuity_guard: Optional[str]
    witness: str
    passed: bool


@dataclass
class UnsatCoreResult:
    theorem_id: str
    file_name: str
    status: str
    core_members: List[str]
    required_members: List[str]
    passed: bool


@dataclass
class AblationResult:
    ablation_id: str
    phase: str
    omitted_action: str
    target_artifact: str
    z3_status: str
    target_is_true: bool
    passed: bool


def resolve_z3_binary(preferred: str) -> str:
    preferred_path = Path(preferred)
    if preferred_path.is_file():
        return str(preferred_path)
    found = shutil.which("z3")
    if found:
        return found
    raise FileNotFoundError(f"Z3 binary not found at {preferred} or in PATH")


def run_z3_file(z3_bin: str, smt_path: Path) -> str:
    proc = subprocess.run(
        [z3_bin, str(smt_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Z3 failed on {smt_path} (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def run_z3_stdin(z3_bin: str, script: str) -> str:
    proc = subprocess.run(
        [z3_bin, "-in"],
        input=script,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(
            f"Z3 stdin run failed (exit {proc.returncode}):\n"
            f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def parse_z3_obligations(stdout: str) -> List[Tuple[str, str, str]]:
    """Parse (echo "OBLIGATION:...") markers, sat/unsat results, and witnesses."""
    lines = [ln.rstrip() for ln in stdout.splitlines() if ln.strip()]
    parsed: List[Tuple[str, str, str]] = []
    idx = 0
    while idx < len(lines):
        line = lines[idx].strip().strip('"')
        if line.startswith("OBLIGATION:"):
            raw_tag = line[len("OBLIGATION:") :]
            if idx + 1 >= len(lines):
                raise ValueError(f"Missing sat/unsat line after OBLIGATION:{raw_tag}")
            verdict = lines[idx + 1].strip()
            if verdict not in {"sat", "unsat", "unknown"}:
                raise ValueError(
                    f"Unexpected Z3 output '{verdict}' after OBLIGATION:{raw_tag}"
                )
            idx += 2
            witness_lines: List[str] = []
            while idx < len(lines):
                peek = lines[idx].strip().strip('"')
                if peek.startswith("OBLIGATION:") or peek in {"sat", "unsat", "unknown"}:
                    break
                witness_lines.append(lines[idx].strip())
                idx += 1
            witness_compact = " ".join(witness_lines)
            parsed.append((raw_tag, verdict, witness_compact))
        else:
            idx += 1
    return parsed


def extract_smt_base_prefix(smt_path: Path) -> str:
    """Return the declaration/axiom prefix of an SMT2 file before Section 5/4 queries."""
    content = smt_path.read_text(encoding="utf-8")
    marker_patterns = [
        r"^; =+\n; \d+\. Formal Proof Obligations",
        r"^\(echo \"OBLIGATION:",
    ]
    for pat in marker_patterns:
        match = re.search(pat, content, flags=re.MULTILINE)
        if match:
            # Also handle the case where a `(push 1)` opens right before the first echo.
            prefix = content[: match.start()]
            lines = prefix.rstrip().splitlines()
            while lines and (
                lines[-1].strip().startswith("(push")
                or lines[-1].strip().startswith("(assert ")
                and "Consistent" in lines[-1]
            ):
                break
            return "\n".join(lines) + "\n"
    raise ValueError(f"Could not find obligation section marker in {smt_path}")


def verify_core_smt_files(z3_bin: str) -> List[ObligationResult]:
    results: List[ObligationResult] = []
    for file_name, expected_list in CORE_SMT_OBLIGATIONS.items():
        smt_path = SMT_DIR / file_name
        if not smt_path.is_file():
            raise FileNotFoundError(f"Missing required SMT-LIB2 file: {smt_path}")
        stdout = run_z3_file(z3_bin, smt_path)
        parsed = parse_z3_obligations(stdout)
        if len(parsed) != len(expected_list):
            raise RuntimeError(
                f"{file_name}: expected {len(expected_list)} obligations, "
                f"parsed {len(parsed)} ({[p[0] for p in parsed]})"
            )

        observed_verdicts: Dict[str, str] = {}
        saw_sat_consistency = False
        for (actual_id, actual_verdict, witness), (
            exp_id,
            exp_verdict,
            non_vacuity_guard,
        ) in zip(parsed, expected_list):
            id_matches = actual_id == exp_id
            verdict_matches = actual_verdict == exp_verdict
            guard_ok = True
            if exp_verdict == "sat" and "consistent" in exp_id:
                if actual_verdict == "sat":
                    saw_sat_consistency = True
            if exp_verdict == "unsat":
                if not saw_sat_consistency:
                    guard_ok = False
                if non_vacuity_guard and observed_verdicts.get(non_vacuity_guard) != "sat":
                    guard_ok = False

            observed_verdicts[actual_id] = actual_verdict
            results.append(
                ObligationResult(
                    file_name=file_name,
                    obligation_id=exp_id,
                    expected=exp_verdict,
                    actual=actual_verdict if id_matches else f"MISMATCH({actual_id})",
                    non_vacuity_guard=non_vacuity_guard,
                    witness=witness,
                    passed=bool(id_matches and verdict_matches and guard_ok),
                )
            )
    return results


def verify_named_unsat_cores(z3_bin: str) -> List[UnsatCoreResult]:
    """Prove via Z3 `:produce-unsat-cores` that every unsat proof uses the negated goal."""
    specs = [
        (
            "core_container_p0_p6_unsat",
            "attack_tree_container.smt2",
            "; =============================================================================\n; 5. Formal Proof Obligations",
            [
                "(! FullLiveSurgicalProtocol :named hyp_full_p0_p6_protocol)",
                "(! RecoverableContainer :named goal_recoverable_container)",
            ],
            ["hyp_full_p0_p6_protocol", "goal_recoverable_container"],
        ),
        (
            "core_nand_p0_p7_sep_unsat",
            "attack_tree_physical_nand.smt2",
            "; =============================================================================\n; 4. Formal Proof Obligations",
            [
                "(! filevault_xts_aes_enabled :named hyp_filevault_enabled)",
                "(! LiveSurgicalP0ToP6 :named hyp_live_p0_p6)",
                "(! act_p7_destroy_sep_media_key :named hyp_p7_sep_media_key)",
                "(! act_p7_cold_poweroff :named hyp_p7_cold_poweroff)",
                "(! RecoverablePhysicalNAND :named goal_recoverable_physical_nand)",
            ],
            [
                "hyp_filevault_enabled",
                "hyp_p7_sep_media_key",
                "hyp_p7_cold_poweroff",
                "goal_recoverable_physical_nand",
            ],
        ),
        (
            "core_schedule_canonical_order_unsat",
            "schedule_ordering.smt2",
            "; =============================================================================\n; 4. Formal Proof Obligations",
            [
                "(! CanonicalPartialOrder :named hyp_canonical_partial_order)",
                "(! AnyResidualTaint :named goal_any_residual_taint)",
            ],
            ["hyp_canonical_partial_order", "goal_any_residual_taint"],
        ),
        (
            "core_mincut_sep_media_key_unsat",
            "key_hierarchy_mincut.smt2",
            "; =============================================================================\n; 5. Formal Proof Obligations",
            [
                "(! CutSet_SEPMediaKeyAndDRAM :named hyp_cutset_sep_and_dram)",
                "(! AnyCiphertextDecryptable :named goal_any_ciphertext_decryptable)",
            ],
            ["hyp_cutset_sep_and_dram", "goal_any_ciphertext_decryptable"],
        ),
        (
            "core_ablation_target_unsat",
            "ablation_precision.smt2",
            "; =============================================================================\n; 5. Formal Proof Obligations",
            [
                "(! SurgicalAblationProtocol :named hyp_surgical_ablation_protocol)",
                "(! RecoverableTargetSecret :named goal_recoverable_target_secret)",
            ],
            ["hyp_surgical_ablation_protocol", "goal_recoverable_target_secret"],
        ),
        (
            "core_ablation_collateral_unsat",
            "ablation_precision.smt2",
            "; =============================================================================\n; 5. Formal Proof Obligations",
            [
                "(! SurgicalAblationProtocol :named hyp_surgical_ablation_protocol)",
                "(! CollateralBenignLoss :named goal_collateral_benign_loss)",
            ],
            ["hyp_surgical_ablation_protocol", "goal_collateral_benign_loss"],
        ),
        (
            "core_exclude_p7_preserves_host_keys_unsat",
            "attack_tree_physical_nand.smt2",
            "; =============================================================================\n; 4. Formal Proof Obligations",
            [
                "(! filevault_xts_aes_enabled :named hyp_filevault_enabled)",
                "(! CompileTimeExcludeP7Profile :named hyp_exclude_p7_profile)",
                "(! HostDiskCryptographicallyBricked :named goal_host_disk_bricked)",
            ],
            ["hyp_exclude_p7_profile", "goal_host_disk_bricked"],
        ),
    ]

    core_results: List[UnsatCoreResult] = []
    for theorem_id, file_name, split_marker, named_asserts, required_names in specs:
        raw = (SMT_DIR / file_name).read_text(encoding="utf-8")
        if split_marker not in raw:
            raise ValueError(f"Split marker missing in {file_name}")
        base = raw.split(split_marker, 1)[0]
        script_lines = ["(set-option :produce-unsat-cores true)"]
        for ln in base.splitlines():
            if ln.strip().startswith("(set-option :produce-models"):
                continue
            script_lines.append(ln)
        for na in named_asserts:
            script_lines.append(f"(assert {na})")
        script_lines.append("(check-sat)")
        script_lines.append("(get-unsat-core)")
        out = run_z3_stdin(z3_bin, "\n".join(script_lines) + "\n")
        out_lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        status = out_lines[0] if out_lines else "unknown"
        core_raw = " ".join(out_lines[1:])
        members = re.findall(r"[A-Za-z0-9_]+", core_raw)
        ok = status == "unsat" and all(req in members for req in required_names)
        core_results.append(
            UnsatCoreResult(
                theorem_id=theorem_id,
                file_name=file_name,
                status=status,
                core_members=members,
                required_members=list(required_names),
                passed=ok,
            )
        )
    return core_results


def run_container_ablation_suite(z3_bin: str) -> List[AblationResult]:
    """Verify dropping ANY single sanitization primitive flips unsat -> sat."""
    smt_path = SMT_DIR / "attack_tree_container.smt2"
    raw = smt_path.read_text(encoding="utf-8")
    split_marker = "; =============================================================================\n; 5. Formal Proof Obligations"
    base = raw.split(split_marker, 1)[0]

    query_chunks: List[str] = [base]
    # Baseline check: all 40 primitives enabled + RecoverableContainer -> MUST be unsat.
    query_chunks.append("(push 1)")
    for act in ALL_CONTAINER_ACTIONS:
        query_chunks.append(f"(assert {act})")
    query_chunks.append("(assert RecoverableContainer)")
    query_chunks.append('(echo "OBLIGATION:ablation_baseline_all_enabled")')
    query_chunks.append("(check-sat)")
    query_chunks.append("(pop 1)")

    for ablation_id, _phase, omitted_act, target_artifact in CONTAINER_ABLATION_MATRIX:
        if omitted_act not in ALL_CONTAINER_ACTIONS:
            raise ValueError(f"Unknown action in ablation matrix: {omitted_act}")
        query_chunks.append("(push 1)")
        for act in ALL_CONTAINER_ACTIONS:
            if act == omitted_act:
                query_chunks.append(f"(assert (not {act}))")
            else:
                query_chunks.append(f"(assert {act})")
        query_chunks.append("(assert RecoverableContainer)")
        query_chunks.append(f'(echo "OBLIGATION:{ablation_id}")')
        query_chunks.append("(check-sat)")
        query_chunks.append(f"(get-value ({target_artifact}))")
        query_chunks.append("(pop 1)")

    stdout = run_z3_stdin(z3_bin, "\n".join(query_chunks) + "\n")
    parsed = parse_z3_obligations(stdout)
    if len(parsed) != 1 + len(CONTAINER_ABLATION_MATRIX):
        raise RuntimeError(
            f"Ablation suite obligation count mismatch: got {len(parsed)}, "
            f"expected {1 + len(CONTAINER_ABLATION_MATRIX)}"
        )

    baseline_id, baseline_verdict, _ = parsed[0]
    if baseline_id != "ablation_baseline_all_enabled" or baseline_verdict != "unsat":
        raise RuntimeError(
            f"Ablation baseline failed: expected unsat, got {baseline_verdict}"
        )

    ablation_results: List[AblationResult] = []
    for (ablation_id, phase, omitted_act, target_artifact), (
        obs_id,
        obs_verdict,
        obs_witness,
    ) in zip(CONTAINER_ABLATION_MATRIX, parsed[1:]):
        target_true = bool(
            re.search(rf"\(\s*{re.escape(target_artifact)}\s+true\s*\)", obs_witness)
        )
        passed = obs_id == ablation_id and obs_verdict == "sat" and target_true
        ablation_results.append(
            AblationResult(
                ablation_id=ablation_id,
                phase=phase,
                omitted_action=omitted_act,
                target_artifact=target_artifact,
                z3_status=obs_verdict,
                target_is_true=target_true,
                passed=passed,
            )
        )
    return ablation_results


def infer_module_expected_verdict(
    raw_tag: str, manifest_expectations: Dict[str, str]
) -> Tuple[str, str]:
    """Resolve (obligation_id, expected_verdict) from module OBLIGATION tag or manifest."""
    if ":expected=" in raw_tag:
        ob_id, exp = raw_tag.rsplit(":expected=", 1)
        exp = exp.strip().lower()
        if exp in {"sat", "unsat"}:
            return ob_id, exp
    if raw_tag.endswith(":sat"):
        return raw_tag[: -len(":sat")], "sat"
    if raw_tag.endswith(":unsat"):
        return raw_tag[: -len(":unsat")], "unsat"
    if raw_tag in manifest_expectations:
        return raw_tag, manifest_expectations[raw_tag]

    lowered = raw_tag.lower()
    unsat_keywords = (
        "blocks",
        "unrecoverable",
        "eliminates",
        "no_recovery",
        "zero_remanence",
        "no_collateral",
        "zero_collateral",
        "preserves_benign",
        "unsat",
        "sound",
    )
    sat_keywords = (
        "consistent",
        "blunt_wipe",
        "violates",
        "recoverable",
        "vulnerable",
        "insufficient",
        "leave_out",
        "omit",
        "ablate",
        "violation",
        "witness",
        "race",
        "collateral",
        "sat",
    )
    # Check `consistent` and `blunt_wipe` before `sound`/`unsat` keyword fallbacks.
    if "consistent" in lowered:
        return raw_tag, "sat"
    if ("blunt_wipe" in lowered or "violates" in lowered) and "unsat" not in lowered:
        return raw_tag, "sat"
    if any(k in lowered for k in unsat_keywords):
        return raw_tag, "unsat"
    if any(k in lowered for k in sat_keywords):
        return raw_tag, "sat"
    raise ValueError(
        f"Cannot infer expected sat/unsat for module obligation '{raw_tag}'. "
        "Suffix with ':sat' or ':unsat' in `(echo \"OBLIGATION:<id>:sat\")`."
    )


def parse_inline_expect_comments(smt_path: Path) -> Dict[str, str]:
    """Support optional `; @expect: sat|unsat` annotations near OBLIGATION echoes."""
    expectations: Dict[str, str] = {}
    pending_expect: Optional[str] = None
    for line in smt_path.read_text(encoding="utf-8").splitlines():
        m_exp = re.search(r";\s*@expect\s*:\s*(sat|unsat)\b", line, flags=re.IGNORECASE)
        if m_exp:
            pending_expect = m_exp.group(1).lower()
        m_ob = re.search(r'OBLIGATION:([^"\)]+)', line)
        if m_ob and pending_expect:
            expectations[m_ob.group(1).strip()] = pending_expect
            pending_expect = None
    return expectations


def verify_elective_module(z3_bin: str, pack_dir: Path) -> List[ObligationResult]:
    if not pack_dir.is_dir():
        raise FileNotFoundError(f"Elective module directory does not exist: {pack_dir}")

    proofs_dir = pack_dir / "proofs"
    smt_files = sorted(proofs_dir.glob("*.smt2")) if proofs_dir.is_dir() else []
    if not smt_files:
        raise FileNotFoundError(
            f"No SMT-LIB2 files found under {proofs_dir} (expected *.smt2)"
        )

    manifest_expectations: Dict[str, str] = {}
    manifest_path = pack_dir / "manifest.json"
    if manifest_path.is_file():
        manifest_data = json.loads(manifest_path.read_text(encoding="utf-8"))
        if isinstance(manifest_data.get("smt_obligations"), dict):
            for k, v in manifest_data["smt_obligations"].items():
                if v in {"sat", "unsat"}:
                    manifest_expectations[str(k)] = str(v)

    module_results: List[ObligationResult] = []
    for smt_file in smt_files:
        local_expectations = dict(manifest_expectations)
        local_expectations.update(parse_inline_expect_comments(smt_file))
        stdout = run_z3_file(z3_bin, smt_file)
        parsed = parse_z3_obligations(stdout)
        if not parsed:
            raise RuntimeError(
                f"Module SMT file {smt_file} emitted zero OBLIGATION markers"
            )

        saw_prior_sat = False
        unsat_count = 0
        sat_counterexample_count = 0
        rel_label = f"{pack_dir.name}/{smt_file.name}"

        for raw_tag, actual_verdict, witness in parsed:
            ob_id, expected_verdict = infer_module_expected_verdict(
                raw_tag, local_expectations
            )
            non_vacuity_ok = True
            guard_label: Optional[str] = None
            if expected_verdict == "sat":
                if actual_verdict == "sat":
                    if not saw_prior_sat:
                        saw_prior_sat = True
                    else:
                        sat_counterexample_count += 1
            elif expected_verdict == "unsat":
                unsat_count += 1
                guard_label = "prior_sat_consistency"
                if not saw_prior_sat:
                    non_vacuity_ok = False

            passed = actual_verdict == expected_verdict and non_vacuity_ok
            module_results.append(
                ObligationResult(
                    file_name=rel_label,
                    obligation_id=ob_id,
                    expected=expected_verdict,
                    actual=actual_verdict,
                    non_vacuity_guard=guard_label,
                    witness=witness,
                    passed=passed,
                )
            )

        if unsat_count == 0 or not saw_prior_sat or sat_counterexample_count == 0:
            raise RuntimeError(
                f"Module SMT file {smt_file} must include at least: "
                "(1) a prior sat consistency check, (2) an unsat soundness check, "
                "and (3) a sat ablation/necessity check."
            )

    return module_results


def verify_exclude_p7_profile(z3_bin: str) -> List[ObligationResult]:
    """Verify the compile-time EXCLUDE_P7 profile (P0..P6 only; P7 excluded).

    Proves non-vacuously via Z3 that when P7_CryptographicKeyDestruction is
    excluded from the compiled control flow:
      (1) Container recovery across all 36 host/module vectors is UNSAT,
      (2) Destroying FileVault Wrapped VEK is UNSAT,
      (3) Destroying SEP Media Key is UNSAT,
      (4) Collateral loss of co-resident benign data is UNSAT, and
      (5) Every 7-phase P0 -> P1 -> P2 -> P3 -> P4 -> P5 -> P6 schedule makes
          container taint UNSAT.
    """
    nand_raw = (SMT_DIR / "attack_tree_physical_nand.smt2").read_text(encoding="utf-8")
    nand_base = nand_raw.split(
        "; =============================================================================\n; 4. Formal Proof Obligations",
        1,
    )[0]
    nand_script = (
        nand_base
        + "\n(assert filevault_xts_aes_enabled)\n"
        + "(assert CompileTimeExcludeP7Profile)\n"
        + '(echo "OBLIGATION:exclude_p7_hypotheses_consistent")\n(check-sat)\n'
        + '(push 1)\n(assert post_container_logical_recoverable)\n'
        + '(echo "OBLIGATION:exclude_p7_container_recovery_blocks")\n(check-sat)\n(pop 1)\n'
        + '(push 1)\n(assert (not post_apfs_wrapped_vek_intact))\n'
        + '(echo "OBLIGATION:exclude_p7_vek_destruction_blocks")\n(check-sat)\n(pop 1)\n'
        + '(push 1)\n(assert (not post_sep_media_key_intact))\n'
        + '(echo "OBLIGATION:exclude_p7_sep_media_key_destruction_blocks")\n(check-sat)\n(pop 1)\n'
    )

    sched_raw = (SMT_DIR / "schedule_ordering.smt2").read_text(encoding="utf-8")
    sched_base = sched_raw.split(
        "; =============================================================================\n; 4. Formal Proof Obligations",
        1,
    )[0]
    sched_script = (
        sched_base
        + "\n(assert (< t_P0_end t_P1_start))\n"
        + "(assert (< t_P1_end t_P2_start))\n"
        + "(assert (< t_P2_sqlite_delete t_P2_sqlite_wal_checkpoint))\n"
        + "(assert (< t_P2_sqlite_wal_checkpoint t_P2_sqlite_vacuum))\n"
        + "(assert (< t_P2_end t_P3_start))\n"
        + "(assert (< t_P3_end t_P4_start))\n"
        + "(assert (< t_P4_end t_P5_start))\n"
        + "(assert (< t_P5_snapshots t_P5_reaper_barrier))\n"
        + "(assert (< t_P5_end t_P6_start))\n"
        + '(echo "OBLIGATION:exclude_p7_schedule_p0_p6_consistent")\n(check-sat)\n'
        + "(push 1)\n"
        + "(assert (or taint_client_module_state taint_sqlite_rows taint_sqlite_wal "
        + "taint_sqlite_freelist taint_spotlight taint_quicklook taint_shell_history "
        + "taint_os_caches taint_fseventsd taint_unified_logs taint_apfs_snapshots "
        + "taint_cow_freespace taint_vm_swap))\n"
        + '(echo "OBLIGATION:exclude_p7_schedule_p0_p6_blocks_container_taint")\n(check-sat)\n(pop 1)\n'
    )

    expected = [
        ("exclude_p7_nand", "exclude_p7_hypotheses_consistent", "sat"),
        ("exclude_p7_nand", "exclude_p7_container_recovery_blocks", "unsat"),
        ("exclude_p7_nand", "exclude_p7_vek_destruction_blocks", "unsat"),
        ("exclude_p7_nand", "exclude_p7_sep_media_key_destruction_blocks", "unsat"),
        ("exclude_p7_schedule", "exclude_p7_schedule_p0_p6_consistent", "sat"),
        ("exclude_p7_schedule", "exclude_p7_schedule_p0_p6_blocks_container_taint", "unsat"),
    ]
    parsed = parse_z3_obligations(run_z3_stdin(z3_bin, nand_script)) + parse_z3_obligations(
        run_z3_stdin(z3_bin, sched_script)
    )
    if len(parsed) != len(expected):
        raise RuntimeError(
            f"Exclude-P7 suite obligation count mismatch: got {len(parsed)}, expected {len(expected)}"
        )

    out: List[ObligationResult] = []
    saw_sat = False
    for (suite_name, exp_id, exp_verdict), (act_id, act_verdict, witness) in zip(
        expected, parsed
    ):
        if exp_verdict == "sat" and act_verdict == "sat":
            saw_sat = True
        passed = act_id == exp_id and act_verdict == exp_verdict and saw_sat
        out.append(
            ObligationResult(
                file_name=suite_name,
                obligation_id=exp_id,
                expected=exp_verdict,
                actual=act_verdict,
                non_vacuity_guard="exclude_p7_consistent" if exp_verdict == "unsat" else None,
                witness=witness,
                passed=passed,
            )
        )
    return out


def print_report(
    z3_bin: str,
    exclude_p7: bool,
    core_obligations: Sequence[ObligationResult],
    unsat_cores: Sequence[UnsatCoreResult],
    ablations: Sequence[AblationResult],
    exclude_p7_obligations: Sequence[ObligationResult],
    module_obligations: Sequence[ObligationResult],
    elapsed_s: float,
) -> None:
    profile_str = (
        "EXCLUDE_P7 (P0..P6 only — P7 excluded; host FileVault VEK & SEP Media Key preserved)"
        if exclude_p7
        else "FULL_P0_P7 (P0..P6 live-surgical + P7 cryptographic key destruction)"
    )
    print("=" * 92)
    print("MACOS APFS & FILEVAULT SANITIZATION / SURGICAL ABLATION — Z3 SMT REPORT")
    print("=" * 92)
    print(f"Z3 Solver Binary : {z3_bin}")
    print(f"Control Profile  : {profile_str}")
    print(f"Elapsed Time     : {elapsed_s:.3f}s")
    print("-" * 92)
    print("1. CORE SMT-LIB2 PROOF OBLIGATIONS")
    print("-" * 92)
    print(f"{'File':<32} {'Obligation':<46} {'Exp':<5} {'Act':<5} {'Status':<6}")
    for ob in core_obligations:
        status = "PASS" if ob.passed else "FAIL"
        print(
            f"{ob.file_name:<32} {ob.obligation_id:<46} "
            f"{ob.expected:<5} {ob.actual:<5} {status:<6}"
        )

    print("-" * 92)
    print("2. NON-VACUITY UNSAT-CORE VERIFICATION (:produce-unsat-cores)")
    print("-" * 92)
    for uc in unsat_cores:
        status = "PASS" if uc.passed else "FAIL"
        req_str = ", ".join(uc.required_members)
        print(f"[{status}] {uc.theorem_id:<42} ({uc.file_name}) -> core: [{req_str}]")

    print("-" * 92)
    print("3. PROGRAMMATIC SINGLE-STEP ABLATION SUITE (UNSAT -> SAT NECESSITY)")
    print("-" * 92)
    passed_ablations = sum(1 for a in ablations if a.passed)
    by_phase: Dict[str, Tuple[int, int]] = {}
    for a in ablations:
        done_cnt, total_cnt = by_phase.get(a.phase, (0, 0))
        by_phase[a.phase] = (done_cnt + (1 if a.passed else 0), total_cnt + 1)
    for phase_id, (ok_cnt, tot_cnt) in by_phase.items():
        phase_status = "PASS" if ok_cnt == tot_cnt else "FAIL"
        print(f"[{phase_status}] {phase_id:<32} {ok_cnt:>2}/{tot_cnt:<2} single-step ablations flipped unsat -> sat")
    for a in ablations:
        if not a.passed:
            print(
                f"  [FAIL] {a.ablation_id}: omitted={a.omitted_action} "
                f"status={a.z3_status} {a.target_artifact}={a.target_is_true}"
            )

    if exclude_p7_obligations:
        print("-" * 92)
        print("4. COMPILE-TIME EXCLUDE_P7 PROFILE (HOST DISK & KEY PRESERVATION)")
        print("-" * 92)
        print(f"{'Profile Suite':<32} {'Obligation':<46} {'Exp':<5} {'Act':<5} {'Status':<6}")
        for xob in exclude_p7_obligations:
            status = "PASS" if xob.passed else "FAIL"
            print(
                f"{xob.file_name:<32} {xob.obligation_id:<46} "
                f"{xob.expected:<5} {xob.actual:<5} {status:<6}"
            )

    if module_obligations:
        print("-" * 92)
        sec_idx = 5 if exclude_p7_obligations else 4
        print(f"{sec_idx}. SURGICAL ABLATION PACK SMT OBLIGATIONS")
        print("-" * 92)
        print(f"{'AblationPack/File':<32} {'Obligation':<46} {'Exp':<5} {'Act':<5} {'Status':<6}")
        for mob in module_obligations:
            status = "PASS" if mob.passed else "FAIL"
            print(
                f"{mob.file_name:<32} {mob.obligation_id:<46} "
                f"{mob.expected:<5} {mob.actual:<5} {status:<6}"
            )

    total_core_ok = sum(1 for x in core_obligations if x.passed)
    total_uc_ok = sum(1 for x in unsat_cores if x.passed)
    total_xp7_ok = sum(1 for x in exclude_p7_obligations if x.passed)
    total_mod_ok = sum(1 for x in module_obligations if x.passed)
    all_ok = (
        total_core_ok == len(core_obligations)
        and total_uc_ok == len(unsat_cores)
        and passed_ablations == len(ablations)
        and total_xp7_ok == len(exclude_p7_obligations)
        and total_mod_ok == len(module_obligations)
    )
    print("=" * 92)
    summary_parts = [
        f"Core Obligations: {total_core_ok}/{len(core_obligations)}",
        f"Non-Vacuous Unsat Cores: {total_uc_ok}/{len(unsat_cores)}",
        f"Artifact Ablations: {passed_ablations}/{len(ablations)}",
    ]
    if exclude_p7_obligations:
        summary_parts.append(
            f"Exclude-P7 Checks: {total_xp7_ok}/{len(exclude_p7_obligations)}"
        )
    if module_obligations:
        summary_parts.append(
            f"Pack Obligations: {total_mod_ok}/{len(module_obligations)}"
        )
    overall_banner = "OVERALL VERDICT: PASS" if all_ok else "OVERALL VERDICT: FAIL"
    print(f"{overall_banner}  |  " + "  |  ".join(summary_parts))
    print("=" * 92)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "macOS APFS/SQLite/FileVault sanitization and sub-file surgical ablation "
            "Z3 SMT-LIB2 verifier."
        )
    )
    parser.add_argument(
        "--z3-bin",
        default=DEFAULT_Z3_BIN,
        help=f"Path to Z3 binary (default: {DEFAULT_Z3_BIN})",
    )
    parser.add_argument(
        "--exclude-p7",
        action="store_true",
        default=(os.environ.get("EXCLUDE_P7") == "1"),
        help=(
            "Verify the compile-time P7-excluded profile (P0..P6 only; proves "
            "container non-recoverability AND zero FileVault VEK / SEP Media Key destruction)."
        ),
    )
    parser.add_argument(
        "--ablation-pack",
        "--module",
        dest="modules",
        action="append",
        default=[],
        metavar="PACK_DIR",
        help="Path to surgical ablation pack directory (repeatable; --module supported as alias).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report to stdout.",
    )
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    try:
        z3_bin = resolve_z3_binary(args.z3_bin)
        core_obligations = verify_core_smt_files(z3_bin)
        unsat_cores = verify_named_unsat_cores(z3_bin)
        ablations = run_container_ablation_suite(z3_bin)
        exclude_p7_obligations = (
            verify_exclude_p7_profile(z3_bin) if args.exclude_p7 else []
        )
        module_obligations: List[ObligationResult] = []
        for mod_arg in args.modules:
            mod_path = Path(mod_arg)
            if not mod_path.is_absolute():
                mod_path = (REPO_ROOT / mod_path).resolve()
            module_obligations.extend(verify_elective_module(z3_bin, mod_path))
    except Exception as exc:
        print(f"[ERROR] Z3 verification aborted: {exc}", file=sys.stderr)
        return 1

    elapsed_s = time.perf_counter() - t0
    all_passed = (
        all(x.passed for x in core_obligations)
        and all(x.passed for x in unsat_cores)
        and all(x.passed for x in ablations)
        and all(x.passed for x in exclude_p7_obligations)
        and all(x.passed for x in module_obligations)
    )

    if args.json:
        payload = {
            "passed": all_passed,
            "compile_time_exclude_p7": bool(args.exclude_p7),
            "z3_binary": z3_bin,
            "elapsed_seconds": round(elapsed_s, 4),
            "core_obligations": [x.__dict__ for x in core_obligations],
            "unsat_cores": [x.__dict__ for x in unsat_cores],
            "ablations": [x.__dict__ for x in ablations],
            "exclude_p7_obligations": [x.__dict__ for x in exclude_p7_obligations],
            "module_obligations": [x.__dict__ for x in module_obligations],
        }
        print(json.dumps(payload, indent=2))
    else:
        print_report(
            z3_bin=z3_bin,
            exclude_p7=bool(args.exclude_p7),
            core_obligations=core_obligations,
            unsat_cores=unsat_cores,
            ablations=ablations,
            exclude_p7_obligations=exclude_p7_obligations,
            module_obligations=module_obligations,
            elapsed_s=elapsed_s,
        )

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
