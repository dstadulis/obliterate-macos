#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Validate alignment between scripts/obliterate.zsh, Lean JSON manifest, and elective modules."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

CANONICAL_PHASES: list[dict[str, Any]] = [
    {
        "id": "P0_QuiesceAndIsolate",
        "order": 0,
        "tier": "live-surgical",
        "depends_on": [],
    },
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
    {
        "id": "P7_CryptographicKeyDestruction",
        "order": 7,
        "tier": "crypto-obliterate",
        "depends_on": ["P6_ReclaimSwapAndFreeSpace"],
    },
]


def compute_transitive_closure(edges: dict[str, set[str]]) -> dict[str, set[str]]:
    closure: dict[str, set[str]] = {node: set(deps) for node, deps in edges.items()}
    changed = True
    while changed:
        changed = False
        for node in list(closure):
            expanded = set(closure[node])
            for dep in list(closure[node]):
                expanded |= closure.get(dep, set())
            if expanded != closure[node]:
                closure[node] = expanded
                changed = True
    return closure


def load_manifest(target: Path) -> dict[str, Any]:
    if not target.exists():
        raise FileNotFoundError(f"Lean manifest/binary path does not exist: {target}")

    if target.is_dir():
        raise ValueError(f"Expected JSON file or executable binary, got directory: {target}")

    if target.suffix.lower() != ".json" and os.access(target, os.X_OK):
        proc = subprocess.run(
            [str(target), "--emit-json"],
            capture_output=True,
            text=True,
            check=False,
            timeout=30,
        )
        if proc.returncode != 0:
            stderr = proc.stderr.strip()
            raise RuntimeError(
                f"Lean binary '{target} --emit-json' exited with {proc.returncode}: {stderr}"
            )
        raw_text = proc.stdout
    else:
        raw_text = target.read_text(encoding="utf-8")

    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON emitted from '{target}': {exc}") from exc

    if not isinstance(parsed, dict):
        raise ValueError("Top-level Lean manifest must be a JSON object.")
    return parsed


def _extract_tier_names(tiers_val: Any) -> set[str]:
    names: set[str] = set()
    if isinstance(tiers_val, list):
        for item in tiers_val:
            if isinstance(item, str):
                names.add(item)
            elif isinstance(item, dict) and isinstance(item.get("id") or item.get("name"), str):
                names.add(str(item.get("id") or item.get("name")))
    elif isinstance(tiers_val, dict):
        names |= {str(k) for k in tiers_val.keys()}
    return names


def validate_manifest(
    manifest: dict[str, Any],
    require_compiled_no_p7: bool = False,
) -> list[str]:
    errors: list[str] = []

    schema_version = manifest.get("schema_version")
    if schema_version is None or (isinstance(schema_version, str) and not schema_version.strip()):
        errors.append("Missing or empty 'schema_version' in Lean manifest.")

    if manifest.get("zero_sorry") is not True:
        errors.append(
            f"Lean manifest 'zero_sorry' must be boolean true, got: {manifest.get('zero_sorry')!r}"
        )

    exclude_p7_flag = manifest.get("compile_time_exclude_p7", False)
    if not isinstance(exclude_p7_flag, bool):
        errors.append(
            f"'compile_time_exclude_p7' must be boolean when present, got: {exclude_p7_flag!r}"
        )
        return errors

    if require_compiled_no_p7 and exclude_p7_flag is not True:
        errors.append(
            "Expected compile-time P7-excluded manifest ('compile_time_exclude_p7': true), "
            f"got {exclude_p7_flag!r}."
        )
        return errors

    expected_phases = CANONICAL_PHASES[:7] if exclude_p7_flag else CANONICAL_PHASES

    phases = manifest.get("phases")
    if not isinstance(phases, list):
        errors.append("Lean manifest 'phases' must be a JSON array.")
        return errors

    if exclude_p7_flag:
        for ph in phases:
            if isinstance(ph, dict) and ph.get("id") == "P7_CryptographicKeyDestruction":
                errors.append(
                    "compile_time_exclude_p7=true manifest must NOT include P7_CryptographicKeyDestruction."
                )
        if "tiers" in manifest:
            tier_names = _extract_tier_names(manifest["tiers"])
            if "crypto-obliterate" in tier_names:
                errors.append(
                    "compile_time_exclude_p7=true manifest 'tiers' must NOT include 'crypto-obliterate'."
                )
            if tier_names and "live-surgical" not in tier_names:
                errors.append(
                    "compile_time_exclude_p7=true manifest 'tiers' must include 'live-surgical'."
                )

    if len(phases) != len(expected_phases):
        span = "P0..P6" if exclude_p7_flag else "P0..P7"
        errors.append(
            f"Expected exactly {len(expected_phases)} phases ({span}), got {len(phases)}."
        )
        return errors

    canonical_ids = [p["id"] for p in expected_phases]
    canonical_index = {pid: idx for idx, pid in enumerate(canonical_ids)}
    manifest_edges: dict[str, set[str]] = {}

    for idx, (expected, actual) in enumerate(zip(expected_phases, phases)):
        if not isinstance(actual, dict):
            errors.append(f"Phase at index {idx} is not a JSON object.")
            continue

        actual_id = actual.get("id")
        if actual_id != expected["id"]:
            errors.append(
                f"Phase index {idx} ID mismatch: script expects {expected['id']!r}, "
                f"Lean emitted {actual_id!r}."
            )

        actual_order = actual.get("order")
        if actual_order != expected["order"] or isinstance(actual_order, bool):
            errors.append(
                f"Phase {expected['id']} order mismatch: script expects {expected['order']}, "
                f"Lean emitted {actual_order!r}."
            )

        if "tier" in actual and actual.get("tier") != expected["tier"]:
            errors.append(
                f"Phase {expected['id']} tier mismatch: script expects {expected['tier']!r}, "
                f"Lean emitted {actual.get('tier')!r}."
            )

        deps = actual.get("depends_on")
        if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
            errors.append(
                f"Phase {expected['id']} 'depends_on' must be a list of phase ID strings."
            )
            continue

        for dep in deps:
            if dep not in canonical_index:
                errors.append(
                    f"Phase {expected['id']} depends on unknown phase ID {dep!r}."
                )
            elif canonical_index[dep] >= idx:
                errors.append(
                    f"Topological order violation: {expected['id']} (order {idx}) "
                    f"depends on non-preceding phase {dep!r} (order {canonical_index[dep]})."
                )

        if isinstance(actual_id, str):
            manifest_edges[actual_id] = set(deps)

    if not errors:
        expected_edges = {p["id"]: set(p["depends_on"]) for p in expected_phases}
        expected_closure = compute_transitive_closure(expected_edges)
        actual_closure = compute_transitive_closure(manifest_edges)
        for pid in canonical_ids:
            if actual_closure.get(pid, set()) != expected_closure[pid]:
                errors.append(
                    f"Dependency partial-order mismatch for {pid}: "
                    f"expected transitive prerequisites {sorted(expected_closure[pid])}, "
                    f"Lean manifest encodes {sorted(actual_closure.get(pid, set()))}."
                )

    return errors


def validate_elective_module(pack_dir: Path) -> list[str]:
    errors: list[str] = []
    if not pack_dir.is_dir():
        return [f"Elective module directory does not exist: {pack_dir}"]

    manifest_file = pack_dir / "manifest.json"
    if not manifest_file.is_file():
        return [f"Elective module missing manifest.json: {manifest_file}"]

    try:
        mod_data = json.loads(manifest_file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        return [f"Invalid JSON in {manifest_file}: {exc}"]

    if not isinstance(mod_data, dict):
        return [f"Elective module manifest must be a JSON object: {manifest_file}"]

    mod_name = mod_data.get("name")
    if not isinstance(mod_name, str) or not mod_name.strip():
        errors.append(f"Elective module manifest missing non-empty 'name': {manifest_file}")

    canonical_ids = {p["id"] for p in CANONICAL_PHASES}
    hook_phases = mod_data.get("phases") or mod_data.get("phase_hooks")
    if isinstance(hook_phases, list):
        for ph in hook_phases:
            pid = ph.get("id") if isinstance(ph, dict) else ph
            if pid not in canonical_ids:
                errors.append(f"Module {mod_name!r} references non-canonical phase {pid!r}")
    elif isinstance(hook_phases, dict):
        for pid in hook_phases:
            if pid not in canonical_ids:
                errors.append(f"Module {mod_name!r} references non-canonical phase {pid!r}")

    ablation_zsh = pack_dir / "ablation.zsh"
    module_zsh = pack_dir / "module.zsh"
    if not ablation_zsh.is_file() and not module_zsh.is_file():
        errors.append(
            f"Ablation/module pack missing shell plugin (ablation.zsh or module.zsh): {pack_dir}"
        )

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify scripts/obliterate.zsh 8-phase protocol against Lean JSON manifest."
    )
    parser.add_argument(
        "target",
        nargs="?",
        help="Path to compiled obliterate-lean binary or Lean-emitted JSON manifest.",
    )
    parser.add_argument(
        "--ablation-pack",
        "--module",
        action="append",
        default=[],
        dest="modules",
        help="Validate a surgical ablation / elective module pack directory (repeatable).",
    )
    parser.add_argument(
        "--exclude-p7",
        action="store_true",
        help="Validate P0..P6 live-surgical subgraph against either a 7-phase EXCLUDE_P7 or 8-phase FULL manifest.",
    )
    parser.add_argument(
        "--require-compiled-no-p7",
        action="store_true",
        help="Strictly require compile_time_exclude_p7=true and 7 phases (P7 absent from binary).",
    )
    parser.add_argument(
        "--query-exclude-p7",
        action="store_true",
        help="After validating manifest, print '1' if compile_time_exclude_p7 is true else '0'.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress detailed phase verification output on success.",
    )
    args = parser.parse_args(argv)

    if not args.target and not args.modules:
        parser.error("Provide a Lean manifest/binary path and/or at least one --ablation-pack <dir>.")

    is_excl_p7 = False
    if args.target:
        target_path = Path(args.target)
        try:
            manifest = load_manifest(target_path)
        except Exception as exc:  # noqa: BLE001
            print(f"[LEAN-VERIFY][FAIL] {exc}", file=sys.stderr)
            return 1

        errors = validate_manifest(
            manifest,
            require_compiled_no_p7=args.require_compiled_no_p7,
        )
        if errors:
            print("[LEAN-VERIFY][FAIL] Manifest verification failed:", file=sys.stderr)
            for err in errors:
                print(f"  - {err}", file=sys.stderr)
            return 1

        is_excl_p7 = manifest.get("compile_time_exclude_p7") is True
        if not args.quiet and not args.query_exclude_p7:
            schema_ver = manifest.get("schema_version")
            verified_by = manifest.get("verified_by", "Lean 4")
            if is_excl_p7:
                print(
                    f"[LEAN-VERIFY][PASS] schema_version={schema_ver} verified_by={verified_by!r} "
                    "zero_sorry=True profile=EXCLUDE_P7 phases=7 "
                    "(P0_QuiesceAndIsolate..P6_ReclaimSwapAndFreeSpace; P7 excluded)"
                )
            elif args.exclude_p7:
                print(
                    f"[LEAN-VERIFY][PASS] schema_version={schema_ver} verified_by={verified_by!r} "
                    "zero_sorry=True profile=FULL(locked_to_P0..P6) phases=7/8 "
                    "(P0_QuiesceAndIsolate..P6_ReclaimSwapAndFreeSpace verified; P7 disabled via --exclude-p7)"
                )
            else:
                print(
                    f"[LEAN-VERIFY][PASS] schema_version={schema_ver} verified_by={verified_by!r} "
                    "zero_sorry=True profile=FULL phases=8 "
                    "(P0_QuiesceAndIsolate..P7_CryptographicKeyDestruction)"
                )

    for mod in args.modules:
        mod_path = Path(mod)
        mod_errs = validate_elective_module(mod_path)
        if mod_errs:
            print(f"[MODULE-VERIFY][FAIL] {mod_path}:", file=sys.stderr)
            for err in mod_errs:
                print(f"  - {err}", file=sys.stderr)
            return 1
        if not args.quiet and not args.query_exclude_p7:
            print(f"[MODULE-VERIFY][PASS] Validated elective module pack: {mod_path}")

    if args.query_exclude_p7:
        print("1" if is_excl_p7 else "0")

    return 0


if __name__ == "__main__":
    sys.exit(main())
