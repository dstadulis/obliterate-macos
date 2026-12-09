#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""In-memory target discovery for `elective_packs/public/vault_ipc_ablation`.

Identifies ephemeral/compromised staging sessions inside `VaultAgent/staging/` while
strictly excluding co-resident benign tenant sessions (`ephemeral_stage == False`).

OpSec Invariant:
  Communicates strictly over NUL-delimited stdin -> line-oriented stdout pipes;
  never accepts secret strings or target paths via CLI argv or child envp.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

BASELINE_EPHEMERAL_SENTINEL = "vault-sess-compromised"


def _safe_within_sandbox(cand: Path, sandbox_root: Path | None) -> bool:
    if sandbox_root is None:
        return True
    sb = sandbox_root.resolve()
    try:
        res = cand.resolve()
        return res == sb or sb in res.parents
    except OSError:
        return False


def discover_vault_targets(
    homes: list[str],
    sandbox_root_str: str,
    artifact_digest: str,
    existing_tokens: list[str],
) -> tuple[list[str], list[str]]:
    """Return `(target_paths_to_excise, surgical_tokens_to_register)`."""
    sandbox_root = Path(sandbox_root_str).resolve() if sandbox_root_str else None
    digest_norm = artifact_digest.strip().lower()
    lower_existing = [t.lower() for t in existing_tokens if len(t.strip()) >= 3]

    excise_paths: list[str] = []
    tokens: set[str] = {
        BASELINE_EPHEMERAL_SENTINEL,
        "com.acme.vault-agent.ephemeral",
    }

    def add_path(p: Path) -> None:
        if _safe_within_sandbox(p, sandbox_root):
            sp = str(p)
            if sp not in excise_paths:
                excise_paths.append(sp)

    def add_token(tok: Any) -> None:
        if isinstance(tok, str):
            s = tok.strip()
            if len(s) >= 3 and "\n" not in s and "\x00" not in s:
                tokens.add(s)

    for h_str in homes:
        uhome = Path(h_str)
        staging_dir = uhome / "Library" / "Application Support" / "VaultAgent" / "staging"
        if not staging_dir.is_dir():
            continue

        for bundle_path in sorted(staging_dir.glob("*.keybundle")):
            if not bundle_path.is_file() or bundle_path.is_symlink():
                continue
            try:
                raw_bytes = bundle_path.read_bytes()
                bundle_sha256 = hashlib.sha256(raw_bytes).hexdigest().lower()
                meta = json.loads(raw_bytes.decode("utf-8", errors="replace"))
            except Exception:  # noqa: BLE001
                continue

            if not isinstance(meta, dict):
                continue

            # Strictly protect non-ephemeral benign tenant bundles unless explicitly matched
            is_ephemeral = bool(meta.get("ephemeral_stage", False))
            raw_lower = raw_bytes.lower()
            explicit_match = False
            if digest_norm and (digest_norm == bundle_sha256 or digest_norm.encode("ascii") in raw_lower):
                explicit_match = True
            for etok in lower_existing:
                if etok.encode("utf-8") in raw_lower:
                    explicit_match = True
                    break

            if not (is_ephemeral or explicit_match):
                continue

            add_path(bundle_path)
            xattr_sidecar = Path(f"{bundle_path}.xattr")
            if xattr_sidecar.exists():
                add_path(xattr_sidecar)

            sess_id = meta.get("session_id")
            add_token(sess_id)
            src_name = meta.get("source_filename")
            if isinstance(src_name, str) and src_name:
                add_token(src_name)
                add_token(Path(src_name).stem)
            lease_tok = meta.get("lease_token")
            add_token(lease_tok)

    return excise_paths, sorted(tokens)


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] != "discover-nul":
        print("Usage: vault_ipc_helpers.py discover-nul", file=sys.stderr)
        return 64

    # Stdin NUL framing:
    #   sandbox_root \0 artifact_digest \0 num_homes \0 home_1 .. home_N \0 tok_1 .. tok_M
    parts = sys.stdin.buffer.read().split(b"\x00")
    if parts and parts[-1] == b"":
        parts.pop()

    sb_str = parts[0].decode("utf-8", errors="replace") if len(parts) >= 1 else ""
    dig_str = parts[1].decode("utf-8", errors="replace") if len(parts) >= 2 else ""
    num_homes = int(parts[2].decode("ascii")) if len(parts) >= 3 and parts[2].isdigit() else 0
    homes = [p.decode("utf-8", errors="replace") for p in parts[3 : 3 + num_homes] if p]
    existing_tokens = [p.decode("utf-8", errors="replace") for p in parts[3 + num_homes :] if p]

    excise_paths, tokens = discover_vault_targets(homes, sb_str, dig_str, existing_tokens)
    for p in excise_paths:
        sys.stdout.write(f"PATH\t{p}\n")
    for t in tokens:
        sys.stdout.write(f"TOKEN\t{t}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
