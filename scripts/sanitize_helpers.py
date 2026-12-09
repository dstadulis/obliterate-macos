#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Internal in-memory helpers for scripts/obliterate.zsh (path containment & SQLite sanitization).

OpSec invariant: All sensitive target paths/tokens are exchanged strictly via stdin/stdout pipes,
never via command-line argv or temporary files on disk.
"""

from __future__ import annotations

import gzip
import json
import os
import plistlib
import re
import shutil
import sqlite3
import stat
import struct
import sys
from pathlib import Path
from typing import Any

PROTECTED_HOST_PATHS = {
    Path("/"),
    Path("/System"),
    Path("/Library"),
    Path("/Users"),
    Path("/private"),
    Path("/private/var"),
    Path("/var"),
    Path("/bin"),
    Path("/sbin"),
    Path("/usr"),
}


def validate_sandbox_root(sandbox_str: str) -> Path:
    sb = Path(sandbox_str).resolve()
    home = Path.home().resolve()
    if sb in PROTECTED_HOST_PATHS or sb == home or sb in home.parents:
        raise ValueError(f"Unsafe sandbox_root rejected by containment guard: {sb}")
    if not sb.is_dir():
        raise ValueError(f"sandbox_root does not exist as a directory: {sb}")
    return sb


def safe_resolve_within_sandbox(candidate: Path, sandbox_root: Path | None) -> list[Path]:
    """Resolve candidate paths safely; when sandbox_root is set, never escape sandbox_root."""
    results: list[Path] = []
    if sandbox_root is None:
        results.append(candidate)
        return results

    sb = validate_sandbox_root(str(sandbox_root))
    try:
        resolved = candidate.resolve()
        if resolved != sb and sb in resolved.parents:
            results.append(resolved)
            return results
    except OSError:
        pass

    raw_str = str(candidate)
    if raw_str.startswith("/"):
        rel = raw_str.lstrip("/")
        mapped = (sb / rel).resolve()
        if mapped != sb and sb in mapped.parents:
            results.append(mapped)

    return results


_FINDER_ESCAPE_RE = re.compile(r"""\\([ ()\[\]{}&'"!#$*;<>?`~,@+=^|])""")


def _expand_tilde(path_str: str, invoking_home: str) -> str:
    if path_str == "~" and invoking_home:
        return invoking_home
    if path_str.startswith("~/") and invoking_home:
        return os.path.join(invoking_home, path_str[2:])
    if path_str.startswith("~"):
        return os.path.expanduser(path_str)
    return path_str


def normalize_user_target_input(
    raw_input: str,
    invoking_home: str,
    sandbox_root: Path | None,
) -> list[Path]:
    """Normalize interactive/FD user path inputs: trim, strip outer quotes, expand ~, unescape '\\ '."""
    s = raw_input.strip("\r\n\t ")
    if not s:
        return []

    was_quoted = False
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        s = s[1:-1].replace("'\\''", "'")
        was_quoted = True
    elif len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        s = s[1:-1]
        was_quoted = True

    expanded = _expand_tilde(s, invoking_home)
    literal_candidates = safe_resolve_within_sandbox(Path(expanded), sandbox_root)

    # If unquoted input contains Finder drag-and-drop backslash escapes (e.g., '\ ')
    # and the literal backslash path does not exist on disk, resolve the unescaped path.
    if not was_quoted and "\\" in s:
        if not any(c.exists() or c.is_symlink() for c in literal_candidates):
            unescaped = _FINDER_ESCAPE_RE.sub(r"\1", s)
            unescaped_exp = _expand_tilde(unescaped, invoking_home)
            return safe_resolve_within_sandbox(Path(unescaped_exp), sandbox_root)

    return literal_candidates


def _capture_stat(fpath: Path) -> tuple[int, int, int] | None:
    try:
        st = fpath.stat()
        return (st.st_uid, st.st_gid, stat.S_IMODE(st.st_mode))
    except OSError:
        return None


def _restore_stat(fpath: Path, meta: tuple[int, int, int] | None) -> None:
    if meta is None:
        return
    orig_uid, orig_gid, orig_mode = meta
    try:
        os.chmod(fpath, orig_mode)
    except OSError:
        pass
    try:
        os.chown(fpath, orig_uid, orig_gid)
    except OSError:
        pass


def _zero_and_unlink_file(fpath: Path) -> None:
    if fpath.is_symlink():
        fpath.unlink()
        return
    if fpath.is_file():
        try:
            sz = fpath.stat().st_size
            if 0 < sz <= 16 * 1024 * 1024:
                with fpath.open("r+b") as handle:
                    handle.write(b"\x00" * sz)
                    handle.flush()
                    os.fsync(handle.fileno())
        except OSError:
            pass
        fpath.unlink(missing_ok=True)


def _read_req_or_nul(kind: str) -> dict:
    raw = sys.stdin.buffer.read()
    stripped = raw.lstrip()
    if stripped.startswith(b"{"):
        return json.loads(raw.decode("utf-8"))
    parts = [p.decode("utf-8", errors="surrogateescape") for p in raw.split(b"\x00")]
    if parts and parts[-1] == "":
        parts.pop()
    if kind == "remove-path":
        # Format: target \0 sandbox_root \0 dry_run \0 zero_fill \0 children_only
        return {
            "target": parts[0] if len(parts) > 0 else "",
            "sandbox_root": parts[1] if len(parts) > 1 else "",
            "dry_run": (parts[2] if len(parts) > 2 else "1") == "1",
            "zero_fill": (parts[3] if len(parts) > 3 else "0") == "1",
            "children_only": (parts[4] if len(parts) > 4 else "0") == "1",
        }
    if kind == "resolve-targets":
        # Format: sandbox_root \0 invoking_home \0 path1 \0 path2 ...
        return {
            "sandbox_root": parts[0] if len(parts) > 0 else "",
            "invoking_home": parts[1] if len(parts) > 1 else "",
            "explicit_paths": parts[2:],
        }
    if kind == "sanitize-sqlite":
        # Format: db_path \0 sandbox_root \0 dry_run \0 wipe_all \0 token1 \0 token2 ...
        # (Also accepts legacy 3-header: db_path \0 dry_run(0|1) \0 wipe_all(0|1) \0 tokens...)
        if len(parts) >= 3 and parts[1] in ("0", "1") and parts[2] in ("0", "1"):
            return {
                "db_path": parts[0],
                "sandbox_root": "",
                "dry_run": parts[1] == "1",
                "wipe_all": parts[2] == "1",
                "tokens": parts[3:],
            }
        return {
            "db_path": parts[0] if len(parts) > 0 else "",
            "sandbox_root": parts[1] if len(parts) > 1 else "",
            "dry_run": (parts[2] if len(parts) > 2 else "1") == "1",
            "wipe_all": (parts[3] if len(parts) > 3 else "0") == "1",
            "tokens": parts[4:],
        }
    if kind in ("ablate-bplist", "ablate-log"):
        # Format: target_path \0 sandbox_root \0 dry_run \0 token1 \0 token2 ...
        return {
            "target": parts[0] if len(parts) > 0 else "",
            "sandbox_root": parts[1] if len(parts) > 1 else "",
            "dry_run": (parts[2] if len(parts) > 2 else "1") == "1",
            "tokens": parts[3:],
        }
    return {}


def cmd_remove_path() -> int:
    req = _read_req_or_nul("remove-path")
    target_str = req.get("target") or ""
    sandbox_str = req.get("sandbox_root") or ""
    dry_run = bool(req.get("dry_run", True))
    zero_fill = bool(req.get("zero_fill", False))
    children_only = bool(req.get("children_only", False))

    if not target_str:
        json.dump({"status": "noop", "removed": 0}, sys.stdout)
        sys.stdout.write("\n")
        return 0

    sb = validate_sandbox_root(sandbox_str) if sandbox_str else None
    is_live_host = sb is None
    candidates = safe_resolve_within_sandbox(Path(target_str), sb)
    removed_count = 0
    perm_skipped = 0

    def _on_rm_err(_func: Any, _path: str, _exc: BaseException) -> None:
        nonlocal perm_skipped
        if is_live_host and isinstance(_exc, OSError):
            perm_skipped += 1
            return
        raise _exc

    for cand in candidates:
        if cand.resolve() in PROTECTED_HOST_PATHS:
            raise RuntimeError(f"Refusing operation on protected path: {cand}")
        try:
            exists_now = cand.exists() or cand.is_symlink()
        except OSError:
            if is_live_host:
                perm_skipped += 1
                continue
            raise
        if not exists_now:
            continue

        if dry_run:
            removed_count += 1
            continue

        try:
            if cand.is_symlink() or cand.is_file():
                if zero_fill:
                    _zero_and_unlink_file(cand)
                else:
                    cand.unlink(missing_ok=True)
                removed_count += 1
            elif cand.is_dir():
                if zero_fill:
                    for sub in sorted(cand.rglob("*"), reverse=True):
                        try:
                            if sub.is_file() or sub.is_symlink():
                                _zero_and_unlink_file(sub)
                        except OSError:
                            if is_live_host:
                                perm_skipped += 1
                            else:
                                raise
                if children_only:
                    for child in list(cand.iterdir()):
                        try:
                            if child.is_dir() and not child.is_symlink():
                                shutil.rmtree(child, onexc=_on_rm_err)
                            else:
                                child.unlink(missing_ok=True)
                            removed_count += 1
                        except OSError:
                            if is_live_host:
                                perm_skipped += 1
                            else:
                                raise
                else:
                    shutil.rmtree(cand, onexc=_on_rm_err)
                    removed_count += 1
        except OSError:
            if is_live_host:
                perm_skipped += 1
            else:
                raise

    status_label = "dry-run" if dry_run else ("partial_permission" if perm_skipped > 0 else "ok")
    json.dump({"status": status_label, "removed": removed_count, "skipped_permission": perm_skipped}, sys.stdout)
    sys.stdout.write("\n")
    return 0


def cmd_resolve_targets() -> int:
    req = _read_req_or_nul("resolve-targets")
    sandbox_str = req.get("sandbox_root") or ""
    invoking_home = req.get("invoking_home") or os.path.expanduser("~")
    sandbox_root = validate_sandbox_root(sandbox_str) if sandbox_str else None
    explicit_paths = req.get("explicit_paths") or []

    resolved_paths: list[str] = []
    for p_str in explicit_paths:
        if not p_str or not p_str.strip():
            continue
        for mapped in normalize_user_target_input(p_str, invoking_home, sandbox_root):
            s_mapped = str(mapped)
            if s_mapped not in resolved_paths:
                resolved_paths.append(s_mapped)
                sys.stdout.write(s_mapped + "\n")
    return 0


def quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _is_live_permission_or_lock_error(exc: BaseException) -> bool:
    if isinstance(exc, PermissionError):
        return True
    if isinstance(exc, OSError) and getattr(exc, "errno", None) in (1, 13, 16, 30):
        return True
    if isinstance(exc, sqlite3.OperationalError):
        msg = str(exc).lower()
        for hint in (
            "authorization denied",
            "not authorized",
            "unable to open",
            "readonly",
            "read-only",
            "permission",
            "operation not permitted",
            "database is locked",
            "busy",
        ):
            if hint in msg:
                return True
    return False


def cmd_sanitize_sqlite() -> int:
    req = _read_req_or_nul("sanitize-sqlite")
    db_path = Path(req["db_path"])
    sandbox_str = req.get("sandbox_root") or ""
    is_live_host = not bool(sandbox_str)
    dry_run = bool(req.get("dry_run", True))
    wipe_all = bool(req.get("wipe_all", False))
    tokens = list(
        dict.fromkeys(
            t.strip().lower()
            for t in (req.get("tokens") or [])
            if isinstance(t, str) and len(t.strip()) >= 3
        )
    )

    try:
        is_reg = db_path.is_file()
    except OSError as exc:
        if is_live_host and _is_live_permission_or_lock_error(exc):
            json.dump({"status": "skipped_permission", "db_path": str(db_path)}, sys.stdout)
            sys.stdout.write("\n")
            return 0
        raise

    if not is_reg:
        json.dump({"status": "absent", "db_path": str(db_path)}, sys.stdout)
        sys.stdout.write("\n")
        return 0

    wal_path = Path(f"{db_path}-wal")
    shm_path = Path(f"{db_path}-shm")
    jrn_path = Path(f"{db_path}-journal")

    if dry_run:
        uri = f"file:{db_path}?mode=ro&immutable=1"
        tables_count = 0
        try:
            conn = sqlite3.connect(uri, uri=True)
            rows = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
            ).fetchall()
            tables_count = len(rows)
            conn.close()
        except (sqlite3.Error, OSError):
            pass
        json.dump(
            {
                "status": "dry-run",
                "db_path": str(db_path),
                "user_tables": tables_count,
                "wal_present": wal_path.exists(),
                "shm_present": shm_path.exists(),
                "mode": "wipe_all" if (wipe_all or not tokens) else "surgical_tokens",
            },
            sys.stdout,
        )
        sys.stdout.write("\n")
        return 0

    effective_wipe_all = wipe_all or (len(tokens) == 0)

    # Precompute string & multi-encoding byte needles once for O(1)-AST-depth row matching
    str_tokens = tuple(tokens)
    utf8_tokens = tuple(t.encode("utf-8") for t in tokens)
    utf16le_tokens = tuple(t.encode("utf-16-le") for t in tokens)
    utf16be_tokens = tuple(t.encode("utf-16-be") for t in tokens)

    def _row_matcher(*vals: Any) -> int:
        for v in vals:
            if v is None:
                continue
            if isinstance(v, str):
                low_s = v.lower()
                if any(t in low_s for t in str_tokens):
                    return 1
            elif isinstance(v, (bytes, bytearray, memoryview)):
                b = bytes(v)
                low_b = b.lower()
                if (
                    any(ut in low_b for ut in utf8_tokens)
                    or any(u16 in low_b for u16 in utf16le_tokens)
                    or any(u16b in low_b for u16b in utf16be_tokens)
                ):
                    return 1
            else:
                low_other = str(v).lower()
                if any(t in low_other for t in str_tokens):
                    return 1
        return 0

    orig_meta = _capture_stat(db_path)
    deleted_rows = 0
    try:
        conn = sqlite3.connect(str(db_path), isolation_level=None)
    except (sqlite3.Error, OSError) as exc:
        if is_live_host and _is_live_permission_or_lock_error(exc):
            json.dump({"status": "skipped_permission", "db_path": str(db_path)}, sys.stdout)
            sys.stdout.write("\n")
            return 0
        raise

    try:
        conn.create_function("_obliterate_row_match", -1, _row_matcher)
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = OFF;")
        conn.execute("PRAGMA recursive_triggers = OFF;")
        conn.execute("PRAGMA secure_delete = ON;")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        table_defs = conn.execute(
            "SELECT name, COALESCE(sql, '') FROM sqlite_master "
            "WHERE type='table' AND name NOT LIKE 'sqlite_%';"
        ).fetchall()

        regular_tables: list[str] = []
        for tbl, tbl_sql in table_defs:
            is_virtual = tbl_sql.lstrip().upper().startswith("CREATE VIRTUAL TABLE")
            qtbl = quote_ident(tbl)
            try:
                if effective_wipe_all:
                    cur = conn.execute(f"DELETE FROM {qtbl};")
                    deleted_rows += max(cur.rowcount, 0)
                else:
                    col_info = conn.execute(f"PRAGMA table_info({qtbl});").fetchall()
                    col_names = [c[1] for c in col_info]
                    if not col_names:
                        continue
                    # Chunk columns in groups of 50 -> expression tree depth <= 4 & 0 SQL bind vars
                    chunk_clauses: list[str] = []
                    for idx in range(0, len(col_names), 50):
                        cols_csv = ", ".join(quote_ident(c) for c in col_names[idx : idx + 50])
                        chunk_clauses.append(f"_obliterate_row_match({cols_csv}) = 1")
                    where_sql = " OR ".join(chunk_clauses)
                    cur = conn.execute(f"DELETE FROM {qtbl} WHERE {where_sql};")
                    deleted_rows += max(cur.rowcount, 0)
                if not is_virtual:
                    regular_tables.append(tbl)
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if is_virtual or any(
                    k in msg
                    for k in ("no such module", "no such tokenizer", "no such function", "vtable")
                ):
                    continue
                raise

        has_seq = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence';"
        ).fetchone()
        if has_seq:
            if effective_wipe_all:
                conn.execute("DELETE FROM sqlite_sequence;")
            else:
                for tbl in regular_tables:
                    cnt = conn.execute(f"SELECT COUNT(*) FROM {quote_ident(tbl)};").fetchone()[0]
                    if cnt == 0:
                        conn.execute("DELETE FROM sqlite_sequence WHERE name = ?;", (tbl,))

        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        try:
            conn.execute("PRAGMA journal_mode = DELETE;")
        except sqlite3.OperationalError:
            if not is_live_host:
                raise
        conn.execute("VACUUM;")
        conn.execute("PRAGMA secure_delete = ON;")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

        freelist_cnt = conn.execute("PRAGMA freelist_count;").fetchone()[0]
        jmode = conn.execute("PRAGMA journal_mode;").fetchone()[0].lower()
        integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0].lower()
    except (sqlite3.Error, OSError) as exc:
        if is_live_host and _is_live_permission_or_lock_error(exc):
            json.dump({"status": "skipped_permission", "db_path": str(db_path)}, sys.stdout)
            sys.stdout.write("\n")
            return 0
        raise
    finally:
        conn.close()

    _restore_stat(db_path, orig_meta)

    if jmode == "delete":
        for sidecar in (wal_path, shm_path, jrn_path):
            try:
                if sidecar.exists() or sidecar.is_symlink():
                    sidecar.unlink()
            except OSError:
                if not is_live_host:
                    raise

    try:
        raw_bytes = db_path.read_bytes()
        if len(raw_bytes) >= 100 and raw_bytes[:16] == b"SQLite format 3\x00":
            first_trunk, total_free = struct.unpack(">II", raw_bytes[32:40])
        else:
            first_trunk, total_free = (0, 0)
    except OSError:
        if is_live_host:
            first_trunk, total_free = (0, 0)
        else:
            raise

    if not is_live_host and (
        freelist_cnt != 0
        or first_trunk != 0
        or total_free != 0
        or integrity != "ok"
        or jmode != "delete"
    ):
        raise RuntimeError(
            f"SQLite post-sanitization verification failed for {db_path}: "
            f"freelist={freelist_cnt}/{total_free}, journal_mode={jmode}, integrity={integrity}"
        )

    out_status = (
        "sanitized_wal_active" if (is_live_host and jmode != "delete") else "sanitized"
    )
    json.dump(
        {
            "status": out_status,
            "db_path": str(db_path),
            "deleted_rows": deleted_rows,
            "freelist_count": freelist_cnt,
            "journal_mode": jmode,
            "integrity": integrity,
        },
        sys.stdout,
    )
    sys.stdout.write("\n")
    return 0


def _scalar_matches_tokens(val: Any, tokens: list[str]) -> bool:
    if isinstance(val, str):
        low = val.lower()
        return any(t in low for t in tokens)
    if isinstance(val, bytes):
        low_txt = val.decode("utf-8", errors="ignore").lower()
        low_hex = val.hex().lower()
        return any(t in low_txt or t.encode("utf-8").hex() in low_hex for t in tokens)
    return False


def _tree_has_token(obj: Any, tokens: list[str]) -> bool:
    if isinstance(obj, dict):
        return any(
            _scalar_matches_tokens(str(k), tokens) or _tree_has_token(v, tokens)
            for k, v in obj.items()
        )
    if isinstance(obj, (list, tuple)):
        return any(_tree_has_token(x, tokens) for x in obj)
    if isinstance(obj, bytes) and obj.startswith((b"bplist00", b"<?xml")):
        try:
            return _tree_has_token(plistlib.loads(obj), tokens)
        except Exception:  # noqa: BLE001
            pass
    return _scalar_matches_tokens(obj, tokens)


def _prune_plist_ast(obj: Any, tokens: list[str]) -> tuple[Any, int]:
    if isinstance(obj, dict):
        cleaned: dict[Any, Any] = {}
        pruned = 0
        for k, v in obj.items():
            if _scalar_matches_tokens(str(k), tokens):
                pruned += 1
                continue
            if isinstance(v, dict):
                had_entries = len(v) > 0
                sub_v, sub_p = _prune_plist_ast(v, tokens)
                pruned += sub_p
                if had_entries and len(sub_v) == 0:
                    continue
                cleaned[k] = sub_v
            elif isinstance(v, list):
                sub_v, sub_p = _prune_plist_ast(v, tokens)
                pruned += sub_p
                cleaned[k] = sub_v
            elif isinstance(v, bytes) and v.startswith((b"bplist00", b"<?xml")):
                nested_fmt = (
                    plistlib.FMT_BINARY if v.startswith(b"bplist00") else plistlib.FMT_XML
                )
                try:
                    nested_obj = plistlib.loads(v)
                    had_nested = isinstance(nested_obj, dict) and len(nested_obj) > 0
                    pruned_nested, sub_p = _prune_plist_ast(nested_obj, tokens)
                    pruned += sub_p
                    if had_nested and isinstance(pruned_nested, dict) and len(pruned_nested) == 0:
                        continue
                    cleaned[k] = plistlib.dumps(pruned_nested, fmt=nested_fmt)
                except Exception:  # noqa: BLE001
                    if _scalar_matches_tokens(v, tokens):
                        pruned += 1
                    else:
                        cleaned[k] = v
            else:
                if _scalar_matches_tokens(v, tokens):
                    pruned += 1
                else:
                    cleaned[k] = v
        return cleaned, pruned

    if isinstance(obj, list):
        out_list: list[Any] = []
        pruned = 0
        for item in obj:
            if isinstance(item, dict):
                # Treat dict elements inside arrays as atomic structured records
                if _tree_has_token(item, tokens):
                    pruned += 1
                else:
                    out_list.append(item)
            elif isinstance(item, list):
                sub_l, sub_p = _prune_plist_ast(item, tokens)
                pruned += sub_p
                out_list.append(sub_l)
            else:
                if _tree_has_token(item, tokens):
                    pruned += 1
                else:
                    out_list.append(item)
        return out_list, pruned

    return obj, 0


def _atomic_zero_and_replace(fpath: Path, new_bytes: bytes) -> None:
    orig_meta = _capture_stat(fpath)
    try:
        old_sz = fpath.stat().st_size
        if 0 < old_sz <= 16 * 1024 * 1024:
            with fpath.open("r+b") as handle:
                handle.write(b"\x00" * old_sz)
                handle.flush()
                os.fsync(handle.fileno())
    except OSError:
        pass
    tmp_path = fpath.with_name(f".{fpath.name}.ablate_work")
    try:
        tmp_path.write_bytes(new_bytes)
        _restore_stat(tmp_path, orig_meta)
        os.replace(tmp_path, fpath)
        _restore_stat(fpath, orig_meta)
    finally:
        tmp_path.unlink(missing_ok=True)


def cmd_ablate_bplist() -> int:
    req = _read_req_or_nul("ablate-bplist")
    target_str = req.get("target") or ""
    sandbox_str = req.get("sandbox_root") or ""
    dry_run = bool(req.get("dry_run", True))
    tokens = [
        t.lower()
        for t in (req.get("tokens") or [])
        if isinstance(t, str) and len(t.strip()) >= 3
    ]

    sb = validate_sandbox_root(sandbox_str) if sandbox_str else None
    is_live_host = sb is None
    candidates = safe_resolve_within_sandbox(Path(target_str), sb) if target_str else []
    total_pruned = 0

    for cand in candidates:
        try:
            if not cand.is_file():
                continue
            raw = cand.read_bytes()
            fmt = plistlib.FMT_BINARY if raw.startswith(b"bplist00") else plistlib.FMT_XML
            parsed = plistlib.loads(raw)
            cleaned, pruned = _prune_plist_ast(parsed, tokens)
            total_pruned += pruned
            if not dry_run:
                rebuilt = plistlib.dumps(cleaned, fmt=fmt)
                _atomic_zero_and_replace(cand, rebuilt)
        except OSError:
            if not is_live_host:
                raise

    json.dump({"status": "dry-run" if dry_run else "ablated", "pruned_nodes": total_pruned}, sys.stdout)
    sys.stdout.write("\n")
    return 0


def _line_matches_tokens(line: str, tokens: list[str]) -> bool:
    low = line.lower()
    if any(t in low for t in tokens):
        return True
    stripped = line.strip()
    if stripped.startswith("{") and stripped.endswith("}"):
        try:
            obj = json.loads(stripped)
            flat = json.dumps(obj, ensure_ascii=False).lower()
            if any(t in flat for t in tokens):
                return True
        except Exception:  # noqa: BLE001
            pass
    return False


def cmd_ablate_log() -> int:
    req = _read_req_or_nul("ablate-log")
    target_str = req.get("target") or ""
    sandbox_str = req.get("sandbox_root") or ""
    dry_run = bool(req.get("dry_run", True))
    tokens = [
        t.lower()
        for t in (req.get("tokens") or [])
        if isinstance(t, str) and len(t.strip()) >= 3
    ]

    sb = validate_sandbox_root(sandbox_str) if sandbox_str else None
    is_live_host = sb is None
    candidates = safe_resolve_within_sandbox(Path(target_str), sb) if target_str else []
    removed_lines = 0
    kept_lines = 0

    for cand in candidates:
        try:
            if not cand.is_file():
                continue
            raw = cand.read_bytes()
            is_gz = cand.suffix.lower() == ".gz" or raw[:2] == b"\x1f\x8b"
            text_bytes = gzip.decompress(raw) if is_gz else raw
            text = text_bytes.decode("utf-8", errors="surrogateescape")

            retained: list[str] = []
            for ln in text.splitlines(keepends=True):
                if tokens and _line_matches_tokens(ln, tokens):
                    removed_lines += 1
                else:
                    retained.append(ln)
                    kept_lines += 1

            if not dry_run:
                out_raw = "".join(retained).encode("utf-8", errors="surrogateescape")
                final_bytes = gzip.compress(out_raw, mtime=0) if is_gz else out_raw
                _atomic_zero_and_replace(cand, final_bytes)
        except OSError:
            if not is_live_host:
                raise

    json.dump(
        {
            "status": "dry-run" if dry_run else "compacted",
            "removed_lines": removed_lines,
            "kept_lines": kept_lines,
        },
        sys.stdout,
    )
    sys.stdout.write("\n")
    return 0


def main() -> int:
    if len(sys.argv) != 2:
        print(
            "Usage: sanitize_helpers.py <resolve-targets|sanitize-sqlite|remove-path|ablate-bplist|ablate-log>",
            file=sys.stderr,
        )
        return 64
    sub = sys.argv[1]
    if sub == "resolve-targets":
        return cmd_resolve_targets()
    if sub == "sanitize-sqlite":
        return cmd_sanitize_sqlite()
    if sub == "remove-path":
        return cmd_remove_path()
    if sub == "ablate-bplist":
        return cmd_ablate_bplist()
    if sub == "ablate-log":
        return cmd_ablate_log()
    print(f"Unknown helper subcommand: {sub}", file=sys.stderr)
    return 64


if __name__ == "__main__":
    sys.exit(main())
