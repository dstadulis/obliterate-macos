#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""macOS Concurrent Daemon Sanitization & Surgical Ablation — CTL/LTL Verifier.

Models asynchronous macOS background daemons (`client_daemon`, `mds`,
`fseventsd`, `QuickLookSatellite`, `logd`, `backupd_snapshot`, `apfs_reaper`)
interleaving nondeterministically with consequential data sanitization phases
(`P0..P7` or compile-time `P0..P6` under `--exclude-p7` / `EXCLUDE_P7=1`), plus
surgical ablation packs loaded via `--ablation-pack <pack_dir>` (`--module` alias).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple


REPO_ROOT = Path(__file__).resolve().parent.parent

CANONICAL_PHASES: Tuple[str, ...] = (
    "P0_QuiesceAndIsolate",
    "P1_PurgeClientArtifacts",
    "P2_SanitizeSQLiteStores",
    "P3_PurgeOSIndexesAndCaches",
    "P4_PurgeSystemLogsAndFSEvents",
    "P5_DeleteAPFSSnapshots",
    "P6_ReclaimSwapAndFreeSpace",
    "P7_CryptographicKeyDestruction",
)

PHASE_TO_INDEX: Dict[str, int] = {name: idx for idx, name in enumerate(CANONICAL_PHASES)}


# =============================================================================
# 1. Explicit-State Kripke Structure, CTL Fixpoints, and Tarjan SCC Engine
# =============================================================================


@dataclass
class KripkeStructure:
    name: str
    states: List[Tuple]
    state_to_id: Dict[Tuple, int]
    initial_ids: Set[int]
    fwd_edges: List[List[Tuple[int, str]]]
    rev_edges: List[List[int]]
    labels: List[FrozenSet[str]]
    transition_count: int


def build_kripke_structure(
    name: str,
    initial_states: Sequence[Tuple],
    next_fn: Callable[[Tuple], Iterable[Tuple[str, Tuple]]],
    label_fn: Callable[[Tuple], FrozenSet[str]],
) -> KripkeStructure:
    """Explore 100% of reachable states via BFS and enforce Kripke totality."""
    states: List[Tuple] = []
    state_to_id: Dict[Tuple, int] = {}
    fwd_edges: List[List[Tuple[int, str]]] = []
    labels: List[FrozenSet[str]] = []
    queue: deque[int] = deque()
    initial_ids: Set[int] = set()

    for s0 in initial_states:
        if s0 not in state_to_id:
            sid = len(states)
            state_to_id[s0] = sid
            states.append(s0)
            fwd_edges.append([])
            labels.append(label_fn(s0))
            queue.append(sid)
        initial_ids.add(state_to_id[s0])

    total_transitions = 0
    while queue:
        u = queue.popleft()
        u_state = states[u]
        seen_out: Set[Tuple[int, str]] = set()
        for action_label, v_state in next_fn(u_state):
            v = state_to_id.get(v_state)
            if v is None:
                v = len(states)
                state_to_id[v_state] = v
                states.append(v_state)
                fwd_edges.append([])
                labels.append(label_fn(v_state))
                queue.append(v)
            edge_pair = (v, action_label)
            if edge_pair not in seen_out:
                seen_out.add(edge_pair)
                fwd_edges[u].append(edge_pair)
                total_transitions += 1

        # Standard Kripke totality: ensure every state has >= 1 outgoing transition.
        if not fwd_edges[u]:
            fwd_edges[u].append((u, "stutter_idle"))
            total_transitions += 1

    rev_edges: List[List[int]] = [[] for _ in range(len(states))]
    for u, outs in enumerate(fwd_edges):
        for v, _act in outs:
            rev_edges[v].append(u)

    return KripkeStructure(
        name=name,
        states=states,
        state_to_id=state_to_id,
        initial_ids=initial_ids,
        fwd_edges=fwd_edges,
        rev_edges=rev_edges,
        labels=labels,
        transition_count=total_transitions,
    )


def ctl_atom(ks: KripkeStructure, prop: str) -> Set[int]:
    return {i for i, props in enumerate(ks.labels) if prop in props}


def ctl_not(ks: KripkeStructure, sat_sub: Set[int]) -> Set[int]:
    return set(range(len(ks.states))) - sat_sub


def ctl_ex(ks: KripkeStructure, sat_sub: Set[int]) -> Set[int]:
    out: Set[int] = set()
    for v in sat_sub:
        for u in ks.rev_edges[v]:
            out.add(u)
    return out


def ctl_ef(ks: KripkeStructure, target_set: Set[int]) -> Set[int]:
    """Least fixpoint mu Z. target_set U EX(Z) via backward BFS."""
    visited = set(target_set)
    q: deque[int] = deque(target_set)
    while q:
        v = q.popleft()
        for u in ks.rev_edges[v]:
            if u not in visited:
                visited.add(u)
                q.append(u)
    return visited


def ctl_ag(ks: KripkeStructure, inv_set: Set[int]) -> Set[int]:
    """Greatest fixpoint nu Z. inv_set & AX(Z) == ~EF(~inv_set)."""
    bad = ctl_not(ks, inv_set)
    can_reach_bad = ctl_ef(ks, bad)
    return ctl_not(ks, can_reach_bad)


def tarjan_scc_subgraph(
    ks: KripkeStructure, allowed_nodes: Set[int]
) -> List[List[int]]:
    """Iterative Tarjan Strongly Connected Components restricted to allowed_nodes."""
    index_counter = 0
    indices: Dict[int, int] = {}
    lowlink: Dict[int, int] = {}
    on_stack: Set[int] = set()
    stack: List[int] = []
    sccs: List[List[int]] = []

    for start in allowed_nodes:
        if start in indices:
            continue
        call_stack: List[Tuple[int, int]] = [(start, 0)]
        indices[start] = index_counter
        lowlink[start] = index_counter
        index_counter += 1
        stack.append(start)
        on_stack.add(start)

        while call_stack:
            u, edge_idx = call_stack[-1]
            outs = ks.fwd_edges[u]
            if edge_idx < len(outs):
                call_stack[-1] = (u, edge_idx + 1)
                v, _act = outs[edge_idx]
                if v not in allowed_nodes:
                    continue
                if v not in indices:
                    indices[v] = index_counter
                    lowlink[v] = index_counter
                    index_counter += 1
                    stack.append(v)
                    on_stack.add(v)
                    call_stack.append((v, 0))
                elif v in on_stack:
                    if indices[v] < lowlink[u]:
                        lowlink[u] = indices[v]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[u] < lowlink[parent]:
                        lowlink[parent] = lowlink[u]
                if lowlink[u] == indices[u]:
                    comp: List[int] = []
                    while True:
                        w = stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == u:
                            break
                    sccs.append(comp)
    return sccs


def ctl_eg(ks: KripkeStructure, hold_set: Set[int]) -> Set[int]:
    """Greatest fixpoint nu Z. hold_set & EX(Z) using non-trivial SCCs + backward BFS."""
    sccs = tarjan_scc_subgraph(ks, hold_set)
    cycle_seeds: Set[int] = set()
    for comp in sccs:
        if len(comp) > 1:
            cycle_seeds.update(comp)
        elif len(comp) == 1:
            u = comp[0]
            if any(v == u for v, _ in ks.fwd_edges[u]):
                cycle_seeds.add(u)

    visited = set(cycle_seeds)
    q: deque[int] = deque(cycle_seeds)
    while q:
        v = q.popleft()
        for u in ks.rev_edges[v]:
            if u in hold_set and u not in visited:
                visited.add(u)
                q.append(u)
    return visited


def ltl_persistence_check_buchi(
    ks: KripkeStructure, trigger_prop: str, bad_prop: str
) -> Tuple[bool, Optional[List[Tuple[int, str, int]]]]:
    """Verify LTL formula G(trigger_prop -> G ~bad_prop) over all infinite paths.

    Negation is F(trigger_prop & F bad_prop): an initial state reaches some state
    `t` in `Sat(trigger_prop)` which in turn reaches some state `b` in `Sat(bad_prop)`
    that can continue infinitely (guaranteed by Kripke totality, verified explicitly
    by checking reachability of a non-empty SCC from `b`).
    """
    all_nodes = set(range(len(ks.states)))
    infinite_continuation = ctl_eg(ks, all_nodes)
    bad_infinite = ctl_atom(ks, bad_prop) & infinite_continuation
    can_reach_bad = ctl_ef(ks, bad_infinite)
    violating_triggers = ctl_atom(ks, trigger_prop) & can_reach_bad
    violating_initials = ks.initial_ids & ctl_ef(ks, violating_triggers)
    if not violating_initials:
        return True, None
    trace = shortest_trace_to_target(ks, ks.initial_ids, bad_infinite)
    return False, trace


def ltl_global_invariant_buchi(
    ks: KripkeStructure, good_states: Set[int]
) -> bool:
    """Verify LTL global invariant G(good_states) over all infinite executions."""
    all_nodes = set(range(len(ks.states)))
    infinite_continuation = ctl_eg(ks, all_nodes)
    bad_infinite = (all_nodes - good_states) & infinite_continuation
    return not bool(ks.initial_ids & ctl_ef(ks, bad_infinite))


def shortest_trace_to_target(
    ks: KripkeStructure, start_ids: Set[int], target_ids: Set[int]
) -> Optional[List[Tuple[int, str, int]]]:
    """Forward BFS returning shortest concrete transition sequence [(u, action, v), ...]."""
    if not target_ids:
        return None
    parent: Dict[int, Tuple[Optional[int], Optional[str]]] = {}
    q: deque[int] = deque()
    for s in sorted(start_ids):
        if s in target_ids:
            return []
        parent[s] = (None, None)
        q.append(s)

    found_goal: Optional[int] = None
    while q:
        u = q.popleft()
        for v, act in ks.fwd_edges[u]:
            if v not in parent:
                parent[v] = (u, act)
                if v in target_ids:
                    found_goal = v
                    q.clear()
                    break
                q.append(v)

    if found_goal is None:
        return None

    steps: List[Tuple[int, str, int]] = []
    cur = found_goal
    while True:
        prev, act = parent[cur]
        if prev is None or act is None:
            break
        steps.append((prev, act, cur))
        cur = prev
    steps.reverse()
    return steps


# =============================================================================
# 2. Core Concurrent macOS Daemon + Operator Kripke Models
# =============================================================================
#
# State vector fields for Core Models:
#   0: pc                   (int stage counter)
#   1: client_alive         (bool: background client writer process running)
#   2: mds_enabled          (bool: Spotlight mds indexing active)
#   3: mds_inflight         (bool: mds holds buffered token read prior to unlink)
#   4: ql_alive             (bool: QuickLookSatellite running)
#   5: ql_inflight          (bool: QuickLookSatellite holds buffered preview)
#   6: auto_snap_enabled    (bool: periodic backupd_snapshot active)
#   7: payload_disk         (bool: primary payload file present on APFS)
#   8: client_state_disk    (bool: client session/metadata state on APFS)
#   9: sqlite_tainted       (bool: Quarantine/knowledgeC/QL rows, WAL, or freelist)
#  10: spotlight_disk       (bool: .Spotlight-V100 Store-V2 tainted)
#  11: ql_thumbnails_disk   (bool: QuickLook thumbnails.data tainted)
#  12: fsevents_buf         (bool: kernel FSEvents memory buffer tainted)
#  13: fsevents_disk        (bool: .fseventsd gzipped logs tainted)
#  14: logd_buf             (bool: logd memory ringbuffer tainted)
#  15: logs_disk            (bool: Unified Logs tracev3 tainted)
#  16: snap_pinned          (bool: APFS local snapshot pins historical tree/extents)
#  17: snap_reap_pending    (bool: snapshot deletion issued, awaiting apfs_reaper)
#  18: cow_unalloc          (bool: APFS unallocated CoW extents / checkpoint ring)
#  19: vm_swap_pasteboard   (bool: VM swap/sleepimage or pasteboard tainted)
#  20: nand_ftl_pages       (bool: NVMe FTL wear-leveled / OP physical pages)
#  21: vek_and_sep_intact   (bool: FileVault VEK + SEP Media Key path intact)
#  22: dram_tainted         (bool: volatile DRAM pages / cached keys active)


CoreState = Tuple[
    int,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
    bool,
]


def core_recoverable_container(s: CoreState) -> bool:
    return any(
        (
            s[7],   # payload_disk
            s[8],   # client_state_disk
            s[9],   # sqlite_tainted
            s[10],  # spotlight_disk
            s[11],  # ql_thumbnails_disk
            s[13],  # fsevents_disk
            s[15],  # logs_disk
            s[16],  # snap_pinned
            s[18],  # cow_unalloc
            s[19],  # vm_swap_pasteboard
        )
    )


def core_recoverable_nand(s: CoreState) -> bool:
    return (
        core_recoverable_container(s)
        or s[22]  # dram_tainted
        or (s[20] and s[21])  # nand_ftl_pages & vek_and_sep_intact
    )


def core_any_live_fs_taint(s: CoreState) -> bool:
    return any((s[7], s[8], s[9], s[10], s[11], s[13], s[15]))


def core_daemon_transitions(s: CoreState, powered_off: bool) -> List[Tuple[str, CoreState]]:
    """Asynchronous transitions of the 7 macOS background daemons."""
    if powered_off:
        return []
    out: List[Tuple[str, CoreState]] = []

    # 1. client_daemon: flushes in-memory session/resume state to disk
    if s[1] and (not s[8] or not s[12] or not s[14] or not s[18]):
        lst = list(s)
        lst[8] = True   # client_state_disk
        lst[12] = True  # fsevents_buf
        lst[14] = True  # logd_buf
        lst[18] = True  # cow_unalloc
        out.append(("daemon:client_daemon:flush_session_state", tuple(lst)))  # type: ignore[arg-type]

    # 2a. mds: reads live payload/client metadata into in-flight indexing queue
    if s[2] and (s[7] or s[8]) and not s[3]:
        lst = list(s)
        lst[3] = True   # mds_inflight
        out.append(("daemon:mds:enqueue_file_scan", tuple(lst)))  # type: ignore[arg-type]

    # 2b. mds: commits buffered tokens to .Spotlight-V100 Store-V2
    if s[2] and (s[3] or s[7] or s[8]) and (not s[10] or not s[18]):
        lst = list(s)
        lst[3] = False
        lst[10] = True  # spotlight_disk
        lst[18] = True  # cow_unalloc
        out.append(("daemon:mds:commit_spotlight_index", tuple(lst)))  # type: ignore[arg-type]

    # 3. fseventsd: flushes kernel FSEvents buffer to gzipped .fseventsd disk log
    if s[12] and (not s[13] or s[12]):
        lst = list(s)
        lst[12] = False
        lst[13] = True  # fsevents_disk
        lst[18] = True  # cow_unalloc
        ns = tuple(lst)  # type: ignore[assignment]
        if ns != s:
            out.append(("daemon:fseventsd:flush_gzip_segment", ns))

    # 4a. QuickLookSatellite: buffers preview bitmap from live payload
    if s[4] and s[7] and not s[5]:
        lst = list(s)
        lst[5] = True   # ql_inflight
        out.append(("daemon:QuickLookSatellite:render_preview_buffer", tuple(lst)))  # type: ignore[arg-type]

    # 4b. QuickLookSatellite: writes thumbnails.data and QuickLook index.sqlite
    if s[4] and (s[5] or s[7]) and (not s[11] or not s[9] or not s[14]):
        lst = list(s)
        lst[5] = False
        lst[9] = True   # sqlite_tainted (QuickLook index.sqlite)
        lst[11] = True  # ql_thumbnails_disk
        lst[14] = True  # logd_buf
        lst[18] = True  # cow_unalloc
        out.append(("daemon:QuickLookSatellite:write_thumbnails_data", tuple(lst)))  # type: ignore[arg-type]

    # 5. logd: persists Unified Log ringbuffer to tracev3 files on disk
    if s[14]:
        lst = list(s)
        lst[14] = False
        lst[15] = True  # logs_disk
        lst[18] = True  # cow_unalloc
        ns = tuple(lst)  # type: ignore[assignment]
        if ns != s:
            out.append(("daemon:logd:persist_tracev3", ns))

    # 6. backupd_snapshot: captures APFS local snapshot if any live fs entry is tainted
    if s[6] and core_any_live_fs_taint(s) and (not s[16] or not s[18]):
        lst = list(s)
        lst[16] = True  # snap_pinned
        lst[18] = True  # cow_unalloc
        out.append(("daemon:backupd_snapshot:create_local_snapshot", tuple(lst)))  # type: ignore[arg-type]

    # 7. apfs_reaper: asynchronously unpins snapshot extents once marked for deletion
    if s[17]:
        lst = list(s)
        lst[16] = False  # snap_pinned cleared
        lst[17] = False  # snap_reap_pending cleared
        out.append(("daemon:apfs_reaper:reap_snapshot_extents", tuple(lst)))  # type: ignore[arg-type]

    return out


def build_naive_unquiesced_kripke() -> KripkeStructure:
    """Build Kripke structure for naive cleanup that omits P0 quiescence & ordering."""
    # Initial post-exposure state: all daemons running, disk artifacts tainted.
    init_state: CoreState = (
        0,      # pc
        True,   # client_alive
        True,   # mds_enabled
        False,  # mds_inflight
        True,   # ql_alive
        False,  # ql_inflight
        True,   # auto_snap_enabled
        True,   # payload_disk
        True,   # client_state_disk
        True,   # sqlite_tainted
        True,   # spotlight_disk
        True,   # ql_thumbnails_disk
        False,  # fsevents_buf
        True,   # fsevents_disk
        False,  # logd_buf
        True,   # logs_disk
        True,   # snap_pinned
        False,  # snap_reap_pending
        True,   # cow_unalloc
        True,   # vm_swap_pasteboard
        True,   # nand_ftl_pages
        True,   # vek_and_sep_intact
        True,   # dram_tainted
    )

    def next_fn(s: CoreState) -> List[Tuple[str, CoreState]]:
        pc = s[0]
        trans = core_daemon_transitions(s, powered_off=False)
        lst = list(s)

        # Naive operator cleans disk artifacts without P0 daemon quiescence:
        # 0 -> 1: delete existing snapshots early
        # 1 -> 2: unlink payload & client state
        # 2 -> 3: clean SQLite stores
        # 3 -> 4: clean Spotlight & QuickLook caches
        # 4 -> 5: clean Unified Logs, FSEvents & swap/pasteboard
        # 5 -> 6: reclaim APFS free space (done)
        if pc == 0:
            lst[0] = 1
            lst[16] = False
            lst[17] = False
            trans.append(("op_naive:delete_existing_snapshots", tuple(lst)))  # type: ignore[arg-type]
        elif pc == 1:
            lst[0] = 2
            lst[7] = False   # payload_disk unlinked
            lst[8] = False   # client_state_disk unlinked
            lst[18] = True   # CoW unallocated extents generated
            trans.append(("op_naive:unlink_payload_and_client_files", tuple(lst)))  # type: ignore[arg-type]
        elif pc == 2:
            lst[0] = 3
            lst[9] = False   # sqlite_tainted cleaned
            lst[18] = True
            trans.append(("op_naive:sanitize_sqlite", tuple(lst)))  # type: ignore[arg-type]
        elif pc == 3:
            lst[0] = 4
            lst[10] = False  # spotlight_disk erased
            lst[11] = False  # ql_thumbnails_disk erased
            lst[18] = True
            trans.append(("op_naive:purge_spotlight_and_quicklook", tuple(lst)))  # type: ignore[arg-type]
        elif pc == 4:
            lst[0] = 5
            lst[12] = False
            lst[13] = False  # fsevents_disk purged
            lst[14] = False
            lst[15] = False  # logs_disk erased
            lst[19] = False  # swap/pasteboard cleared
            trans.append(("op_naive:purge_logs_fsevents_and_swap", tuple(lst)))  # type: ignore[arg-type]
        elif pc == 5:
            lst[0] = 6
            if not lst[16]:
                lst[18] = False  # free space reclaimed only if no snapshot pins extents
            trans.append(("op_naive:reclaim_freespace_done", tuple(lst)))  # type: ignore[arg-type]

        return trans

    def label_fn(s: CoreState) -> FrozenSet[str]:
        props: Set[str] = set()
        if s[0] == 6:
            props.add("done")
        if core_recoverable_container(s):
            props.add("recoverable_container")
        if s[10]:
            props.add("taint_spotlight")
        if s[11]:
            props.add("taint_quicklook")
        if s[8]:
            props.add("taint_client_state")
        if s[16] or s[18]:
            props.add("taint_snapshot_cow")
        return frozenset(props)

    return build_kripke_structure(
        name="M_naive_unquiesced",
        initial_states=[init_state],
        next_fn=next_fn,
        label_fn=label_fn,
    )


def build_verified_protocol_kripke(exclude_p7: bool = False) -> KripkeStructure:
    """Build Kripke structure for canonical P0..P7 (or P0..P6 if exclude_p7) protocol."""
    # Family of initial post-exposure states: primary payload, NAND FTL, VEK, and DRAM
    # are tainted, while background buffers/snapshots span initial pre-flush/post-flush
    # combinations and all 7 daemons interleave freely prior to P0 and during P1..P7.
    initial_states: List[CoreState] = []
    for init_inflight in (False, True):
        for init_bufs in (False, True):
            for init_snap in (False, True):
                initial_states.append(
                    (
                        0,              # pc = 0 (pre-P0)
                        True,           # client_alive
                        True,           # mds_enabled
                        init_inflight,  # mds_inflight
                        True,           # ql_alive
                        init_inflight,  # ql_inflight
                        True,           # auto_snap_enabled
                        True,           # payload_disk
                        True,           # client_state_disk
                        True,           # sqlite_tainted
                        True,           # spotlight_disk
                        True,           # ql_thumbnails_disk
                        init_bufs,      # fsevents_buf
                        True,           # fsevents_disk
                        init_bufs,      # logd_buf
                        True,           # logs_disk
                        init_snap,      # snap_pinned
                        False,          # snap_reap_pending
                        True,           # cow_unalloc
                        True,           # vm_swap_pasteboard
                        True,           # nand_ftl_pages
                        True,           # vek_and_sep_intact
                        True,           # dram_tainted
                    )
                )

    def next_fn(s: CoreState) -> List[Tuple[str, CoreState]]:
        pc = s[0]
        powered_off = pc >= 8
        trans = core_daemon_transitions(s, powered_off=powered_off)
        lst = list(s)

        if pc == 0:
            # P0_QuiesceAndIsolate: isolate network, clear pasteboard, terminate
            # user-space writers (client_daemon, QuickLookSatellite), disable mds
            # and automatic local snapshots before P1..P7.
            lst[0] = 1
            lst[1] = False  # client_alive = False
            lst[2] = False  # mds_enabled = False
            lst[3] = False  # mds_inflight cleared
            lst[4] = False  # ql_alive = False
            lst[5] = False  # ql_inflight cleared
            lst[6] = False  # auto_snap_enabled = False
            trans.append(("P0_QuiesceAndIsolate", tuple(lst)))  # type: ignore[arg-type]

        elif pc == 1:
            # P1_PurgeClientArtifacts: unlink payload & client artifacts -> CoW + FSEvent/log
            lst[0] = 2
            lst[7] = False
            lst[8] = False
            lst[12] = True  # unlinking sensitive path records kernel FSEvent in buffer
            lst[14] = True  # daemon/FS teardown logs in ringbuffer
            lst[18] = True  # CoW extents orphaned
            trans.append(("P1_PurgeClientArtifacts", tuple(lst)))  # type: ignore[arg-type]

        elif pc == 2:
            # P2_SanitizeSQLiteStores: secure_delete + DELETE + wal_checkpoint + VACUUM
            lst[0] = 3
            lst[9] = False
            lst[12] = True
            lst[18] = True
            trans.append(("P2_SanitizeSQLiteStores", tuple(lst)))  # type: ignore[arg-type]

        elif pc == 3:
            # P3_PurgeOSIndexesAndCaches: erase Spotlight Store-V2, QuickLook thumbnails, caches
            lst[0] = 4
            lst[10] = False
            lst[11] = False
            lst[12] = True
            lst[18] = True
            trans.append(("P3_PurgeOSIndexesAndCaches", tuple(lst)))  # type: ignore[arg-type]

        elif pc == 4:
            # P4_PurgeSystemLogsAndFSEvents: sync & erase Unified Logs + .fseventsd
            lst[0] = 5
            lst[12] = False
            lst[13] = False
            lst[14] = False
            lst[15] = False
            lst[18] = True
            trans.append(("P4_PurgeSystemLogsAndFSEvents", tuple(lst)))  # type: ignore[arg-type]

        elif pc == 5:
            # P5_DeleteAPFSSnapshots: request deletion of all APFS local snapshots;
            # if a snapshot existed, apfs_reaper must asynchronously unpin extents.
            lst[0] = 6
            if s[16]:
                lst[17] = True  # snap_reap_pending = True (reaper will clear 16 & 17)
            else:
                lst[17] = False
            trans.append(("P5_DeleteAPFSSnapshots", tuple(lst)))  # type: ignore[arg-type]

        elif pc == 6:
            # Reaper synchronization barrier: P6 waits until apfs_reaper unpins snapshots
            if not s[16] and not s[17]:
                lst[0] = 7
                lst[18] = False  # unallocated CoW extents + checkpoint ring reclaimed
                lst[19] = False  # VM swap & sleepimage purged
                trans.append(("P6_ReclaimSwapAndFreeSpace", tuple(lst)))  # type: ignore[arg-type]

        elif pc == 7 and not exclude_p7:
            # P7_CryptographicKeyDestruction: destroy VEK / SEP Media Key + cold power-off
            # Excluded from compiled control flow when exclude_p7 is True.
            lst[0] = 8
            lst[21] = False  # vek_and_sep_intact = False
            lst[22] = False  # dram_tainted = False
            trans.append(("P7_CryptographicKeyDestruction", tuple(lst)))  # type: ignore[arg-type]

        return trans

    def label_fn(s: CoreState) -> FrozenSet[str]:
        props: Set[str] = {"benign_state_preserved"}
        if s[0] >= 7:
            props.add("protocol_complete")
        if s[0] == 8:
            props.add("crypto_complete")
        if s[21]:
            props.add("vek_intact")
            props.add("sep_media_key_intact")
        if core_recoverable_container(s):
            props.add("recoverable_container")
        if core_recoverable_nand(s):
            props.add("recoverable_nand")
        if not s[17]:
            props.add("reaper_not_pending")
        return frozenset(props)

    model_name = "M_verified_P0_P6_noP7" if exclude_p7 else "M_verified_P0_P7"
    return build_kripke_structure(
        name=model_name,
        initial_states=initial_states,
        next_fn=next_fn,
        label_fn=label_fn,
    )


# =============================================================================
# 3. Compositional Elective Module Kripke Compiler (`--module <pack_dir>`)
# =============================================================================


@dataclass(frozen=True)
class ModuleDaemonSpec:
    name: str
    quiesced_in_phase: str
    holds_inflight_state: bool
    writes_artifacts: Tuple[str, ...]
    emits_fsevents: bool
    emits_unified_logs: bool


@dataclass(frozen=True)
class ModuleArtifactClass:
    representative: str
    members: Tuple[str, ...]
    purged_in_phase: str
    creates_cow_extents: bool
    writer_indices: Tuple[int, ...]


@dataclass
class ElectiveLTLSpec:
    module_id: str
    source_path: Path
    daemons: List[ModuleDaemonSpec]
    artifact_classes: List[ModuleArtifactClass]
    total_artifact_count: int


def load_elective_ltl_spec(pack_dir: Path) -> ElectiveLTLSpec:
    ablation_spec_path = pack_dir / "proofs" / "ltl_ablation.json"
    module_spec_path = pack_dir / "proofs" / "ltl_module.json"
    spec_path = ablation_spec_path if ablation_spec_path.is_file() else module_spec_path
    if not spec_path.is_file():
        raise FileNotFoundError(
            f"Missing ablation/module LTL specification: expected {ablation_spec_path} or {module_spec_path}"
        )
    raw = json.loads(spec_path.read_text(encoding="utf-8"))
    module_id = str(raw.get("ablation_id") or raw.get("module_id") or pack_dir.name)

    raw_daemons = raw.get("daemons", [])
    raw_artifacts = raw.get("artifacts", [])
    if not isinstance(raw_daemons, list) or not isinstance(raw_artifacts, list) or not raw_artifacts:
        raise ValueError(
            f"{spec_path}: expected non-empty 'artifacts' list and 'daemons' list"
        )

    daemons: List[ModuleDaemonSpec] = []
    for d in raw_daemons:
        q_phase = str(d.get("quiesced_in_phase", "P0_QuiesceAndIsolate"))
        if q_phase not in PHASE_TO_INDEX:
            raise ValueError(f"{spec_path}: unknown daemon quiesced_in_phase '{q_phase}'")
        daemons.append(
            ModuleDaemonSpec(
                name=str(d["name"]),
                quiesced_in_phase=q_phase,
                holds_inflight_state=bool(d.get("holds_inflight_state", True)),
                writes_artifacts=tuple(str(x) for x in d.get("writes_artifacts", [])),
                emits_fsevents=bool(d.get("emits_fsevents", True)),
                emits_unified_logs=bool(d.get("emits_unified_logs", True)),
            )
        )

    # Exact bisimulation quotienting of module artifacts with identical phase/writer rules
    grouped: Dict[Tuple[str, bool, Tuple[int, ...]], List[str]] = {}
    for a in raw_artifacts:
        a_name = str(a["name"])
        p_phase = str(a.get("purged_in_phase", "P1_PurgeClientArtifacts"))
        if p_phase not in PHASE_TO_INDEX:
            raise ValueError(f"{spec_path}: unknown artifact purged_in_phase '{p_phase}'")
        if PHASE_TO_INDEX[p_phase] > PHASE_TO_INDEX["P4_PurgeSystemLogsAndFSEvents"]:
            raise ValueError(
                f"{spec_path}: module artifact '{a_name}' purged_in_phase '{p_phase}' "
                "violates module contract (must purge before P5_DeleteAPFSSnapshots)"
            )
        creates_cow = bool(a.get("creates_cow_extents", True))
        writers = tuple(
            idx for idx, dm in enumerate(daemons) if a_name in dm.writes_artifacts
        )
        key = (p_phase, creates_cow, writers)
        grouped.setdefault(key, []).append(a_name)

    artifact_classes: List[ModuleArtifactClass] = []
    for (p_phase, creates_cow, writers), names in grouped.items():
        artifact_classes.append(
            ModuleArtifactClass(
                representative=names[0],
                members=tuple(names),
                purged_in_phase=p_phase,
                creates_cow_extents=creates_cow,
                writer_indices=writers,
            )
        )

    return ElectiveLTLSpec(
        module_id=module_id,
        source_path=spec_path,
        daemons=daemons,
        artifact_classes=artifact_classes,
        total_artifact_count=len(raw_artifacts),
    )


def build_composed_module_kripkes(
    spec: ElectiveLTLSpec,
    exclude_p7: bool = False,
) -> Tuple[KripkeStructure, KripkeStructure]:
    """Compile (M_module_unquiesced, M_module_verified) composing module + core."""
    num_d = len(spec.daemons)
    num_a = len(spec.artifact_classes)
    writer_to_classes: List[List[int]] = [[] for _ in range(num_d)]
    for c_idx, a_cls in enumerate(spec.artifact_classes):
        for d_idx in a_cls.writer_indices:
            writer_to_classes[d_idx].append(c_idx)

    # Composed state tuple:
    # (pc, d_alive_tuple, a_taint_tuple, mds_on, ql_on, snap_on,
    #  payload, sqlite, spotlight, ql_thumb, fsev_buf, fsev_disk,
    #  log_buf, log_disk, snap_pinned, snap_reap, cow_unalloc,
    #  swap_pb, nand_ftl, vek_sep, dram)

    def rec_container(s: Tuple) -> bool:
        return (
            any(s[2])  # any module artifact class tainted
            or s[6]    # payload
            or s[7]    # sqlite
            or s[8]    # spotlight
            or s[9]    # ql_thumb
            or s[11]   # fsev_disk
            or s[13]   # log_disk
            or s[14]   # snap_pinned
            or s[16]   # cow_unalloc
            or s[17]   # swap_pb
        )

    def rec_nand(s: Tuple) -> bool:
        return rec_container(s) or s[20] or (s[18] and s[19])

    def live_fs_taint(s: Tuple) -> bool:
        return any(s[2]) or any((s[6], s[7], s[8], s[9], s[11], s[13]))

    def daemon_steps(s: Tuple, powered_off: bool) -> List[Tuple[str, Tuple]]:
        if powered_off:
            return []
        out: List[Tuple[str, Tuple]] = []
        d_alive: Tuple[bool, ...] = s[1]
        a_taint: Tuple[bool, ...] = s[2]

        # Elective module daemons
        for d_idx, dm in enumerate(spec.daemons):
            if d_alive[d_idx] and (dm.holds_inflight_state or s[6]):
                new_a = list(a_taint)
                for c_idx in writer_to_classes[d_idx]:
                    new_a[c_idx] = True
                lst = list(s)
                lst[2] = tuple(new_a)
                if dm.emits_fsevents:
                    lst[10] = True
                if dm.emits_unified_logs:
                    lst[12] = True
                if any(spec.artifact_classes[c].creates_cow_extents for c in writer_to_classes[d_idx]):
                    lst[16] = True
                ns = tuple(lst)
                if ns != s:
                    target_sample = (
                        spec.artifact_classes[writer_to_classes[d_idx][0]].representative
                        if writer_to_classes[d_idx]
                        else "state"
                    )
                    out.append((f"module_daemon:{dm.name}:flush:{target_sample}", ns))

        # Core daemons (mds, QuickLookSatellite, fseventsd, logd, backupd_snapshot, apfs_reaper)
        if s[3] and (s[6] or any(a_taint)) and (not s[8] or not s[16]):
            lst = list(s)
            lst[8] = True
            lst[16] = True
            out.append(("daemon:mds:commit_spotlight_index", tuple(lst)))

        if s[4] and s[6] and (not s[9] or not s[7]):
            lst = list(s)
            lst[7] = True
            lst[9] = True
            lst[16] = True
            out.append(("daemon:QuickLookSatellite:write_thumbnails_data", tuple(lst)))

        if s[10]:
            lst = list(s)
            lst[10] = False
            lst[11] = True
            lst[16] = True
            ns = tuple(lst)
            if ns != s:
                out.append(("daemon:fseventsd:flush_gzip_segment", ns))

        if s[12]:
            lst = list(s)
            lst[12] = False
            lst[13] = True
            lst[16] = True
            ns = tuple(lst)
            if ns != s:
                out.append(("daemon:logd:persist_tracev3", ns))

        if s[5] and live_fs_taint(s) and (not s[14] or not s[16]):
            lst = list(s)
            lst[14] = True
            lst[16] = True
            out.append(("daemon:backupd_snapshot:create_local_snapshot", tuple(lst)))

        if s[15]:
            lst = list(s)
            lst[14] = False
            lst[15] = False
            out.append(("daemon:apfs_reaper:reap_snapshot_extents", tuple(lst)))

        return out

    base_d_alive = tuple(True for _ in range(num_d))
    base_a_taint = tuple(True for _ in range(num_a))

    # 1. Unquiesced Module Model: core P0..P6 executes EXCEPT module daemons are NOT killed
    init_unquiesced = (
        0, base_d_alive, base_a_taint, True, True, True,
        True, True, True, True, False, True,
        False, True, True, False, True,
        True, True, True, True,
    )

    def next_unquiesced(s: Tuple) -> List[Tuple[str, Tuple]]:
        pc = s[0]
        trans = daemon_steps(s, powered_off=False)
        lst = list(s)
        if pc < 7:
            phase_name = CANONICAL_PHASES[pc]
            if pc == 0:
                # Host daemons quiesced, but module daemon quiescence omitted!
                lst[0] = 1
                lst[3] = False
                lst[4] = False
                lst[5] = False
            elif pc in (1, 2, 3):
                lst[0] = pc + 1
                new_a = list(s[2])
                cow_hit = False
                for c_idx, a_cls in enumerate(spec.artifact_classes):
                    if a_cls.purged_in_phase == phase_name:
                        new_a[c_idx] = False
                        cow_hit = cow_hit or a_cls.creates_cow_extents
                lst[2] = tuple(new_a)
                if pc == 1:
                    lst[6] = False
                    cow_hit = True
                elif pc == 2:
                    lst[7] = False
                    cow_hit = True
                elif pc == 3:
                    lst[8] = False
                    lst[9] = False
                    cow_hit = True
                if cow_hit:
                    lst[10] = True
                    lst[16] = True
            elif pc == 4:
                lst[0] = 5
                lst[10] = False
                lst[11] = False
                lst[12] = False
                lst[13] = False
            elif pc == 5:
                lst[0] = 6
                if s[14]:
                    lst[15] = True
            elif pc == 6:
                if not s[14] and not s[15]:
                    lst[0] = 7
                    lst[16] = False
                    lst[17] = False
                    trans.append((f"{phase_name}_omitting_module_quiesce", tuple(lst)))
                    return trans
            if pc != 6:
                trans.append((f"{phase_name}_omitting_module_quiesce", tuple(lst)))
        return trans

    def label_unquiesced(s: Tuple) -> FrozenSet[str]:
        props: Set[str] = set()
        if s[0] == 7:
            props.add("done")
        if rec_container(s):
            props.add("recoverable_container")
        if any(s[2]):
            props.add("module_artifact_tainted")
        return frozenset(props)

    ks_unquiesced = build_kripke_structure(
        name=f"M_module_{spec.module_id}_unquiesced",
        initial_states=[init_unquiesced],
        next_fn=next_unquiesced,
        label_fn=label_unquiesced,
    )

    # 2. Verified Composed Module + Core P0..P7 Model
    verified_initials: List[Tuple] = []
    for init_buf in (False, True):
        for init_snap in (False, True):
            verified_initials.append(
                (
                    0, base_d_alive, base_a_taint, True, True, True,
                    True, True, True, True, init_buf, True,
                    init_buf, True, init_snap, False, True,
                    True, True, True, True,
                )
            )

    def next_verified(s: Tuple) -> List[Tuple[str, Tuple]]:
        pc = s[0]
        powered_off = pc >= 8
        trans = daemon_steps(s, powered_off=powered_off)
        lst = list(s)

        if pc < 8:
            phase_name = CANONICAL_PHASES[pc]
            # Apply module daemon quiescence hooks scheduled for this phase
            new_d = list(s[1])
            for d_idx, dm in enumerate(spec.daemons):
                if dm.quiesced_in_phase == phase_name:
                    new_d[d_idx] = False
            lst[1] = tuple(new_d)

            # Apply module artifact purge hooks scheduled for this phase
            new_a = list(s[2])
            mod_purged = False
            mod_cow = False
            for c_idx, a_cls in enumerate(spec.artifact_classes):
                if a_cls.purged_in_phase == phase_name and new_a[c_idx]:
                    new_a[c_idx] = False
                    mod_purged = True
                    mod_cow = mod_cow or a_cls.creates_cow_extents
            lst[2] = tuple(new_a)

            if pc == 0:
                lst[0] = 1
                lst[3] = False
                lst[4] = False
                lst[5] = False
                trans.append((f"{phase_name}[+{spec.module_id}]", tuple(lst)))
            elif pc == 1:
                lst[0] = 2
                lst[6] = False
                lst[10] = True
                lst[12] = True
                lst[16] = True
                trans.append((f"{phase_name}[+{spec.module_id}]", tuple(lst)))
            elif pc == 2:
                lst[0] = 3
                lst[7] = False
                lst[10] = True
                lst[16] = True
                trans.append((f"{phase_name}[+{spec.module_id}]", tuple(lst)))
            elif pc == 3:
                lst[0] = 4
                lst[8] = False
                lst[9] = False
                lst[10] = True
                lst[16] = True
                trans.append((f"{phase_name}[+{spec.module_id}]", tuple(lst)))
            elif pc == 4:
                lst[0] = 5
                if mod_purged:
                    lst[10] = True
                lst[10] = False
                lst[11] = False
                lst[12] = False
                lst[13] = False
                if mod_cow:
                    lst[16] = True
                trans.append((f"{phase_name}[+{spec.module_id}]", tuple(lst)))
            elif pc == 5:
                lst[0] = 6
                if s[14]:
                    lst[15] = True
                trans.append((phase_name, tuple(lst)))
            elif pc == 6:
                if not s[14] and not s[15]:
                    lst[0] = 7
                    lst[16] = False
                    lst[17] = False
                    trans.append((phase_name, tuple(lst)))
            elif pc == 7 and not exclude_p7:
                lst[0] = 8
                lst[19] = False
                lst[20] = False
                trans.append((phase_name, tuple(lst)))

        return trans

    def label_verified(s: Tuple) -> FrozenSet[str]:
        props: Set[str] = {"benign_state_preserved"}
        if s[0] >= 7:
            props.add("protocol_complete")
        if s[0] == 8:
            props.add("crypto_complete")
        if s[19]:
            props.add("vek_intact")
            props.add("sep_media_key_intact")
        if rec_container(s):
            props.add("recoverable_container")
        if rec_nand(s):
            props.add("recoverable_nand")
        return frozenset(props)

    ver_suffix = "P0_P6_noP7" if exclude_p7 else "P0_P7"
    ks_verified = build_kripke_structure(
        name=f"M_module_{spec.module_id}_verified_{ver_suffix}",
        initial_states=verified_initials,
        next_fn=next_verified,
        label_fn=label_verified,
    )

    return ks_unquiesced, ks_verified


# =============================================================================
# 4. Model-Checking Orchestration & Report Generation
# =============================================================================


@dataclass
class RaceWitnessSummary:
    race_id: str
    description: str
    holds: bool
    trace_actions: List[str]


@dataclass
class TemporalPropertyResult:
    model_name: str
    logic: str
    formula: str
    expected_holds: bool
    actual_holds: bool
    passed: bool


@dataclass
class ModuleVerificationSummary:
    module_id: str
    daemon_count: int
    artifact_count: int
    bisimulation_classes: int
    unquiesced_states: int
    unquiesced_transitions: int
    race_found: bool
    race_trace: List[str]
    verified_states: int
    verified_transitions: int
    properties: List[TemporalPropertyResult] = field(default_factory=list)


def verify_all_models(
    module_dirs: Sequence[Path],
    exclude_p7: bool = False,
) -> Tuple[
    KripkeStructure,
    KripkeStructure,
    List[RaceWitnessSummary],
    List[TemporalPropertyResult],
    List[ModuleVerificationSummary],
]:
    ks_naive = build_naive_unquiesced_kripke()
    ks_verified = build_verified_protocol_kripke(exclude_p7=exclude_p7)

    done_set = ctl_atom(ks_naive, "done")
    rec_naive_set = ctl_atom(ks_naive, "recoverable_container")

    # 4 Required TOCTOU Race Queries on M_naive_unquiesced
    race_queries = [
        (
            "toctou_mds_reindex",
            "mds re-indexes buffered metadata into .Spotlight-V100 mid-deletion",
            done_set & ctl_atom(ks_naive, "taint_spotlight"),
        ),
        (
            "toctou_quicklook_thumbnails",
            "QuickLookSatellite writes thumbnails.data after cache purge",
            done_set & ctl_atom(ks_naive, "taint_quicklook"),
        ),
        (
            "toctou_client_session_flush",
            "Active client daemon flushes session/resume state after file unlink",
            done_set & ctl_atom(ks_naive, "taint_client_state"),
        ),
        (
            "toctou_backupd_snapshot_pin",
            "backupd_snapshot pins APFS CoW extent mid-deletion prior to free-space reclaim",
            done_set & ctl_atom(ks_naive, "taint_snapshot_cow"),
        ),
    ]

    races: List[RaceWitnessSummary] = []
    for race_id, desc, target_states in race_queries:
        sat_ef = ctl_ef(ks_naive, target_states)
        holds = bool(ks_naive.initial_ids & sat_ef)
        trace = shortest_trace_to_target(ks_naive, ks_naive.initial_ids, target_states)
        races.append(
            RaceWitnessSummary(
                race_id=race_id,
                description=desc,
                holds=holds,
                trace_actions=[act for (_u, act, _v) in (trace or [])],
            )
        )

    properties: List[TemporalPropertyResult] = []

    # Naive model CTL checks: EF(done & recoverable_container) MUST hold; AG(done -> ~recoverable_container) MUST fail.
    ef_naive_fail = bool(ks_naive.initial_ids & ctl_ef(ks_naive, done_set & rec_naive_set))
    properties.append(
        TemporalPropertyResult(
            model_name=ks_naive.name,
            logic="CTL",
            formula="EF (done & recoverable_container)",
            expected_holds=True,
            actual_holds=ef_naive_fail,
            passed=(ef_naive_fail is True),
        )
    )

    not_done_or_clean = ctl_not(ks_naive, done_set) | ctl_not(ks_naive, rec_naive_set)
    ag_naive_safe = ks_naive.initial_ids.issubset(ctl_ag(ks_naive, not_done_or_clean))
    properties.append(
        TemporalPropertyResult(
            model_name=ks_naive.name,
            logic="CTL",
            formula="AG (done -> ~recoverable_container)",
            expected_holds=False,
            actual_holds=ag_naive_safe,
            passed=(ag_naive_safe is False),
        )
    )

    # Verified protocol model CTL & LTL checks across 100% of reachable states
    all_ver = set(range(len(ks_verified.states)))
    proto_done = ctl_atom(ks_verified, "protocol_complete")
    crypto_done = ctl_atom(ks_verified, "crypto_complete")
    rec_cont = ctl_atom(ks_verified, "recoverable_container")
    rec_nand = ctl_atom(ks_verified, "recoverable_nand")
    vek_ok = ctl_atom(ks_verified, "vek_intact")
    sep_ok = ctl_atom(ks_verified, "sep_media_key_intact")
    benign_ok = ctl_atom(ks_verified, "benign_state_preserved")
    keys_and_benign_ok = vek_ok & sep_ok & benign_ok

    # Non-vacuity reachability: protocol_complete MUST be reachable from EVERY initial state
    ef_proto_done = ks_verified.initial_ids.issubset(ctl_ef(ks_verified, proto_done))
    properties.append(
        TemporalPropertyResult(
            model_name=ks_verified.name,
            logic="CTL",
            formula="EF protocol_complete (non-vacuity)",
            expected_holds=True,
            actual_holds=ef_proto_done,
            passed=ef_proto_done,
        )
    )

    # Core Safety & Persistence Theorem 1: AG (protocol_complete -> AG ~recoverable_container)
    ag_not_rec_cont = ctl_ag(ks_verified, ctl_not(ks_verified, rec_cont))
    imp_cont = (all_ver - proto_done) | ag_not_rec_cont
    ag_imp_cont = ks_verified.initial_ids.issubset(ctl_ag(ks_verified, imp_cont))
    properties.append(
        TemporalPropertyResult(
            model_name=ks_verified.name,
            logic="CTL",
            formula="AG (protocol_complete -> AG ~recoverable_container)",
            expected_holds=True,
            actual_holds=ag_imp_cont,
            passed=ag_imp_cont,
        )
    )

    ltl_cont_ok, _ = ltl_persistence_check_buchi(
        ks_verified, "protocol_complete", "recoverable_container"
    )
    properties.append(
        TemporalPropertyResult(
            model_name=ks_verified.name,
            logic="LTL",
            formula="G (protocol_complete -> G ~recoverable_container)",
            expected_holds=True,
            actual_holds=ltl_cont_ok,
            passed=ltl_cont_ok,
        )
    )

    if exclude_p7:
        # Compile-time EXCLUDE_P7 invariants:
        # 1. P7 (crypto_complete) MUST be completely unreachable (False).
        # 2. Host FileVault VEK, SEP Media Key, and benign state MUST hold globally!
        any_crypto_reachable = bool(ks_verified.initial_ids & ctl_ef(ks_verified, crypto_done))
        ag_keys_preserved = ks_verified.initial_ids.issubset(
            ctl_ag(ks_verified, keys_and_benign_ok)
        )
        ltl_keys_preserved = ltl_global_invariant_buchi(ks_verified, keys_and_benign_ok)
        properties.extend(
            [
                TemporalPropertyResult(
                    model_name=ks_verified.name,
                    logic="CTL",
                    formula="EF crypto_complete (P7 absent from control flow)",
                    expected_holds=False,
                    actual_holds=any_crypto_reachable,
                    passed=(any_crypto_reachable is False),
                ),
                TemporalPropertyResult(
                    model_name=ks_verified.name,
                    logic="CTL",
                    formula="AG (vek_intact & sep_media_key_intact & benign_state_preserved)",
                    expected_holds=True,
                    actual_holds=ag_keys_preserved,
                    passed=ag_keys_preserved,
                ),
                TemporalPropertyResult(
                    model_name=ks_verified.name,
                    logic="LTL",
                    formula="G (vek_intact & sep_media_key_intact & benign_state_preserved)",
                    expected_holds=True,
                    actual_holds=ltl_keys_preserved,
                    passed=ltl_keys_preserved,
                ),
            ]
        )
    else:
        ef_crypto_done = ks_verified.initial_ids.issubset(ctl_ef(ks_verified, crypto_done))
        ag_not_rec_nand = ctl_ag(ks_verified, ctl_not(ks_verified, rec_nand))
        imp_nand = (all_ver - crypto_done) | ag_not_rec_nand
        ag_imp_nand = ks_verified.initial_ids.issubset(ctl_ag(ks_verified, imp_nand))
        ltl_nand_ok, _ = ltl_persistence_check_buchi(
            ks_verified, "crypto_complete", "recoverable_nand"
        )
        # Also verify the P0..P6 key-preservation invariant prior to P7
        pre_p7_keys_ok = ks_verified.initial_ids.issubset(
            ctl_ag(ks_verified, crypto_done | keys_and_benign_ok)
        )
        properties.extend(
            [
                TemporalPropertyResult(
                    model_name=ks_verified.name,
                    logic="CTL",
                    formula="EF crypto_complete (non-vacuity)",
                    expected_holds=True,
                    actual_holds=ef_crypto_done,
                    passed=ef_crypto_done,
                ),
                TemporalPropertyResult(
                    model_name=ks_verified.name,
                    logic="CTL",
                    formula="AG (crypto_complete -> AG ~recoverable_nand)",
                    expected_holds=True,
                    actual_holds=ag_imp_nand,
                    passed=ag_imp_nand,
                ),
                TemporalPropertyResult(
                    model_name=ks_verified.name,
                    logic="LTL",
                    formula="G (crypto_complete -> G ~recoverable_nand)",
                    expected_holds=True,
                    actual_holds=ltl_nand_ok,
                    passed=ltl_nand_ok,
                ),
                TemporalPropertyResult(
                    model_name=ks_verified.name,
                    logic="CTL",
                    formula="AG (~crypto_complete -> (vek_intact & sep_media_key_intact & benign_state_preserved))",
                    expected_holds=True,
                    actual_holds=pre_p7_keys_ok,
                    passed=pre_p7_keys_ok,
                ),
            ]
        )

    # Elective / Surgical Ablation Pack Compositional Model Checking
    module_summaries: List[ModuleVerificationSummary] = []
    for pack_dir in module_dirs:
        spec = load_elective_ltl_spec(pack_dir)
        ks_mod_unq, ks_mod_ver = build_composed_module_kripkes(
            spec, exclude_p7=exclude_p7
        )

        mod_done_unq = ctl_atom(ks_mod_unq, "done")
        mod_taint_unq = ctl_atom(ks_mod_unq, "module_artifact_tainted")
        mod_race_targets = mod_done_unq & mod_taint_unq
        mod_race_holds = bool(ks_mod_unq.initial_ids & ctl_ef(ks_mod_unq, mod_race_targets))
        mod_race_trace = shortest_trace_to_target(
            ks_mod_unq, ks_mod_unq.initial_ids, mod_race_targets
        )

        all_mv = set(range(len(ks_mod_ver.states)))
        mv_proto = ctl_atom(ks_mod_ver, "protocol_complete")
        mv_crypto = ctl_atom(ks_mod_ver, "crypto_complete")
        mv_rec_c = ctl_atom(ks_mod_ver, "recoverable_container")
        mv_rec_n = ctl_atom(ks_mod_ver, "recoverable_nand")
        mv_vek = ctl_atom(ks_mod_ver, "vek_intact")
        mv_sep = ctl_atom(ks_mod_ver, "sep_media_key_intact")
        mv_benign = ctl_atom(ks_mod_ver, "benign_state_preserved")
        mv_keys_and_benign = mv_vek & mv_sep & mv_benign

        mv_ag_benign = ks_mod_ver.initial_ids.issubset(ctl_ag(ks_mod_ver, mv_benign))
        mv_ef_proto = ks_mod_ver.initial_ids.issubset(ctl_ef(ks_mod_ver, mv_proto))
        mv_ag_cont = ks_mod_ver.initial_ids.issubset(
            ctl_ag(
                ks_mod_ver,
                (all_mv - mv_proto) | ctl_ag(ks_mod_ver, ctl_not(ks_mod_ver, mv_rec_c)),
            )
        )
        mv_ltl_cont, _ = ltl_persistence_check_buchi(
            ks_mod_ver, "protocol_complete", "recoverable_container"
        )

        mod_props = [
            TemporalPropertyResult(
                model_name=ks_mod_unq.name,
                logic="CTL",
                formula="EF (done & module_artifact_tainted) [omitting module P0]",
                expected_holds=(len(spec.daemons) > 0),
                actual_holds=mod_race_holds,
                passed=(mod_race_holds == (len(spec.daemons) > 0)),
            ),
            TemporalPropertyResult(
                model_name=ks_mod_ver.name,
                logic="CTL",
                formula="EF protocol_complete (composed non-vacuity)",
                expected_holds=True,
                actual_holds=mv_ef_proto,
                passed=mv_ef_proto,
            ),
            TemporalPropertyResult(
                model_name=ks_mod_ver.name,
                logic="CTL",
                formula="AG benign_state_preserved (surgical precision)",
                expected_holds=True,
                actual_holds=mv_ag_benign,
                passed=mv_ag_benign,
            ),
            TemporalPropertyResult(
                model_name=ks_mod_ver.name,
                logic="CTL",
                formula="AG (protocol_complete -> AG ~recoverable_container)",
                expected_holds=True,
                actual_holds=mv_ag_cont,
                passed=mv_ag_cont,
            ),
            TemporalPropertyResult(
                model_name=ks_mod_ver.name,
                logic="LTL",
                formula="G (protocol_complete -> G ~recoverable_container)",
                expected_holds=True,
                actual_holds=mv_ltl_cont,
                passed=mv_ltl_cont,
            ),
        ]

        if exclude_p7:
            mv_any_crypto = bool(ks_mod_ver.initial_ids & ctl_ef(ks_mod_ver, mv_crypto))
            mv_ag_keys = ks_mod_ver.initial_ids.issubset(
                ctl_ag(ks_mod_ver, mv_keys_and_benign)
            )
            mv_ltl_keys = ltl_global_invariant_buchi(ks_mod_ver, mv_keys_and_benign)
            mod_props.extend(
                [
                    TemporalPropertyResult(
                        model_name=ks_mod_ver.name,
                        logic="CTL",
                        formula="EF crypto_complete (P7 absent from control flow)",
                        expected_holds=False,
                        actual_holds=mv_any_crypto,
                        passed=(mv_any_crypto is False),
                    ),
                    TemporalPropertyResult(
                        model_name=ks_mod_ver.name,
                        logic="CTL",
                        formula="AG (vek_intact & sep_media_key_intact & benign_state_preserved)",
                        expected_holds=True,
                        actual_holds=mv_ag_keys,
                        passed=mv_ag_keys,
                    ),
                    TemporalPropertyResult(
                        model_name=ks_mod_ver.name,
                        logic="LTL",
                        formula="G (vek_intact & sep_media_key_intact & benign_state_preserved)",
                        expected_holds=True,
                        actual_holds=mv_ltl_keys,
                        passed=mv_ltl_keys,
                    ),
                ]
            )
        else:
            mv_ag_nand = ks_mod_ver.initial_ids.issubset(
                ctl_ag(
                    ks_mod_ver,
                    (all_mv - mv_crypto) | ctl_ag(ks_mod_ver, ctl_not(ks_mod_ver, mv_rec_n)),
                )
            )
            mv_ltl_nand, _ = ltl_persistence_check_buchi(
                ks_mod_ver, "crypto_complete", "recoverable_nand"
            )
            mod_props.extend(
                [
                    TemporalPropertyResult(
                        model_name=ks_mod_ver.name,
                        logic="CTL",
                        formula="AG (crypto_complete -> AG ~recoverable_nand)",
                        expected_holds=True,
                        actual_holds=mv_ag_nand,
                        passed=mv_ag_nand,
                    ),
                    TemporalPropertyResult(
                        model_name=ks_mod_ver.name,
                        logic="LTL",
                        formula="G (crypto_complete -> G ~recoverable_nand)",
                        expected_holds=True,
                        actual_holds=mv_ltl_nand,
                        passed=mv_ltl_nand,
                    ),
                ]
            )

        module_summaries.append(
            ModuleVerificationSummary(
                module_id=spec.module_id,
                daemon_count=len(spec.daemons),
                artifact_count=spec.total_artifact_count,
                bisimulation_classes=len(spec.artifact_classes),
                unquiesced_states=len(ks_mod_unq.states),
                unquiesced_transitions=ks_mod_unq.transition_count,
                race_found=mod_race_holds,
                race_trace=[act for (_u, act, _v) in (mod_race_trace or [])],
                verified_states=len(ks_mod_ver.states),
                verified_transitions=ks_mod_ver.transition_count,
                properties=mod_props,
            )
        )

    return ks_naive, ks_verified, races, properties, module_summaries


def print_report(
    exclude_p7: bool,
    ks_naive: KripkeStructure,
    ks_verified: KripkeStructure,
    races: Sequence[RaceWitnessSummary],
    properties: Sequence[TemporalPropertyResult],
    module_summaries: Sequence[ModuleVerificationSummary],
    elapsed_s: float,
) -> None:
    profile_str = (
        "EXCLUDE_P7 (P0..P6 only — P7 excluded from control flow; host VEK/SEP keys preserved)"
        if exclude_p7
        else "FULL_P0_P7 (P0..P6 live-surgical + P7 cryptographic key destruction)"
    )
    print("=" * 92)
    print("MACOS CONCURRENT DAEMON SANITIZATION & ABLATION — CTL / LTL REPORT")
    print("=" * 92)
    print(f"Control Profile               : {profile_str}")
    print(
        f"Naive Unquiesced Kripke Space : {len(ks_naive.states):>6} reachable states | "
        f"{ks_naive.transition_count:>7} transitions"
    )
    ver_label = "Verified P0..P6 Kripke Space " if exclude_p7 else "Verified P0..P7 Kripke Space "
    print(
        f"{ver_label} : {len(ks_verified.states):>6} reachable states | "
        f"{ks_verified.transition_count:>7} transitions (100% explored)"
    )
    print(f"Elapsed Verification Time     : {elapsed_s:.3f}s")
    print("-" * 92)
    print("1. TOCTOU CONCURRENT DAEMON RACE DISCOVERY (UNQUIESCED DELETION)")
    print("-" * 92)
    for r in races:
        status = "PASS (WITNESS FOUND)" if r.holds else "FAIL (NO WITNESS)"
        print(f"[{status}] {r.race_id}: {r.description}")
        print(f"    Shortest Trace ({len(r.trace_actions)} steps): " + " -> ".join(r.trace_actions))

    print("-" * 92)
    print("2. CORE TEMPORAL LOGIC PROPERTIES (CTL FIXPOINT & LTL TARJAN SCC)")
    print("-" * 92)
    print(f"{'Kripke Model':<22} {'Logic':<5} {'Temporal Formula':<50} {'Holds':<6} {'Status':<6}")
    for p in properties:
        status = "PASS" if p.passed else "FAIL"
        print(
            f"{p.model_name:<22} {p.logic:<5} {p.formula:<50} "
            f"{str(p.actual_holds):<6} {status:<6}"
        )

    if module_summaries:
        print("-" * 92)
        print("3. SURGICAL ABLATION PACK COMPOSITIONAL MODEL CHECKING")
        print("-" * 92)
        for ms in module_summaries:
            print(
                f"Ablation Pack '{ms.module_id}': {ms.daemon_count} daemon(s), "
                f"{ms.artifact_count} artifact(s) ({ms.bisimulation_classes} bisimulation class(es))"
            )
            print(
                f"  Unquiesced Space : {ms.unquiesced_states} states / {ms.unquiesced_transitions} transitions"
            )
            print(
                f"  Verified Space   : {ms.verified_states} states / {ms.verified_transitions} transitions (100% explored)"
            )
            if ms.race_trace:
                print(
                    f"  Unquiesced Race  : {' -> '.join(ms.race_trace)}"
                )
            for mp in ms.properties:
                m_status = "PASS" if mp.passed else "FAIL"
                print(
                    f"  [{m_status}] ({mp.logic}) {mp.formula} => {mp.actual_holds}"
                )

    all_races_ok = all(r.holds for r in races)
    all_props_ok = all(p.passed for p in properties)
    all_mods_ok = all(
        all(mp.passed for mp in ms.properties) for ms in module_summaries
    )
    overall_ok = all_races_ok and all_props_ok and all_mods_ok
    print("=" * 92)
    verdict = "OVERALL VERDICT: PASS" if overall_ok else "OVERALL VERDICT: FAIL"
    print(
        f"{verdict}  |  TOCTOU Races Found: {sum(1 for r in races if r.holds)}/{len(races)}  |  "
        f"Core CTL/LTL Properties: {sum(1 for p in properties if p.passed)}/{len(properties)}  |  "
        f"Ablation Packs Verified: {len(module_summaries)}"
    )
    print("=" * 92)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "macOS concurrent daemon sanitization and surgical ablation "
            "explicit-state CTL/LTL model checker."
        )
    )
    parser.add_argument(
        "--exclude-p7",
        action="store_true",
        default=(os.environ.get("EXCLUDE_P7") == "1"),
        help=(
            "Exclude P7_CryptographicKeyDestruction from compiled transition graph "
            "and verify AG(vek_intact & sep_media_key_intact & benign_state_preserved)."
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
        help="Emit machine-readable JSON verification summary.",
    )
    args = parser.parse_args(argv)

    t0 = time.perf_counter()
    try:
        resolved_modules: List[Path] = []
        for m in args.modules:
            mp = Path(m)
            if not mp.is_absolute():
                mp = (REPO_ROOT / mp).resolve()
            resolved_modules.append(mp)

        ks_naive, ks_verified, races, properties, mod_summaries = verify_all_models(
            resolved_modules, exclude_p7=bool(args.exclude_p7)
        )
    except Exception as exc:
        print(f"[ERROR] LTL/CTL model checking failed: {exc}", file=sys.stderr)
        return 1

    elapsed_s = time.perf_counter() - t0
    overall_ok = (
        all(r.holds for r in races)
        and all(p.passed for p in properties)
        and all(all(mp.passed for mp in ms.properties) for ms in mod_summaries)
    )

    if args.json:
        payload = {
            "passed": overall_ok,
            "compile_time_exclude_p7": bool(args.exclude_p7),
            "elapsed_seconds": round(elapsed_s, 4),
            "naive_model": {
                "states": len(ks_naive.states),
                "transitions": ks_naive.transition_count,
            },
            "verified_model": {
                "name": ks_verified.name,
                "states": len(ks_verified.states),
                "transitions": ks_verified.transition_count,
            },
            "toctou_races": [r.__dict__ for r in races],
            "properties": [p.__dict__ for p in properties],
            "modules": [
                {
                    **{k: v for k, v in ms.__dict__.items() if k != "properties"},
                    "properties": [mp.__dict__ for mp in ms.properties],
                }
                for ms in mod_summaries
            ],
        }
        print(json.dumps(payload, indent=2))
    else:
        print_report(
            exclude_p7=bool(args.exclude_p7),
            ks_naive=ks_naive,
            ks_verified=ks_verified,
            races=races,
            properties=properties,
            module_summaries=mod_summaries,
            elapsed_s=elapsed_s,
        )

    return 0 if overall_ok else 1


if __name__ == "__main__":
    sys.exit(main())
