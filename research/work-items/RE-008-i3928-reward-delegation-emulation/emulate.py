#!/usr/bin/env python3
"""Run the node #115 reward-delegation loop 0x3c37ae0 on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, with
tools/x86_115.py, the body 0x3c37ae0..0x3c38360 that 0x422abf0 calls at 0x422bd14 with its reward
rows. Per 56-byte row it adds the amount to a local L1Map keyed by (user, flag) and then delegates
the amount from the user to the validator without lockup through slot 0x64e7e70 -> 0x3c34fd0.
0x3c34fd0 runs on target bytes with every callee it reaches (front checks, history lookup,
+0x228 entry, 0x4221f40 commit, 0x4225a30 active-stake add, chrono helpers, ring inserts and
growth), so each row executes through the delegation writes. The `e2e_*` cases start at the
distribution body 0x422abf0 instead, so one staged-reward distribution runs end to end on target
bytes. Stubs: allocator, deallocator, memcmp/memmove, the qty overflow recorder 0x4524e40, the
clock and metrics of 0x422abf0. The binary is never executed.

    python3 emulate.py            # re-derive vectors.tsv, compare it, run the byte controls
    python3 emulate.py --write    # rewrite vectors.tsv
"""
from __future__ import annotations

import argparse
import importlib.util
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE, R8, RAX, RCX, RDI, RDX, RSI, RSP, SHA256, Halt, load_image,
)


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# RE-008-i3928-jailing-body-emulation: chrono codec, memcmp/memmove stand-ins, bump allocator, rings.
jb = _load("jailing_body_emulation", "RE-008-i3928-jailing-body-emulation/emulate.py")
# RE-008-i3928-reward-distribution-emulation: the 0x422abf0 harness (local decodes, stubs, REAL set).
rd = _load("reward_distribution_emulation", "RE-008-i3928-reward-distribution-emulation/emulate.py")

BODY = (0x3C37AE0, 0x3C38360)
DISTRIBUTE = rd.BODY[0]
DELEGATE = (0x3C34FD0, 0x3C35A0E)
VECTORS = HERE / "vectors.tsv"
HEADER = "case\tentry\tinputs\tresult\trows\ttags\tpost"
MIN = 1 << 63
U64 = (1 << 64) - 1
NOW = (739_000, 43_200, 500)
CTX_NOW = 0x60                      # rcx+0x60: the 12-byte time 0x3c37b05/0x3c37b0f copy into every call
AFTER_DELEGATE = 0x3C381F5          # cmpw $0x1a2,0x140(%rsp) right after the call through 0x64e7e70
LOCATIONS = {0x6487460: "add", 0x6487478: "sub"}

# Callees executed on target bytes (each start checked against its exact FDE).
REAL = {
    0x3C34FD0: "delegate_or_undelegate (slot 0x64e7e70)",
    0x45539A0: "ring search, local (user, flag) map (0x20-B rows)",
    0x3F174C0: "local map entry or_insert(0)",
    0x4548510: "VecDeque insert at index, 0x20-B rows",
    0x388B2B0: "local map ring -> B-tree conversion",
    0x3D08DF0: "status drop (refusal records)",
    # 0x3c34fd0 front checks and commit
    0x3BE6F50: "history lookup (+0x48 rounds, clock +0x80)",
    0x4557AD0: "ring search, active map (+0x10, 0x28-B rows)",
    0x4554CB0: "ring search, profiles (+0xd0, 0x70-B rows)",
    0x4555050: "ring search, runtime rows (+0x288, 0x30-B rows)",
    0x4556850: "ring search, balances (+0x228, 0x30-B rows)",
    0x3CD7640: "L1Map::entry, balances (+0x228)",
    0x4221F40: "delegate commit",
    0x4225A30: "active-stake add",
    0x3F166D0: "entry or_insert default, balances",
    0x3CD4220: "L1Map::entry, user delegations (+0xf0)",
    0x3F15960: "entry or_insert default, user delegations",
    0x3CC7C40: "L1Map::entry, inner delegation map",
    0x3CCE6E0: "L1Map::entry, validator delegators (+0x110)",
    0x3F14A50: "entry or_insert default, validator delegators",
    0x3CCD210: "L1Map::entry, inner record map",
    0x45466B0: "VecDeque insert at index, inner delegation rows",
    0x4547890: "VecDeque insert at index, inner record rows",
    0x4545D00: "VecDeque insert at index, 0x30-B balance rows",
    0x4546B50: "VecDeque insert at index, +0xf0 rows",
    0x4549130: "VecDeque insert at index, +0x110 rows",
    0x4551930: "ring search, inner delegation map",
    0x45523A0: "ring search, inner record map",
    0x4554E80: "ring search, +0x110",
    0x45535A0: "ring search, +0xf0",
    0x45776E0: "VecDeque wrap_copy",
    0x457BB90: "VecDeque wrap_copy",
    0x4570D70: "VecDeque wrap_copy, 0x30-B rows",
    0x4570B30: "VecDeque wrap_copy",
    0x457A890: "VecDeque wrap_copy",
    0x15ED960: "f64 seconds to Duration (reached only under the lockup_requested control)",
    0x162A9A0: "NaiveTime::overflowing_add_signed (lockup_requested control only)",
    0x16290D0: "NaiveDate::add_days (lockup_requested control only)",
    0x42320D0: "error drop",
    0x4560110: "VecDeque grow",
    0x4560300: "VecDeque grow",
    0x43BC3D0: "RawVec grow_one",
    0x43BD550: "RawVec finish_grow",
    0x455DAD0: "VecDeque grow, 0x20-B local rows (slot 0x64eac80)",
    0x43BBE20: "RawVec<0x20-B row> grow_one (slot 0x64ea7f0)",
    0x4571C90: "VecDeque wrap_copy, 0x20-B local rows",
    0x455E240: "VecDeque grow, 0x38-B +0xf0 rows (slot 0x64eabf0)",
    0x3DCAD40: "local ring -> Vec collect (0x388b2b0)",
    0x3701250: "stable sort of the collected rows (slot 0x64e9488)",
    0x3E24300: "merge sort body (0x3701250)",
    0x3542B60: "B-tree bulk build from the sorted rows (0x388b2b0)",
    0x370F880: "B-tree vacant insert (0x3f174c0)",
    0x34FEA50: "B-tree leaf insert with split (0x370f880)",
    0x3900830: "B-tree search, +0x228 (keys +0x110, len +0x1ee, edges +0x1f0)",
    0x3DD3F30: "+0x228 B-tree -> Vec collect, demotion (0x3cd7640 at 0x3cd7704)",
    0x3904B80: "+0x228 B-tree dying-iterator drain (0x3cd7786, 0x3cd7906)",
    0x370DEA0: "+0x228 B-tree vacant insert (0x3f166d0 at 0x3f1674f)",
    0x34B4300: "+0x228 B-tree leaf insert with split (0x370dea0)",
}
STUBS = {
    "malloc": "0x6355830 via 0x64df480: bump allocator",
    "realloc": "0x635a7a0 via 0x64df588: bump allocator with copy",
    "dealloc": "0x635de30 via 0x64df4a0: records (size, align)",
    "memcmp": "GLOB_DAT 0x64dfb50, Python memcmp",
    "memmove": "GLOB_DAT 0x64df568 and memcpy 0x64df508, Python copy",
    0x4524E40: "qty overflow recorder (slot 0x64e4ea8): records (kind, location)",
}


SLOTS = {0x64E7E70: 0x3C34FD0, 0x64EAC80: 0x455DAD0, 0x64EA7F0: 0x43BBE20, 0x64EABF0: 0x455E240,
         0x64E9488: 0x3701250, 0x64E4EA8: 0x4524E40, 0x64DF4A0: 0x635DE30, 0x64DF480: 0x6355830}
CONTROLS = (
    ("terminator_byte_3", 0x3C37B9F, 0x02, 0x03),            # cmp $0x2,%al -> $0x3 (end marker)
    ("key_flag_mask_3", 0x3C37BEE, 0x01, 0x03),              # and $0x1,%al -> $0x3 (key flag)
    ("btree_threshold_64", 0x3C37D95, 0x3F, 0x40),           # cmpq $0x3f,len -> $0x40
    ("key_sum_subtracts", 0x3C3816D, 0x01, 0x29),            # add %rdx,%rax -> sub
    ("key_sum_saturates_low", 0x3C3829B, 0xFF, 0x00),        # mov $-1,%rax -> $0x00ffffff
    ("delegate_mode_1", 0x3C381D6, 0x02, 0x01),              # movq $0x2,0x60(%rsp) -> $0x1
    ("lockup_requested", 0x3C381DE, 0x01, 0x00),             # movb $0x1,0x68(%rsp) -> $0x0
    ("no_lockup_skip_inverted", 0x3C3518A, 0x85, 0x84),      # 0x3c34fd0: jne 0x3c35492 -> je
    ("commit_no_lockup_inverted", 0x42220D5, 0x84, 0x85),    # 0x4221f40: no-lockup test
    ("distribution_row_flag_0", 0x422B686, 0x01, 0x00),      # 0x422abf0: delegator row flag 1 -> 0
    ("balance_demotion_never", 0x3CD7670, 0x20, 0x00),       # 0x3cd7640: cmp $0x20,len -> $0x0
)


def addr(b):
    return bytes([b]) * 20


def base(**kw):
    c = dict(
        chain=2, now=NOW, rounds=[100, 200], anchor=0, clock=2_300,    # resolves round 200
        active={0x61: (10, 5_000), 0x62: (20, 7_000)},
        profiles={0x61: 0, 0x62: 0},
        runtime={0x61: 0, 0x62: 0},
        balances={0x31: 1_000, 0x32: 2_000, 0x61: 500},
        pending={},
        dlg={0x31: {0x61: (200, jb_time(NOW, -86_400))}},
        vals={0x61: (300, {0x31: (200, 50, 200)}), 0x62: (0, {})},
        rows=[(100, 0x31, 0x61, 1), (50, 0x32, 0x62, 1), (30, 0x61, 0x61, 0)],
        spare=2,
    )
    c.update(kw)
    return c


def jb_time(t, secs):
    total = t[1] + secs
    return (t[0] + total // 86_400, total % 86_400, t[2])


def cases():
    out = []

    def case(name, **kw):
        out.append((name, base(**kw)))

    later = jb_time(NOW, 3_600)
    case("basic")
    case("empty_rows", rows=[])
    case("empty_rows_no_capacity", rows=[], spare=0)
    case("terminator_first", rows=[(100, 0x31, 0x61, 2), (50, 0x32, 0x62, 1)])
    case("terminator_middle", rows=[(100, 0x31, 0x61, 1), (7, 0x32, 0x62, 2), (50, 0x32, 0x62, 1)])
    case("terminator_flag_3", rows=[(100, 0x31, 0x61, 3)])
    case("same_user_two_flags", rows=[(100, 0x31, 0x61, 0), (40, 0x31, 0x61, 1)])
    case("same_key_accumulates", rows=[(100, 0x31, 0x61, 1), (40, 0x31, 0x62, 1), (5, 0x31, 0x61, 1)])
    case("key_sum_overflows", balances={0x31: U64},
         rows=[(U64 - 5, 0x31, 0x61, 1), (10, 0x31, 0x62, 1), (1, 0x31, 0x61, 1)])
    case("key_order_reversed", rows=[(1, 0x39, 0x61, 1), (2, 0x38, 0x61, 0), (3, 0x37, 0x61, 1),
                                     (4, 0x38, 0x61, 1)],
         balances={0x37: 10, 0x38: 10, 0x39: 10})
    case("zero_amount", rows=[(0, 0x31, 0x61, 1), (0, 0x33, 0x61, 0)])
    case("insufficient_balance", rows=[(1_001, 0x31, 0x61, 1), (1_000, 0x31, 0x61, 1)])
    case("pending_blocks", pending={0x31: 950}, rows=[(100, 0x31, 0x61, 1), (50, 0x31, 0x61, 1)])
    case("no_balance_row", rows=[(5, 0x33, 0x61, 1)])
    case("unknown_validator", rows=[(5, 0x31, 0x63, 1), (6, 0x31, 0x61, 1)])
    case("runtime_missing", runtime={0x61: 0}, rows=[(5, 0x31, 0x62, 1)])
    case("runtime_disabled", runtime={0x61: 1, 0x62: 0}, rows=[(5, 0x31, 0x61, 1), (6, 0x31, 0x62, 1)])
    case("profile_disabled_bypassed", profiles={0x61: 1, 0x62: 0}, rows=[(5, 0x31, 0x61, 1)])
    case("profile_missing", profiles={0x62: 0}, rows=[(5, 0x31, 0x61, 1)])
    case("no_history", rounds=[], rows=[(5, 0x31, 0x61, 1), (6, 0x32, 0x62, 0)])
    case("history_older_round", clock=2_250, rows=[(5, 0x31, 0x61, 1)])
    case("record_previous_epoch", vals={0x61: (300, {0x31: (200, 50, 100)}), 0x62: (0, {})},
         rows=[(5, 0x31, 0x61, 1)])
    case("new_user_row", rows=[(5, 0x32, 0x61, 1)])
    case("new_validator_row", vals={0x61: (300, {0x31: (200, 50, 200)})}, rows=[(5, 0x32, 0x62, 1)])
    case("existing_lock_kept", dlg={0x31: {0x61: (200, later)}}, rows=[(5, 0x31, 0x61, 1)])
    case("chain_mainnet", chain=3, rows=[(5, 0x32, 0x61, 1)])
    case("chain_local", chain=0, rows=[(5, 0x32, 0x61, 1)])
    case("active_overflow", active={0x61: (10, U64 - 3), 0x62: (20, 7_000)}, rows=[(5, 0x31, 0x61, 1)])
    case("delegation_saturates", dlg={0x31: {0x61: (U64 - 2, NOW)}}, vals={0x61: (U64 - 1, {0x31: (U64 - 2, 0, 200)})},
         rows=[(5, 0x31, 0x61, 1)])
    case("whole_balance", rows=[(1_000, 0x31, 0x61, 1), (1, 0x31, 0x61, 1)])
    case("validator_self_reward", rows=[(30, 0x61, 0x61, 0), (40, 0x61, 0x61, 1)])
    many = [(i + 1, 0x80 + i, 0x61 + (i & 1), i & 1) for i in range(40)]
    case("thirty_two_keys", rows=many[:33], balances={0x80 + i: 100 for i in range(40)})
    big = [(i + 1, 0x80 + (i >> 1), 0x61, i & 1) for i in range(64)]
    case("sixty_four_keys", rows=big, balances={0x80 + i: 100 for i in range(40)})
    case("sixty_five_keys_btree", rows=big + [(99, 0xC0, 0x62, 0)], balances={0x80 + i: 100 for i in range(65)})
    huge = [(i + 1, 0x80 + (i >> 1), 0x61 + (i % 3 == 0), i & 1) for i in range(90)]
    case("ninety_keys_btree", rows=huge + [(1, 0x80, 0x61, 0)], balances={0x80 + i: 100 for i in range(50)},
         active={0x61: (10, 5_000), 0x62: (20, 7_000)})

    # End to end from 0x422abf0: staged rewards -> rows -> 0x3c37ae0 -> 0x3c34fd0 per row.
    old = jb_time(NOW, -86_400)

    def e2e(name, **kw):
        c = dict(
            e2e=True, reserve=1_000_000_000, staged={0x61: 1_000_000}, commission={0x61: 1_000},
            active={0x61: (10, 1_000)}, profiles={0x61: 0}, runtime={0x61: 0},
            balances={0x31: 0}, dlg={0x31: {0x61: (600, old)}, 0x61: {0x61: (400, old)}},
            vals={0x61: (1_000, {0x31: (600, 600, 200), 0x61: (400, 400, 200)})}, rows=[])
        c.update(kw)
        case(name, **c)

    e2e("e2e_basic")
    e2e("e2e_two_validators", staged={0x61: 1_000_000, 0x62: 3_000}, commission={0x61: 1_000, 0x62: 0},
        active={0x61: (10, 1_000), 0x62: (5, 100)}, profiles={0x61: 0, 0x62: 0}, runtime={0x61: 0, 0x62: 0},
        dlg={0x31: {0x61: (600, old), 0x62: (100, old)}, 0x61: {0x61: (400, old)}},
        vals={0x61: (1_000, {0x31: (600, 600, 200), 0x61: (400, 400, 200)}), 0x62: (100, {0x31: (100, 100, 200)})})
    e2e("e2e_lockup_bonus", lockups={0x31: jb_time(NOW, 3_600)})
    e2e("e2e_lockup_expired", lockups={0x31: NOW})
    e2e("e2e_inactive_validator", active={0x62: (5, 100)})
    e2e("e2e_runtime_disabled", runtime={0x61: 1})
    e2e("e2e_profile_disabled", profiles={0x61: 1})
    e2e("e2e_pending_blocks", pending={0x31: 1_000_000_000})
    e2e("e2e_existing_balance", balances={0x31: 77, 0x61: 5})
    e2e("e2e_no_history", rounds=[])
    e2e("e2e_no_reserve", reserve=None)
    e2e("e2e_record_previous_epoch", vals={0x61: (1_000, {0x31: (600, 100, 100), 0x61: (400, 400, 200)})})
    e2e("e2e_no_profile", profiles={})
    e2e("e2e_commission_only", vals={0x61: (0, {})}, dlg={})
    e2e("e2e_new_delegation_rows", dlg={})
    e2e("e2e_active_overflow", active={0x61: (10, U64 - 5)})
    e2e("e2e_mainnet", chain=3)

    # +0x228 as a B-tree (header word 0 = 0x8000000000000000). 0x3cd7640 demotes a tree of fewer
    # than 32 rows to a ring before its first entry (0x3cd766d); 32 or more stay a tree.
    filler = {0xA0 + i: 1_000 + i for i in range(31)}
    case("bal_tree_small", bal_tree=True)
    case("bal_tree_small_refused", bal_tree=True, rows=[(5, 0x31, 0x63, 1)])
    case("bal_tree_large", bal_tree=True, balances={**filler, 0x31: 1_000, 0x32: 2_000},
         rows=[(100, 0x31, 0x61, 1), (50, 0x32, 0x62, 1), (7, 0xA3, 0x61, 0), (5, 0x33, 0x61, 1)])
    case("bal_tree_large_new_rows", bal_tree=True, balances={**filler, 0x31: 1_000, 0x32: 2_000},
         rows=[(0, 0x33 + i, 0x61, i & 1) for i in range(14)])
    case("bal_tree_large_refused", bal_tree=True, balances={**filler, 0x31: 1_000, 0x32: 2_000},
         rows=[(5, 0x31, 0x63, 1), (6, 0x32, 0x61, 1)], runtime={0x61: 1, 0x62: 0})
    e2e("e2e_bal_tree_small", bal_tree=True, balances={0x31: 0, 0x61: 9})
    e2e("e2e_bal_tree_large", bal_tree=True, balances={**filler, 0x31: 0})
    e2e("e2e_bal_tree_large_new_rows", bal_tree=True,
        balances={0xA0 + i: 1_000 + i for i in range(32)})
    return out


# ---------------------------------------------------------------- harness

class Harness(rd.Harness):
    """0x422abf0's harness with 0x3c37ae0 and 0x3c34fd0 executed instead of recorded."""

    def __init__(self, image, patches):
        super().__init__(image, patches)
        m = self.m
        m.step_limit = 20_000_000
        m.real = frozenset(set(rd.REAL) | set(REAL) | {BODY[0]})
        del m.calls[0x3C37AE0]
        m.calls.pop(0x42320D0, None)
        self.frees = []
        self.tags = []
        self.drops = []
        self.entries = []
        m.slots[0x635DE30] = self.dealloc
        m.hook = self.hook

    def dealloc(self, m):
        self.frees.append((m.regs[RSI], m.regs[RDX]))

    def hook(self, m, row):
        if row.va == AFTER_DELEGATE:
            self.tags.append("%#x" % m.memory.read(m.regs[RSP] + 0x140, 2))
        elif row.va == 0x42320D0:
            self.drops.append("%#x" % m.memory.read(m.regs[RDI], 2))
        elif row.va == BODY[0]:
            self.entries.append((m.regs[RSI], m.regs[RDX] & 0xFF, m.regs[RCX], rows_of(m.memory, m.regs[R8])))


class HookMachine(rd.BodyMachine):
    def step(self, row):
        hook = getattr(self, "hook", None)
        if hook is not None:
            hook(self, row)
        return super().step(row)


rd.BodyMachine = HookMachine     # rd.Harness builds its machine from this name


def rows_of(mem, vec):
    cap, ptr, n = struct.unpack("<QQQ", mem.bytes_at(vec, 24))
    rows = []
    for i in range(n):
        r = mem.bytes_at(ptr + 0x38 * i, 0x38)
        assert r[8:28] == addr(r[8]) and r[28:48] == addr(r[28]), r.hex()
        rows.append((struct.unpack_from("<Q", r)[0], r[8], r[28], r[48]))
    return cap, rows


def time12(t):
    return jb.time_bytes(t) if t else bytes(12)


# BTreeMap<[u8; 20], balance> nodes of +0x228: parent +0, values +8 (0x18 B), keys +0x110 (0x14 B),
# parent_idx u16 +0x1ec, len u16 +0x1ee (0x3900830, 0x370dea0, 0x34b4300); leaves 0x1f0 B, internal
# nodes 0x250 B with edges at +0x1f0. Header: (0x8000000000000000, root, height, len).
LEAF, INTERNAL = 0x1F0, 0x250


def balance_tree(h, rows):
    mem = h.m.memory

    def node(entries, children=None):
        at = h.alloc(INTERNAL if children else LEAF, 8)
        mem.put_bytes(at, bytes(INTERNAL if children else LEAF))
        for i, (k, v) in enumerate(entries):
            mem.put_bytes(at + 0x110 + 0x14 * i, k)
            mem.put_bytes(at + 8 + 0x18 * i, v)
        mem.write(at + 0x1EE, 2, len(entries))
        for i, child in enumerate(children or []):
            mem.write(at + 0x1F0 + 8 * i, 8, child)
            mem.write(child, 8, at)
            mem.write(child + 0x1EC, 2, i)
        return at

    if len(rows) <= 11:
        return struct.pack("<QQQQ", MIN, node(rows), 0, len(rows))
    leaves, seps, rest = [], [], list(rows)
    while len(rest) > 11:
        leaves.append(rest[:10])
        seps.append(rest[10])
        rest = rest[11:]
    assert 5 <= len(rest) <= 11 and len(seps) <= 11, len(rest)
    leaves.append(rest)
    root = node(seps, [node(leaf) for leaf in leaves])
    return struct.pack("<QQQQ", MIN, root, 1, len(rows))


def read_balances(h, header):
    """+0x228 rows (key, amount, lockup) and its shape, ring or B-tree."""
    mem = h.m.memory
    w0, root, height, length = struct.unpack("<QQQQ", mem.bytes_at(header, 32))
    if w0 != MIN:
        return "ring", [(r[:20], r[0x18:0x2C]) for r in jb.read_ring(h.m, header, 0x30)]
    rows = []

    def walk(at, depth):
        n = mem.read(at + 0x1EE, 2)
        for i in range(n + 1):
            if depth:
                walk(mem.read(at + 0x1F0 + 8 * i, 8), depth - 1)
            if i < n:
                rows.append((mem.bytes_at(at + 0x110 + 0x14 * i, 20), mem.bytes_at(at + 8 + 0x18 * i, 20)))

    if root:
        walk(root, height)
    assert len(rows) == length, (len(rows), length)
    return "btree", rows


def build_state(h, c, st):
    """The staking state fields 0x3c34fd0 reads and writes (and 0x422abf0's, for e2e cases)."""
    mem = h.m.memory
    mem.put_bytes(st + 0x48, h.ring([struct.pack("<Q", r) for r in c["rounds"]], 0x50))
    mem.put_bytes(st + 0x68, struct.pack("<Q", c["anchor"]))
    mem.put_bytes(st + 0x80, struct.pack("<Q", c["clock"]))
    sp = c["spare"]
    mem.put_bytes(st + 0x10, h.ring([addr(v) + bytes(4) + struct.pack("<QQ", mn, cur)
                                     for v, (mn, cur) in sorted(c["active"].items())], 0x28, spare=sp))
    empty = struct.pack("<QQQ", 0, 1, 0)
    comm = c.get("commission", {})
    mem.put_bytes(st + 0xD0, h.ring([addr(v) + bytes(4) + empty + empty + struct.pack("<Q", comm.get(v, 0))
                                     + bytes(4) + addr(0xEE) + bytes([flag]) + bytes(7)
                                     for v, flag in sorted(c["profiles"].items())], 0x70, spare=sp))
    mem.put_bytes(st + 0x288, h.ring([addr(v) + bytes(24) + bytes([flag]) + bytes(3)
                                      for v, flag in sorted(c["runtime"].items())], 0x30, spare=sp))
    lock = c.get("lockups", {})
    if c.get("bal_tree"):
        mem.put_bytes(st + 0x228, balance_tree(h, [(addr(u), struct.pack("<Q", a) + time12(lock.get(u)) + bytes(4))
                                                   for u, a in sorted(c["balances"].items())]))
    else:
        mem.put_bytes(st + 0x228, h.ring([addr(u) + bytes(4) + struct.pack("<Q", a) + time12(lock.get(u))
                                          for u, a in sorted(c["balances"].items())], 0x30, spare=sp))
    mem.put_bytes(st + 0x268, h.ring([addr(u) + bytes(4) + struct.pack("<QQ", a, 0)
                                      for u, a in sorted(c["pending"].items())], 0x28, spare=sp))
    urows = []
    for u, ds in sorted(c["dlg"].items()):
        inner = h.ring([addr(v) + bytes(4) + struct.pack("<Q", a) + time12(t)
                        for v, (a, t) in sorted(ds.items())], 0x30, spare=sp)
        urows.append(addr(u) + bytes(4) + inner)
    mem.put_bytes(st + 0xF0, h.ring(urows, 0x38, spare=sp))
    vrows = []
    for v, (total, recs) in sorted(c["vals"].items()):
        inner = h.ring([addr(u) + bytes(4) + struct.pack("<QQQ", *r) for u, r in sorted(recs.items())],
                       0x30, spare=sp)
        vrows.append(addr(v) + bytes(4) + inner + struct.pack("<Q", total))
    mem.put_bytes(st + 0x110, h.ring(vrows, 0x40, spare=sp))
    if c.get("reserve") is not None:
        mem.put_bytes(st + 0x88, struct.pack("<QQ", 1, c["reserve"]))
    staged = sorted(c.get("staged", {}).items())
    mem.put_bytes(st + 0x208, h.ring([addr(v) + bytes(4) + struct.pack("<Q", a) for v, a in staged], 0x20))


def build(h, c):
    mem = h.m.memory
    st = h.alloc(0x400)
    mem.put_bytes(st, bytes(0x400))
    build_state(h, c, st)
    ctx = h.alloc(0x80)
    mem.put_bytes(ctx, bytes(0x80))
    mem.put_bytes(ctx + CTX_NOW, jb.time_bytes(c["now"]))
    h.ctx = ctx
    if c.get("e2e"):
        # 0x422abf0 ABI (RE-008-i3928-reward-distribution-emulation): rdi output, rsi metrics context
        # (enabled byte +0x20), rdx block (state, &now, &chain, context forwarded to 0x3c37ae0 in rcx).
        now = h.alloc(16)
        mem.put_bytes(now, jb.time_bytes(c["now"]))
        chain = h.alloc(8)
        mem.put_bytes(chain, bytes([c["chain"]]))
        block = h.alloc(32)
        mem.put_bytes(block, struct.pack("<QQQQ", st, now, chain, ctx))
        mctx = h.alloc(0x28)
        mem.put_bytes(mctx, struct.pack("<QQQQQ", 1, 0, 0, 0, 1))
        out = h.alloc(32)
        mem.put_bytes(out, b"\xcc" * 32)
        return st, out, None, 0, {RDI: out, RSI: mctx, RDX: block}
    rows = c["rows"]
    cap = len(rows) + (c["spare"] if rows else c["spare"])
    buf = h.alloc(max(cap, 1) * 0x38)
    for i, (amount, user, val, flag) in enumerate(rows):
        mem.put_bytes(buf + 0x38 * i, struct.pack("<Q", amount) + addr(user) + addr(val) + bytes([flag]) + bytes(7))
    vec = h.alloc(0x18)
    mem.put_bytes(vec, struct.pack("<QQQ", cap, buf if cap else 8, len(rows)))
    out = h.alloc(0x20)
    mem.put_bytes(out, b"\xcc" * 0x20)
    return st, out, buf, cap, {RDI: out, RSI: st, RDX: 0x7700 | c["chain"], RCX: ctx, R8: vec}


def read_local(mem, out):
    """The returned (user, flag) -> u64 L1Map: ring (0x20-B rows) or B-tree (word 0 = MIN)."""
    w0, w1, w2, w3 = struct.unpack("<QQQQ", mem.bytes_at(out, 32))
    if w0 != MIN:
        rows = []
        for i in range(w3):
            r = mem.bytes_at(w1 + ((w2 + i) % w0) * 0x20, 0x20)
            rows.append((r[0], r[20], struct.unpack_from("<Q", r, 0x18)[0]))
        return "ring", rows
    root, height, length = w1, w2, w3
    rows = []

    def walk(node, depth):
        n = mem.read(node + 0x62, 2)
        for i in range(n + 1):
            if depth:
                walk(mem.read(node + 0x150 + 8 * i, 8), depth - 1)
            if i < n:
                k = mem.bytes_at(node + 0x64 + 0x15 * i, 0x15)
                rows.append((k[0], k[20], mem.read(node + 8 + 8 * i, 8)))

    if root:
        walk(root, height)
    assert len(rows) == length, (len(rows), length)
    return "btree", rows


def post_state(h, st):
    mem = h.m.memory
    rr = h.read_ring

    def keyed(r):
        assert r[:20] == addr(r[0]), r.hex()
        return r[0]

    active = ["%02x:%d:%d" % ((keyed(r),) + struct.unpack_from("<QQ", r, 0x18)) for r in rr(st + 0x10, 0x28)]
    bal = []
    shape, rows = read_balances(h, st + 0x228)
    for k, v in rows:
        assert k == addr(k[0]), k.hex()
        date = struct.unpack_from("<I", v, 8)[0]
        bal.append("%02x:%d:%s" % (k[0], struct.unpack_from("<Q", v)[0],
                                   rd.tfmt(jb.read_time(v[8:20]) if date else None)))
    h.shape228 = shape
    dl = []
    for r in rr(st + 0xF0, 0x38):
        inner = []
        for q in rr_inner(h, r, 0x18, 0x30):
            inner.append("%02x:%d:%s" % (keyed(q), struct.unpack_from("<Q", q, 0x18)[0],
                                         rd.tfmt(jb.read_time(q[0x20:0x2C]))))
        dl.append("%02x>%s" % (keyed(r), ",".join(inner) or "~"))
    vl = []
    for r in rr(st + 0x110, 0x40):
        inner = ["%02x:%d:%d:%d" % ((keyed(q),) + struct.unpack_from("<QQQ", q, 0x18))
                 for q in rr_inner(h, r, 0x18, 0x30)]
        vl.append("%02x>%d>%s" % (keyed(r), struct.unpack_from("<Q", r, 0x38)[0], ",".join(inner) or "~"))
    return ";".join([
        "active=" + ("+".join(active) or "-"),
        "balances=" + ("+".join(bal) or "-"),
        "dlg=" + ("+".join(dl) or "-"),
        "vals=" + ("+".join(vl) or "-"),
        "notes=" + ("+".join(h.notes) or "-"),
    ])


def rr_inner(h, row, offset, stride):
    cap, buf, head, n = struct.unpack_from("<QQQQ", row, offset)
    assert cap != MIN, "inner map became a B-tree"
    return [h.m.memory.bytes_at(buf + ((head + i) % cap) * stride, stride) for i in range(n)]


def fmt_inputs(c):
    def m(d, f):
        return "+".join(f(k, v) for k, v in sorted(d.items())) or "-"
    return ";".join([
        "chain=%d" % c["chain"], "now=" + rd.tfmt(c["now"]),
        "rounds=" + ("+".join(map(str, c["rounds"])) or "-"),
        "anchor=%d" % c["anchor"], "clock=%d" % c["clock"],
        "active=" + m(c["active"], lambda k, v: "%02x:%d:%d" % (k, v[0], v[1])),
        "profiles=" + m(c["profiles"], lambda k, v: "%02x:%d" % (k, v)),
        "runtime=" + m(c["runtime"], lambda k, v: "%02x:%d" % (k, v)),
        "balances=" + m(c["balances"], lambda k, v: "%02x:%d:%s" % (k, v, rd.tfmt(c.get("lockups", {}).get(k)))),
        "pending=" + m(c["pending"], lambda k, v: "%02x:%d" % (k, v)),
        "dlg=" + m(c["dlg"], lambda u, ds: "%02x>%s" % (u, ",".join(
            "%02x:%d:%s" % (v, a, rd.tfmt(t)) for v, (a, t) in sorted(ds.items())) or "~")),
        "vals=" + m(c["vals"], lambda v, tr: "%02x>%d>%s" % (v, tr[0], ",".join(
            "%02x:%d:%d:%d" % ((u,) + r) for u, r in sorted(tr[1].items())) or "~")),
        "rows=" + ("+".join("%d:%02x:%02x:%d" % r for r in c["rows"]) or "-"),
        "shape228=" + ("btree" if c.get("bal_tree") else "ring"),
        "reserve=" + ("none" if c.get("reserve") is None else str(c["reserve"])),
        "staged=" + m(c.get("staged", {}), lambda k, v: "%02x:%d" % (k, v)),
        "commission=" + m(c.get("commission", {}), lambda k, v: "%02x:%d" % (k, v)),
    ])


def run_case(image, c, patches=None):
    h = Harness(image, patches)
    st, out, buf, cap, regs = build(h, c)
    entry = DISTRIBUTE if c.get("e2e") else BODY[0]
    if h.m.run(entry, regs) != out:
        raise Halt("return value is not the output pointer")
    mem = h.m.memory
    rows = "-"
    if c.get("e2e"):
        word = mem.read(out, 8)
        if word >= MIN and word != MIN:
            assert not h.entries
            result = "%#x" % word
        else:
            assert len(h.entries) == 1
            state, chain, ctx, (cap, given) = h.entries[0]
            assert state == st and chain == c["chain"] and ctx == h.ctx, h.entries
            rows = "+".join("%d:%02x:%02x:%d" % r for r in given) or "-"
            result = None
    else:
        result = None
    if result is None:
        shape, local = read_local(mem, out)
        result = shape + ":" + ("+".join("%02x:%d:%d" % r for r in local) or "-")
        if cap and not any(f[0] == cap * 0x38 for f in h.frees):
            raise Halt("input row vector not freed")
    post = post_state(h, st)
    if c.get("e2e"):
        tag, reserve = struct.unpack("<QQ", mem.bytes_at(st + 0x88, 16))
        staged = ["%02x:%d" % (r[0], struct.unpack_from("<Q", r, 0x18)[0]) for r in h.read_ring(st + 0x208, 0x20)]
        post += ";staged=" + ("+".join(staged) or "-")
        post += ";reserve=" + ("%d" % reserve if tag & 0xFFFFFFFF == 1 else "none")
    post += ";drops=" + ("+".join(h.drops) or "-")
    if c.get("bal_tree"):
        post += ";shape228=" + h.shape228
    return result, rows, "+".join(h.tags) or "-", post


def derive(image, patches=None):
    lines = [HEADER]
    for name, c in cases():
        try:
            result, rows, tags, after_ = run_case(image, c, patches)
        except (Halt, AssertionError) as error:
            if not patches:
                raise
            result, rows, tags, after_ = "halt", "-", "-", str(error).replace("\t", " ")
        entry = "0x422abf0" if c.get("e2e") else "0x3c37ae0"
        lines.append("\t".join([name, entry, fmt_inputs(c), result, rows, tags, after_]))
    return "\n".join(lines) + "\n"


def check_static(image):
    for start, end in (BODY, DELEGATE):
        if image.exact_fde(start) != (start, end):
            raise SystemExit("FAIL: FDE of %#x is not %#x..%#x" % (start, end))
    rel = image.relative()
    for slot, target in SLOTS.items():
        if rel.get(slot) != target:
            raise SystemExit("FAIL: slot %#x is not RELATIVE to %#x" % (slot, target))
    for start in REAL:
        image.exact_fde(start)
    for name, va, old, _ in CONTROLS:
        if image.blob[image.offset(va)] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    return {start: len(rd.decode_body(image, start, end)) for start, end in (BODY, DELEGATE)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = load_image()
    if args.only:
        for name, c in cases():
            if name == args.only:
                print("\n".join(run_case(image, c)))
        return
    counts = check_static(image)
    text = derive(image)
    if args.write:
        VECTORS.write_text(text, encoding="utf-8")
    elif VECTORS.read_text(encoding="utf-8") != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    body = [line.split("\t") for line in text.splitlines()[1:]]
    entries = {}
    for row in body:
        entries[row[1]] = entries.get(row[1], 0) + 1
    tags = {}
    for row in body:
        for t in row[5].split("+"):
            if t != "-":
                tags[t] = tags.get(t, 0) + 1
    print("target %s" % SHA256)
    print("cases %d (%s); delegation calls %d (%s)" % (
        len(body), ", ".join("%s x%d" % kv for kv in sorted(entries.items())), sum(tags.values()),
        ", ".join("%s x%d" % kv for kv in sorted(tags.items()))))
    for start, end in (BODY, DELEGATE):
        seen = sum(1 for va in rd.SEEN if start <= va < end)
        print("%#x..%#x instructions executed %d of %d" % (start, end, seen, counts[start]))
    entered = sorted(s for s in REAL if any(s <= va < image.exact_fde(s)[1] for va in rd.SEEN))
    print("real callees entered %d of %d" % (len(entered), len(REAL)))
    for name, va, old, new in CONTROLS:
        changed = sum(1 for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()) if a != b)
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
        print("control %-28s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
