#!/usr/bin/env python3
"""Run the node #115 jail-vote tracker on its own bytes (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets,
with tools/x86_115.py, the vote tracker insert 0x368fa30..0x369057e and the
drain 0x3676a30..0x3676c32 on a tracker that persists across the steps of a
scenario. The binary is never executed.

Part `tracker` calls the two functions the way the jailing body does at
0x3c3c767 and 0x3c3c7cc: insert, and drain only when the insert returned Some.
Part `body` runs the jailing body 0x3c3c260 arm 2 with the tracker, the drain
and the vote projection 0x3d6f520 on target bytes, so a sequence of votes
reaches jail_validator (stubbed) through the real quorum, drain, projection,
sort and stake-weighted median.

    python3 emulate.py            # re-derive vectors.tsv and compare it
    python3 emulate.py --write    # rewrite vectors.tsv
"""
from __future__ import annotations

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import importlib.util  # noqa: E402

import x86_115  # noqa: E402
from x86_115 import HEAP_BASE, R8, R9, RAX, RCX, RDI, RDX, RSI, SHA256, Machine, load_image  # noqa: E402

# RE-008-i3928-jailing-body-emulation (pinned by its MANIFEST): time codec, memcmp/memmove
# stand-ins, Bump allocator, NOW and the stake-weighted median mirror.
_spec = importlib.util.spec_from_file_location(
    "jailing_body_emulation", HERE.parent / "RE-008-i3928-jailing-body-emulation" / "emulate.py")
body = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(body)

INSERT = (0x368FA30, 0x369057E)
DRAIN = (0x3676A30, 0x3676C32)
BODY = body.BODY
VECTORS = HERE / "vectors.tsv"
HEADER = "kind\tcase\tstep\tinputs\tresult\tpost"
MIN = 1 << 63
NONE_WORD = MIN + 1          # Option<Votes>::None, written at 0x3676a60 / 0x368fa75
U64 = (1 << 64) - 1

# Callees executed on target bytes; each start is checked against its exact FDE.
REAL = {
    0x4553FD0: "ring search of the weights map (voter known?)",
    0x4551640: "ring search of the outer target map",
    0x4353610: "count of unfinished vote sets holding this voter (limit 2199)",
    0x37C6BF0: "outer B-tree step used by that count",
    0x4552BA0: "ring search (Address-keyed 32-B rows)",
    0x3CD6E10: "L1Map::entry, outer target map",
    0x3F15E80: "outer entry or_insert_with",
    0x454C160: "VecDeque insert at index, 64-B rows",
    0x456DCD0: "VecDeque wrap_copy, 64-B rows",
    0x3CCDAC0: "L1Map::entry, unit-keyed inner map",
    0x3F16F70: "inner entry or_default",
    0x4548070: "VecDeque grow handling",
    0x455ED90: "RawVec grow_one (slot 0x64eac60)",
    0x43BBB80: "RawVec grow_amortized",
    0x43BD550: "RawVec finish_grow",
    0x4578220: "VecDeque handle_capacity_increase",
    0x36874E0: "Votes::quorum",
    0x451DB50: "BTreeSet<Address>::from_iter over the vote keys",
    0x3DD4EC0: "Vec<Address> from the vote keys",
    0x3595C90: "BTreeSet bulk build",
    0x3BCAD50: "weight comparison",
    0x422E280: "3 * selected > 2 * total (checked sums, 128-bit compare)",
    0x43516D0: "checked sum of selected weights",
    0x37C5980: "weights lookup step of that sum",
    0x392EA10: "BTreeSet<Address> drop",
    0x3CE3660: "L1Map::insert, voter -> Time",
    0x3CD6600: "L1Map::entry, voter -> Time",
    0x454B7C0: "VecDeque insert at index, 32-B rows",
    0x455FF30: "RawVec grow_one (slot 0x64eada8)",
    0x43BBFE0: "RawVec grow_amortized (32-B rows)",
    0x456F6B0: "VecDeque wrap_copy, 32-B rows",
    0x4581FD0: "clone of the voter -> Time ring",
    0x4587370: "clone of the second (empty) ring",
    0x3DBB3A0: "collect ten entries when 2 * len > 2200",
    0x3CE5FF0: "outer remove (drain)",
    0x3CE63B0: "inner unit-key remove (drain)",
    0x458E100: "ring drop (drain)",
    0x3D05970: "drop of the insert result",
    0x436EBB0: "sort of the collected vote keys",
    0x3935FE0: "drop of the empty second-kind key iterator",
    0x450A440: "allocation helper of the ring clone",
    0x455F7A0: "RawVec grow_one, 64-B outer rows (slot 0x64eadc8)",
    0x37C4430: "B-tree iterator step over the weights (tree form)",
    0x3707800: "outer B-tree vacant insert",
    0x34C0270: "B-tree leaf insert",
    0x3712F80: "outer B-tree remove (drain)",
    0x35BA350: "B-tree remove_kv_tracking",
    0x35B2750: "B-tree leaf remove",
    # body part only
    0x3C3C260: "jailing body (arm 2)",
    0x368FA30: "vote tracker insert, called from the body at 0x3c3c767",
    0x3676A30: "vote tracker drain, called from the body at 0x3c3c7cc",
    0x3D6F520: "projection of drained votes to (Option<Time>, stake) rows",
    0x43BD910: "RawVec grow of the projection",
    0x4375F50: "insertion sort of the projected rows",
    0x392CC20: "drop of the projected rows",
}
STUBS = {
    0x46F3FC0: "body: exempt validator keys for a chain (slot 0x64e5be8): empty descriptor",
    0x451D7F0: "body: resolve exempt keys to a signer set: empty set",
    0x3BE6F50: "body: rounds lookup: non-null pair",
    0x4224B30: "body: weight builder (slot 0x64e8d08): copies the scenario's weights map",
    0x3C35A10: "body: jail_validator: records (validator, Option<Time>)",
    "malloc": "0x6355830 via 0x64df480: bump allocator",
    "realloc": "0x635a7a0 via 0x64df588: bump allocator with copy",
    "dealloc": "0x635de30 via 0x64df4a0: no-op",
    "memcmp": "GLOB_DAT 0x64dfb50, Python memcmp",
    "memmove": "GLOB_DAT 0x64df568 and memcpy 0x64df508, Python copy",
}

addr = body.addr
time_bytes, read_time, fmt_time, time_key = body.time_bytes, body.read_time, body.fmt_time, body.time_key

SEEN = set()


class Harness:
    """One emulated machine whose heap holds the tracker across the steps of a scenario."""

    def __init__(self, image, patches=None, heap_base=HEAP_BASE + 0x1000):
        m = Machine(image, patches=patches)
        if not patches:
            m.seen = SEEN
        m.step_limit = 5_000_000
        m.memory.statics.update(image.relative())
        m.memory.statics[0x64F01D8] = 0
        m.memory.statics[0x64DFB50] = body.FAKE_MEMCMP
        m.slots[body.FAKE_MEMCMP] = body.memcmp
        m.memory.statics[0x64DF568] = m.memory.statics[0x64DF508] = body.FAKE_MEMMOVE
        m.slots[body.FAKE_MEMMOVE] = body.memmove
        m.slots[0x635DE30] = lambda mach: None
        self.sizes = {}
        m.slots[0x6355830] = self.malloc
        m.slots[0x635A7A0] = self.realloc
        assert image.relative()[0x64DF480] == 0x6355830 and image.relative()[0x64DF588] == 0x635A7A0
        m.real = frozenset(REAL)
        self.m = m
        self.alloc = body.Bump(heap_base)

    def malloc(self, m):
        at = self.alloc(m.regs[RDI])
        self.sizes[at] = m.regs[RDI]
        m.memory.put_bytes(at, bytes(m.regs[RDI]))
        m.regs[RAX] = at

    def realloc(self, m):
        old, size = m.regs[RDI], m.regs[RSI]
        new = self.alloc(size)
        m.memory.put_bytes(new, bytes(size))
        m.memory.copy(new, old, min(self.sizes.get(old, size), size))
        self.sizes[new] = size
        m.regs[RAX] = new

    def blob(self, data, align=16):
        at = self.alloc(max(len(data), 1), align)
        self.m.memory.put_bytes(at, data)
        return at

    # ------------------------------------------------------------ fixtures

    def ring(self, rows, stride, cap=None, head=0):
        cap = max(cap or 0, len(rows), 1)
        buf = self.blob(bytes(cap * stride))
        for i, row in enumerate(rows):
            self.m.memory.put_bytes(buf + ((head + i) % cap) * stride, row.ljust(stride, b"\0"))
        return struct.pack("<QQQQ", cap, buf, head, len(rows))

    def weights(self, w, tree=False):
        """L1Map<Address, u64>: 32-B ring rows (key, pad, u64 at +0x18), or a B-tree leaf
        (values +0x8, keys +0x60, len u16 +0x13e, as searched at 0x368fbfa)."""
        rows = sorted(w.items())
        if tree:
            node = self.blob(bytes(0x140))
            for i, (k, v) in enumerate(rows):
                self.m.memory.put_bytes(node + 8 + 8 * i, struct.pack("<Q", v))
                self.m.memory.put_bytes(node + 0x60 + 20 * i, k)
            self.m.memory.write(node + 0x13E, 2, len(rows))
            return self.blob(struct.pack("<QQQQ", MIN, node, 0, len(rows)))
        return self.blob(self.ring([k + bytes(4) + struct.pack("<Q", v) for k, v in rows], 0x20, 4))

    def votes_row(self, votes):
        """Votes (64 B): voter -> Time ring (32-B rows) at +0, second ring (12-B rows) at +0x20."""
        first = self.ring([k + time_bytes(t) for k, t in sorted(votes.items())], 0x20, 4)
        second = self.ring([], 12, 4)
        return first + second

    def outer_value(self, votes):
        """40-B value: L1Map<(), Votes> (64-B ring rows) and the unfinished flag at +0x20."""
        return self.ring([self.votes_row(votes)], 0x40, 1) + b"\x01" + bytes(7)

    def tracker(self, pending, cap=8):
        """Tracker at state+0x98: outer L1Map<Address, (L1Map<(), Votes>, flag)> at +0x18.
        Ring form: 64-B rows, key at +0, value at +0x18 (flag at row+0x38). B-tree form
        (more than 64 targets): node values +0x8 (0x28 each), keys +0x1c0, len u16 +0x29e,
        edges +0x2a0, as walked at 0x368fcfa..0x368fdac."""
        tr = self.blob(bytes(0x40))
        items = [(k, self.outer_value(v)) for k, v in sorted(pending.items())]
        if len(items) > 64:
            root, height = self.btree(items)
            self.m.memory.put_bytes(tr + 0x18, struct.pack("<QQQQ", MIN, root, height, len(items)))
        else:
            rows = [k + bytes(4) + v for k, v in items]
            self.m.memory.put_bytes(tr + 0x18, self.ring(rows, 0x40, cap))
        return tr

    def btree(self, items, per=8):
        """Bulk-load sorted (key, 40-B value) items into B-tree nodes with parent links
        (parent +0x0, parent_idx u16 +0x29c), leaves of `per` keys."""
        mem = self.m.memory

        def node(entries, children=None):
            at = self.blob(bytes(0x300 if children else 0x2A0), 8)
            for i, (k, v) in enumerate(entries):
                mem.put_bytes(at + 8 + 0x28 * i, v)
                mem.put_bytes(at + 0x1C0 + 20 * i, k)
            mem.write(at + 0x29E, 2, len(entries))
            for i, c in enumerate(children or ()):
                mem.write(at + 0x2A0 + 8 * i, 8, c)
                mem.write(c, 8, at)
                mem.write(c + 0x29C, 2, i)
            return at

        nodes, seps, i = [], [], 0
        while i < len(items):
            if len(items) - i <= 11:
                nodes.append(node(items[i:]))
                break
            nodes.append(node(items[i:i + per]))
            seps.append(items[i + per])
            i += per + 1
        height = 0
        while len(nodes) > 1:
            up_nodes, up_seps, j = [], [], 0
            while j < len(nodes):
                if len(nodes) - j <= 12:
                    up_nodes.append(node(seps[j:len(nodes) - 1], nodes[j:]))
                    break
                up_nodes.append(node(seps[j:j + per], nodes[j:j + per + 1]))
                up_seps.append(seps[j + per])
                j += per + 1
            nodes, seps, height = up_nodes, up_seps, height + 1
        return nodes[0], height

    # ------------------------------------------------------------ readback

    def read_ring(self, header, stride):
        cap, buf, head, n = struct.unpack("<QQQQ", self.m.memory.bytes_at(header, 32))
        assert cap != MIN, "map promoted to B-tree form"
        return [self.m.memory.bytes_at(buf + ((head + i) % cap) * stride, stride) for i in range(n)]

    def read_votes(self, at):
        votes = {r[:20]: read_time(r[20:32]) for r in self.read_ring(at, 0x20)}
        assert not self.read_ring(at + 0x20, 12), "second vote map not empty"
        return votes

    def read_btree(self, at, height):
        mem = self.m.memory
        n = mem.read(at + 0x29E, 2)
        out = []
        for i in range(n + 1):
            if height:
                child = mem.read(at + 0x2A0 + 8 * i, 8)
                assert mem.read(child, 8) == at and mem.read(child + 0x29C, 2) == i, "parent link"
                out += self.read_btree(child, height - 1)
            if i < n:
                out.append((mem.bytes_at(at + 0x1C0 + 20 * i, 20), mem.bytes_at(at + 8 + 0x28 * i, 0x28)))
        return out

    def read_tracker(self, tr):
        cap, root, height, n = struct.unpack("<QQQQ", self.m.memory.bytes_at(tr + 0x18, 32))
        if cap == MIN:
            items = self.read_btree(root, height) if root else []
        else:
            items = [(r[:20], r[0x18:0x40]) for r in self.read_ring(tr + 0x18, 0x40)]
        assert len(items) == n, "outer length"
        out = {}
        for key, value in items:
            icap, buf, head, inner_n = struct.unpack("<QQQQ", value[:32])
            assert icap != MIN and inner_n == 1, "inner unit map"
            assert value[0x20] == 1, "a persisting vote set is unfinished"
            out[key] = self.read_votes(buf + (head % icap) * 0x40)
        keys = list(out)
        assert keys == sorted(keys), "outer map unsorted"
        return out

    # ------------------------------------------------------------ calls

    def insert(self, tr, target, voter, until, weights):
        m = self.m
        out = self.blob(bytes(0x40))
        tgt = self.blob(target)
        v = self.blob(b"\x01" + voter + bytes(11))
        t = self.blob(time_bytes(until) + bytes(4))
        m.run(INSERT[0], {RDI: out, RSI: tr, RDX: tgt, RCX: v, R8: t, R9: weights})
        word = m.memory.read(out, 8)
        if word == NONE_WORD:
            return None
        # Some(Votes) clone: the caller only tests it and drops it (0x3d05970)
        clone = self.read_votes(out)
        m.run(0x3D05970, {RDI: out})
        return clone

    def drain(self, tr, target):
        m = self.m
        out = self.blob(bytes(0x40))
        tgt = self.blob(target + bytes(12))
        m.run(DRAIN[0], {RDI: out, RSI: tr, RDX: tgt, RCX: 0x6476890})
        word = m.memory.read(out, 8)
        if word == NONE_WORD:
            return None
        return {r[:20]: read_time(r[20:32]) for r in self.read_ring(out, 0x20)}


# ---------------------------------------------------------------- Python mirror of the Rust model

def quorum(weights, votes):
    sel = 0
    for v in votes:
        if v in weights:
            sel += weights[v]
    total = sum(weights.values())
    if sel > U64 or total > U64:
        return False
    return 3 * sel > 2 * total


def model_submit(pending, voter, target, until, weights):
    """jailing.rs submit_vote up to the drain: returns the drained votes on a crossing."""
    if voter not in weights:
        return None
    if not pending.get(target) and sum(1 for v in pending.values() if voter in v) > 0x897:
        return None
    votes = pending.setdefault(target, {})
    had = quorum(weights, votes)
    votes[voter] = until
    if had or not quorum(weights, votes):
        return None
    return dict(pending.pop(target))


def model_median(weights, votes):
    rows = [(t, weights[v]) for v, t in sorted(votes.items()) if v in weights]
    return body.model_median(rows)


# ---------------------------------------------------------------- scenarios

PREFILL_TIME = (738_000, 0, 0)


def prefill_key(i):
    """Prefilled target i: f0, i as two big-endian bytes, 17 zero bytes."""
    return bytes([0xF0]) + i.to_bytes(2, "big") + bytes(17)


V1, V2, V3, V4, V5 = addr(0x11), addr(0x22), addr(0x33), addr(0x44), addr(0x55)
T1, T2, T3 = addr(0x77), addr(0x88), addr(0x66)
D = 738_000


def t(days, s=0, n=0):
    return (D + days, s, n)


def scenarios():
    w3 = {V1: 10, V2: 20, V3: 30}
    w100 = {V1: 40, V2: 60}
    sc = []

    def add(name, steps, weights=None, pending=None, tree=False, prefill=0, kinds=("tracker", "body")):
        pending = dict(pending or {})
        pending.update({prefill_key(i): {V1: PREFILL_TIME} for i in range(prefill)})
        sc.append(dict(name=name, steps=[s if len(s) == 4 else s + (weights,) for s in steps],
                       pending=pending, tree=tree, prefill=prefill, kinds=kinds))

    add("single_voter_below", [(V1, T1, t(1))], w3)
    add("two_votes_cross", [(V1, T1, t(1)), (V3, T1, t(3)), (V2, T1, t(2))], w3)
    add("exact_two_thirds_not_enough", [(V1, T1, t(1)), (V3, T1, t(3))], {V1: 10, V3: 30, V2: 20})
    add("one_over_two_thirds", [(V1, T1, t(1)), (V3, T1, t(3))], {V1: 11, V3: 30, V2: 20})
    add("single_heavy_voter", [(V3, T1, t(5))], {V3: 3, V1: 1})
    add("unknown_voter_ignored", [(V4, T1, t(1)), (V3, T1, t(1))], w3)
    add("revote_replaces_time", [(V3, T1, t(1)), (V3, T1, t(9)), (V2, T1, t(2))], w3)
    add("revote_does_not_cross", [(V2, T1, t(1)), (V2, T1, t(2)), (V3, T1, t(3))], w3)
    add("independent_targets", [(V3, T1, t(1)), (V3, T2, t(2)), (V2, T2, t(3)), (V2, T1, t(4))], w3)
    add("recross_after_drain", [(V3, T1, t(1)), (V2, T1, t(2)), (V1, T1, t(3)), (V3, T1, t(4)), (V2, T1, t(5))], w3)
    add("prefilled_set_crosses", [(V2, T1, t(7))], w3, pending={T1: {V3: t(1)}, T2: {V1: t(2)}})
    add("prefilled_stale_voter", [(V2, T1, t(7)), (V3, T1, t(8))], w3, pending={T1: {V4: t(1)}})
    add("weights_shrink_already_quorum",
        [(V1, T1, t(1), {V1: 10, V2: 20, V3: 30}), (V2, T1, t(2), {V1: 10, V2: 1})], w3)
    add("weights_grow_blocks_crossing",
        [(V3, T1, t(1), {V3: 30, V1: 20}), (V1, T1, t(2), {V3: 30, V1: 20, V2: 100}),
         (V2, T1, t(3), {V3: 30, V1: 20, V2: 100})], w3)
    add("zero_weights", [(V1, T1, t(1)), (V2, T1, t(2))], {V1: 0, V2: 0})
    add("zero_weight_voter_with_others", [(V1, T1, t(1)), (V2, T1, t(2))], {V1: 0, V2: 5, V3: 5})
    add("total_overflow", [(V1, T1, t(1)), (V2, T1, t(2))], {V1: U64, V2: 5})
    add("selected_sum_max", [(V1, T1, t(1))], {V1: U64, V2: 0})
    add("selected_near_max", [(V1, T1, t(1)), (V2, T1, t(2))], {V1: U64 - 5, V2: 5})
    add("large_weights_128bit", [(V1, T1, t(1)), (V2, T1, t(2))], {V1: 1 << 62, V2: 1 << 62, V3: (1 << 62) - 1})
    add("many_voters", [(addr(0x10 + i), T1, t(i)) for i in range(7)], {addr(0x10 + i): 1 for i in range(10)})
    add("many_targets_grow_ring", [(V3, addr(0xA0 + i), t(i)) for i in range(10)], w3)
    add("vote_times_order", [(V1, T1, t(2, 5, 1)), (V2, T1, t(2, 5, 0)), (V3, T1, t(-800_000))], w3)
    add("weights_btree_form", [(V1, T1, t(1)), (V3, T1, t(3)), (V2, T1, t(2))], w3, tree=True)
    add("weights_btree_unknown", [(V4, T1, t(1))], w3, tree=True)
    add("three_equal_two_votes", [(V1, T1, t(1)), (V2, T1, t(2)), (V3, T1, t(3))], {V1: 1, V2: 1, V3: 1})
    add("four_equal_three_votes", [(V1, T1, t(1)), (V2, T1, t(2)), (V3, T1, t(3)), (V4, T1, t(4))],
        {V1: 1, V2: 1, V3: 1, V4: 1})
    add("w100_two_votes", [(V1, T1, t(1)), (V2, T1, t(4))], w100)
    # Count limit (0x4353610, `cmp rax, 0x897; ja` at 0x368ffa4): a new target is refused when the
    # voter already sits in more than 2,199 unfinished sets. More than 64 targets put the outer map
    # in B-tree form, and 2 * len >= 0x899 runs the ten-entry collection 0x3dbb3a0 after the loop.
    wl = {V1: 1, V2: 1, V3: 100}
    add("limit_2199_allows_new_target", [(V1, T1, t(1)), (V1, T2, t(2))], wl, prefill=2199, kinds=("tracker",))
    add("limit_2200_refuses_new_target",
        [(V1, T1, t(1)), (V2, T1, t(2)), (V1, T1, t(3)), (V1, T2, t(4)), (V1, prefill_key(7), t(5)),
         (V3, prefill_key(9), t(6)), (V3, T1, t(7))], wl, prefill=2200, kinds=("tracker",))
    add("btree_outer_below_limit", [(V3, prefill_key(3), t(1)), (V1, T1, t(2)), (V3, T1, t(3)),
                                    (V2, prefill_key(99), t(4))], wl,
        prefill=100, kinds=("tracker",))
    return sc


def fmt_votes(votes):
    return "+".join(f"{k[0]:02x}@{fmt_time(t)}" for k, t in sorted(votes.items())) or "-"


def fmt_key(k):
    return k[:3].hex() if k[0] == 0xF0 else f"{k[0]:02x}"


def fmt_pending(p):
    """Prefilled sets still holding only their original vote are counted, not listed."""
    rows, kept = [], 0
    for k, v in sorted(p.items()):
        if k[0] == 0xF0 and v == {V1: PREFILL_TIME}:
            kept += 1
            continue
        rows.append(f"{fmt_key(k)}:{fmt_votes(v)}")
    if kept:
        rows.append(f"prefill*{kept}")
    return "|".join(rows) or "-"


def fmt_weights(w):
    return "+".join(f"{k[0]:02x}*{v}" for k, v in sorted(w.items())) or "-"


def run_scenarios(image, kind, patches=None):
    rows = []
    for sc in scenarios():
        if kind not in sc["kinds"]:
            continue
        h = Harness(image, patches)
        model = {k: dict(v) for k, v in sc["pending"].items()}
        if kind == "tracker":
            tr = h.tracker(sc["pending"])
        else:
            st, tr = body_state(h, sc)
        for i, (voter, target, until, weights) in enumerate(sc["steps"]):
            expect = model_submit(model, voter, target, until, weights)
            if kind == "tracker":
                w = h.weights(weights, sc["tree"])
                clone = h.insert(tr, target, voter, until, w)
                drained = h.drain(tr, target) if clone is not None else None
                assert clone == drained, f"{sc['name']}[{i}]: clone {clone} != drained {drained}"
                got = drained
                assert got == expect, f"tracker {sc['name']}[{i}]: target {got} model {expect}"
                result = "none" if got is None else "drain:" + fmt_votes(got)
            else:
                jailed = run_body_step(h, st, voter, target, until, weights, sc["tree"])
                want = None if expect is None else model_median(weights, expect)
                want_calls = [] if want is None else [(target, want)]
                assert jailed == want_calls, f"body {sc['name']}[{i}]: target {jailed} model {want_calls}"
                result = "none" if not jailed else f"jail:{fmt_key(target)}@{fmt_time(jailed[0][1])}"
            post = h.read_tracker(tr)
            assert post == model, f"{kind} {sc['name']}[{i}]: post {post} model {model}"
            inputs = [f"voter={voter[0]:02x}", f"target={fmt_key(target)}", f"until={fmt_time(until)}",
                      f"weights={fmt_weights(weights)}{'/tree' if sc['tree'] else ''}"]
            if i == 0:
                inputs.append(f"pending={fmt_pending(sc['pending'])}")
            rows.append((kind, sc["name"], str(i), ";".join(inputs), result, fmt_pending(post)))
    return rows


# ---------------------------------------------------------------- body arm 2

def body_state(h, sc):
    m = h.m
    st = h.blob(bytes(0x300))
    targets = sorted({s[1] for s in sc["steps"]} | set(sc["pending"]))
    recs = []
    for i, tg in enumerate(targets):
        rec = bytearray(0x70)
        rec[0:20] = addr(0x70 + i)
        rec[0x54:0x68] = tg
        recs.append(bytes(rec))
    recs.sort(key=lambda r: r[:20])
    m.memory.put_bytes(st + 0xD0, h.ring(recs, 0x70, len(recs)))
    m.memory.put_bytes(st + 0x1E8, h.ring([], 0x38, 4))
    tr = st + 0x98
    m.memory.put_bytes(tr, bytes(0x18))
    src = h.tracker(sc["pending"])
    m.memory.put_bytes(tr + 0x18, m.memory.bytes_at(src + 0x18, 32))
    return st, tr


def run_body_step(h, st, voter, target, until, weights, tree):
    m = h.m
    desc = h.blob(bytes(0x20))
    m.slots[0x46F3FC0] = lambda mach, d=desc: mach.regs.__setitem__(RAX, d)
    m.calls[0x451D7F0] = lambda mach: mach.memory.put_bytes(mach.regs[RDI], struct.pack("<QQQ", 0, 0, 0))
    pair = h.blob(bytes(16))
    m.calls[0x3BE6F50] = lambda mach, p=pair: (mach.regs.__setitem__(RAX, p),
                                              mach.__setattr__("keep_rdx", True),
                                              mach.regs.__setitem__(RDX, p))
    w = h.weights(weights, tree)

    def build(mach, w=w):
        mach.memory.put_bytes(mach.regs[RDI], mach.memory.bytes_at(w, 32))
    m.slots[0x4224B30] = build
    jailed = []

    def jail(mach):
        tag = mach.memory.read(mach.regs[RCX], 4)
        tm = read_time(mach.memory.bytes_at(mach.regs[RCX], 12)) if tag else None
        jailed.append((mach.memory.bytes_at(mach.regs[RDX], 20), tm))
    m.calls[0x3C35A10] = jail
    out = h.blob(bytes(0x20))
    now = h.blob(time_bytes(body.NOW) + bytes(4))
    sig = h.blob(voter + bytes(12))
    act = h.blob(b"\x02" + target + bytes(3) + time_bytes(until) + bytes(0x0C))
    m.run(BODY[0], {RDI: out, RSI: st, RDX: 4, RCX: now, R8: sig, R9: act})
    status = m.memory.read(out, 2)
    assert status == 0x1A2, f"status {status:#x}"
    return jailed


def run_all(image, patches=None):
    return run_scenarios(image, "tracker", patches) + run_scenarios(image, "body", patches)


CONTROLS = [
    # (name, va, byte): each must make the emulation disagree with the model or halt
    ("quorum_multiplier_3_to_2", 0x422E3DE, 0x02),
    ("limit_ja_to_jae", 0x368FFB0, 0x83),
    ("had_quorum_jne_to_je", 0x36900B8, 0x84),
    ("ring_voter_known_jne_to_je", 0x368FCCB, 0x84),
    ("tree_voter_known_je_to_jne", 0x368FC6B, 0x75),
    ("drain_hit_jne_to_je", 0x3676A5E, 0x74),
]


def run_controls(image):
    caught = []
    for name, va, byte in CONTROLS:
        assert image.blob[image.offset(va)] != byte, name
        try:
            run_scenarios(image, "tracker", patches={va: byte})
        except (AssertionError, x86_115.Halt):
            caught.append(name)
            continue
        raise SystemExit(f"control {name} not detected")
    return caught


def check_extents(image):
    for va in REAL:
        s, _ = image.exact_fde(va)
        assert s == va, f"{va:#x} is not an FDE start"
    for lo, hi in (INSERT, DRAIN, BODY):
        assert image.exact_fde(lo) == (lo, hi), hex(lo)


def coverage(image, extent):
    body_rows = [row.va for row in x86_115.decode_range(image, *extent)]
    return sum(1 for va in body_rows if va in SEEN), len(body_rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--no-controls", action="store_true")
    args = ap.parse_args()
    image = load_image(ROOT / "artifacts/node/115/hl-node", SHA256)
    check_extents(image)
    rows = run_all(image)
    text = "\n".join([HEADER] + ["\t".join(r) for r in rows]) + "\n"
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("vectors.tsv differs from the #115 emulation")
    missing = sorted(hex(va) for va in REAL if va not in SEEN)
    assert not missing, f"listed as run on target bytes but never entered: {missing}"
    cov = {name: coverage(image, ext) for name, ext in (("0x368fa30", INSERT), ("0x3676a30", DRAIN))}
    caught = [] if args.no_controls else run_controls(image)
    counts = {}
    for r in rows:
        counts[r[0]] = counts.get(r[0], 0) + 1
    cases = len({(r[0], r[1]) for r in rows})
    print(f"OK: {len(rows)} #115 steps in {cases} scenarios match the model {counts}; "
          f"{len(caught)}/{len(CONTROLS)} byte-patch controls detected; {len(REAL)} functions entered on target bytes; "
          + "; ".join(f"{k} instructions executed {a}/{b}" for k, (a, b) in cov.items()))


if __name__ == "__main__":
    main()
