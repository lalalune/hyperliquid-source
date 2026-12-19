#!/usr/bin/env python3
"""Run the node #115 staged-reward distribution body 0x422abf0 over B-tree state maps (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, with
tools/x86_115.py, the body 0x422abf0..0x422c320 with the L1Map large form (B-tree, header word 0 =
0x8000000000000000) in the maps the ring-only packet RE-008-i3928-reward-distribution-emulation left
out: the staged map +0x208 (drained by the dying iterator 0x3905690, on the distribution path and
on the no-history path), the profiles +0xd0 and delegations +0x110 (searched inline by the body),
the inner delegator maps (iterated by 0x37c3960, also inside the checked sum 0x434f290) and the
balances +0x228, including the ring-to-B-tree promotion of +0x228 inside its entry 0x3cd7640. The
harness, stubs and local decodes are the ring packet's (imported, pinned by its MANIFEST); 0x3c37ae0
is still recorded, not run. The binary is never executed.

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

from x86_115 import RDI, RDX, RSI, SHA256, Halt, load_image  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, HERE.parent / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# RE-008-i3928-reward-distribution-emulation: the 0x422abf0 harness (stubs, local decodes, REAL set),
# which itself imports RE-008-i3928-jailing-body-emulation (time codec, rings, bump allocator).
rd = _load("reward_distribution_emulation", "RE-008-i3928-reward-distribution-emulation/emulate.py")
jb = rd.jb

BODY = rd.BODY
VECTORS = HERE / "vectors.tsv"
HEADER = "case\tinputs\tstatus\trows\tpost\tshapes"
MIN = 1 << 63
U64 = (1 << 64) - 1
NOW = rd.NOW
D = rd.D
addr = rd.addr

# Callees the B-tree forms add to the ring packet's REAL set (each start checked against its FDE).
REAL = {
    0x3905690: "BTreeMap<[u8;20], u64> IntoIter::dying_next, +0x208 (leaf 0x140, internal 0x1a0)",
    0x37C3960: "BTreeMap<[u8;20], EpochMinStake> Iter::next, inner delegator maps",
    0x3DD3F30: "+0x228 B-tree -> Vec collect, demotion (0x3cd7704)",
    0x3904B80: "+0x228 B-tree dying-iterator drain (0x3cd7786, 0x3cd7906)",
    0x370DEA0: "+0x228 B-tree vacant insert (0x3f166d0 at 0x3f1674f)",
    0x34B4300: "+0x228 B-tree leaf insert with split (0x370dea0)",
    0x387CDD0: "+0x228 ring -> B-tree promotion (0x3cd7812)",
    0x3DB3D20: "promotion: ring rows -> Vec<(key, balance)> (0x387cdfc)",
    0x4371920: "promotion: insertion sort (memcmp via GOT 0x64dfb50); listed, not reached: 65+ rows take 0x37020e0",
    0x37020E0: "promotion: stable sort (slot 0x64e94a8)",
    0x3EA6160: "promotion: merge sort body (0x37020e0)",
    0x35837B0: "promotion: B-tree bulk build from the sorted rows",
}

# BTreeMap<[u8; 20], V> nodes (B = 6, 11 slots): parent +0, values +8 (stride |V|), keys after the
# values (stride 0x14), parent index u16, length u16, then edges (internal nodes only). Value sizes
# are the ring rows' value parts (ring stride - 0x18). The offsets each map's readers use are
# checked in check_static against the target instructions listed in DISPLACEMENTS.
VSIZE = {"staged": 0x08, "profiles": 0x58, "dels": 0x28, "inner": 0x18, "balances": 0x18}
OFFSET = {"staged": 0x208, "profiles": 0xD0, "dels": 0x110, "balances": 0x228}


def layout(vsize):
    keys = 8 + 11 * vsize
    length = keys + 11 * 0x14 + 2
    edges = (length + 2 + 7) & ~7
    return dict(keys=keys, pidx=length - 2, len=length, edges=edges, leaf=edges, internal=edges + 12 * 8)


# (instruction address, displacement that instruction must carry) per map.
DISPLACEMENTS = {
    "staged": ((0x39056D0, 0x13E), (0x39056F3, 0x148), (0x3905713, 0x140), (0x390576C, 0x140),
               (0x390578A, 0x1A0), (0x422AF19, 0x60), (0x422AF28, 0x70), (0x422AF33, 0x8)),
    "profiles": ((0x422AF9E, 0x3D0), (0x422AFA6, 0x4AE), (0x422AFAF, -0x50), (0x422AFF9, 0x58),
                 (0x422B044, 0x4B0)),
    "dels": ((0x422B2F6, 0x1C0), (0x422B2FE, 0x29E), (0x422B307, -0x20), (0x422B356, 0x28),
             (0x422B3A9, 0x2A0)),
    "inner": ((0x37C398B, 0x1EE), (0x37C39D0, 0x1F0), (0x37C3A6F, 0x1EC), (0x37C3A8B, 0x1F8),
              (0x37C3B29, 0x110), (0x37C3B33, 0x8)),
}
FDE_OF = {0x3905: 0x3905690, 0x422A: BODY[0], 0x422B: BODY[0], 0x37C3: 0x37C3960}

CONTROLS = (
    ("staged_tree_read_as_ring", 0x422AD12, 0x85, 0x84),        # jne 0x422adc5 -> je (tree tag test)
    ("staged_tree_value_offset", 0x422AF37, 0x08, 0x10),        # mov 0x8(%rax,%rcx,8) -> 0x10
    ("staged_internal_free_size", 0x3905791, 0x44, 0x45),       # cmove (leaf size 0x140) -> cmovne
    ("profile_tree_order_inverted", 0x422AFF5, 0x9F, 0x9C),     # setg -> setl in the key compare
    ("profile_tree_no_descent", 0x422B01F, 0x73, 0x72),         # jae (height left) -> jb
    ("dels_tree_order_inverted", 0x422B352, 0x9F, 0x9C),        # setg -> setl
    ("inner_tree_read_as_ring", 0x422B420, 0x75, 0x74),         # jne 0x422b450 -> je (inner tag test)
    ("inner_next_tag_inverted", 0x37C3975, 0x85, 0x84),         # 0x37c3960: jne (front is Some) -> je
    ("balance_promotion_at_65", 0x3CD77D3, 0x3F, 0x40),         # 0x3cd7640: cmpq $0x3f,len -> $0x40
)


# ---------------------------------------------------------------- trees

def max_rows(h):
    return 11 if h == 0 else 11 + 12 * max_rows(h - 1)


def min_rows(h):
    return 5 if h == 0 else 5 + 6 * min_rows(h - 1)


def min_height(n):
    h = 0
    while n > max_rows(h):
        h += 1
    return h


def split(rows, h):
    """A valid B-tree shape of height h over sorted rows: (entries, children or None)."""
    if h == 0:
        assert len(rows) <= 11, len(rows)
        return rows, None
    n = len(rows)
    k = next(k for k in range(2, 13) if n - (k - 1) <= k * max_rows(h - 1))
    sub = n - (k - 1)
    sizes = [sub // k + (i < sub % k) for i in range(k)]
    assert min(sizes) >= min_rows(h - 1), (n, h, sizes)
    children, seps, at = [], [], 0
    for i, s in enumerate(sizes):
        children.append(split(rows[at:at + s], h - 1))
        at += s
        if i < k - 1:
            seps.append(rows[at])
            at += 1
    return seps, children


def put_tree(h, rows, vsize, height=None, nodes=None):
    """L1Map large form (MIN, root, height, len) over sorted (key, value) rows. height None: no root
    when empty, else the smallest height; "t": the smallest height (an empty leaf when empty)."""
    mem = h.m.memory
    lay = layout(vsize)
    if not rows and height is None:
        return struct.pack("<QQQQ", MIN, 0, 0, 0)
    if height in (None, "t"):
        height = min_height(len(rows))

    def emit(shape):
        entries, children = shape
        size = lay["internal"] if children else lay["leaf"]
        at = h.alloc(size, 8)
        mem.put_bytes(at, bytes(size))
        if nodes is not None:
            nodes.append((at, size))
        for i, (k, v) in enumerate(entries):
            assert len(k) == 20 and len(v) == vsize
            mem.put_bytes(at + lay["keys"] + 0x14 * i, k)
            mem.put_bytes(at + 8 + vsize * i, v)
        mem.write(at + lay["len"], 2, len(entries))
        for i, child in enumerate(children or []):
            c = emit(child)
            mem.write(at + lay["edges"] + 8 * i, 8, c)
            mem.write(c, 8, at)
            mem.write(c + lay["pidx"], 2, i)
        return at

    return struct.pack("<QQQQ", MIN, emit(split(rows, height)), height, len(rows))


def read_map(mem, header, vsize):
    """(shape, [(key, value)]) of an L1Map at header: ring (cap, buf, head, len) or B-tree."""
    w0, w1, w2, w3 = struct.unpack("<QQQQ", mem.bytes_at(header, 32))
    stride = 0x18 + vsize
    if w0 != MIN:
        out = []
        for i in range(w3):
            r = mem.bytes_at(w1 + ((w2 + i) % w0) * stride, stride)
            out.append((r[:20], r[0x18:]))
        return "ring", out
    lay = layout(vsize)
    out = []

    def walk(node, depth, parent, index):
        assert mem.read(node, 8) == parent and (parent == 0 or mem.read(node + lay["pidx"], 2) == index)
        n = mem.read(node + lay["len"], 2)
        for i in range(n + 1):
            if depth:
                walk(mem.read(node + lay["edges"] + 8 * i, 8), depth - 1, node, i)
            if i < n:
                out.append((mem.bytes_at(node + lay["keys"] + 0x14 * i, 20),
                            mem.bytes_at(node + 8 + vsize * i, vsize)))

    if w1:
        walk(w1, w2, 0, 0)
    assert len(out) == w3, (len(out), w3)
    keys = [k for k, _ in out]
    assert keys == sorted(set(keys)), "B-tree keys out of order"
    return "btree%d" % w2, out


# ---------------------------------------------------------------- cases

def base(**kw):
    c = rd.base()
    c["shapes"] = {}
    c.update(kw)
    return c


def cases():
    out = []

    def case(name, **kw):
        out.append((name, base(**kw)))

    later = rd.after(NOW, 3600)
    many_staged = [(0x80 + i, 1_000 + 37 * i) for i in range(30)]
    many_prof = {0x80 + i: 100 * i for i in range(0, 30, 2)}
    many_dels = {0x80 + i: [D(0x80 + i, 10), D(0x20 + (i % 5), 3 * i + 1)] for i in range(0, 30, 3)}
    wide = [(0x60 + i, 1 + (i % 4), 1 + (i % 3), 200 if i % 2 else 100) for i in range(40)]

    # +0x208 staged map as a B-tree: drained by 0x3905690 in key order, every node freed.
    case("staged_tree_leaf", shapes={"staged": 0})
    case("staged_tree_root_none", staged=[], shapes={"staged": None})
    case("staged_tree_empty_leaf", staged=[], shapes={"staged": 0})
    case("staged_tree_height1", staged=many_staged, profiles={**many_prof, 0x31: 500},
         dels={**many_dels, 0x31: [D(0x71, 1)]}, shapes={"staged": 1})
    case("staged_tree_height1_forced", staged=[(0x31, 1_000_000), (0x41, 2_000_000)] +
         [(0x50 + i, 1 + i) for i in range(10)], shapes={"staged": 1})
    case("staged_tree_height2", staged=[(i, 1 + i) for i in range(1, 160)],
         profiles={7: 2_500, 100: 10_000}, dels={7: [D(0x71, 1), D(0x72, 3)], 100: [D(0x73, 5)]},
         reserve=5, shapes={"staged": 2})
    case("staged_tree_no_history", rounds=[], shapes={"staged": 0})
    case("staged_tree_no_history_height1", rounds=[], staged=many_staged, shapes={"staged": 1})
    case("staged_tree_no_history_root_none", rounds=[], staged=[], shapes={"staged": None})
    case("staged_tree_reserve_none", reserve=None, shapes={"staged": 0})
    case("staged_tree_reserve_none_height1", reserve=None, staged=many_staged, shapes={"staged": 1})
    case("staged_tree_disabled", enabled=0, shapes={"staged": 0})
    case("staged_tree_reserve_overflow", reserve=U64, staged=[(0x61, 5), (0x62, 6)], shapes={"staged": 0})

    # +0xd0 profiles as a B-tree (inline search 0x422af7e..0x422b04c).
    case("profiles_tree_leaf", shapes={"profiles": 0})
    case("profiles_tree_missing", staged=[(0x31, 1_000), (0x35, 77), (0x41, 2_000)], shapes={"profiles": 0})
    case("profiles_tree_root_none", profiles={}, shapes={"profiles": None})
    case("profiles_tree_height1", staged=many_staged, profiles={**many_prof, 0x81: 10_100, 0x83: 10_101},
         dels=many_dels, shapes={"profiles": 1})
    case("profiles_tree_height2", staged=[(0x31, 1_000_000), (0x41, 2_000_000), (0xC5, 900)],
         profiles={**{i: i for i in range(1, 160)}, 0x31: 500, 0x41: 1_000, 0xC5: 9_999},
         dels={0xC5: [D(0x75, 2)], **rd.base()["dels"]}, shapes={"profiles": 2})

    # +0x110 delegations as a B-tree (inline search 0x422b2d2..0x422b3b1).
    case("dels_tree_leaf", shapes={"dels": 0})
    case("dels_tree_missing", dels={0x41: [D(0x41, 1_000)]}, shapes={"dels": 0})
    case("dels_tree_root_none", dels={}, shapes={"dels": None})
    case("dels_tree_height1", staged=many_staged, profiles=many_prof,
         dels={**{0x80 + i: [D(0x22, 1 + i)] for i in range(30)}}, shapes={"dels": 1})

    # Inner delegator maps as B-trees (0x37c3960 in 0x434f290 and in the payout loop 0x422b6f5).
    case("inner_tree_leaf", shapes={"inner": 0})
    case("inner_tree_root_none", dels={0x31: [], 0x41: [D(0x41, 1)]}, shapes={"inner": None})
    case("inner_tree_empty_leaf", dels={0x31: [], 0x41: [D(0x41, 1)]}, shapes={"inner": 0})
    case("inner_tree_height1", staged=[(0x31, 10 ** 12)], profiles={0x31: 123},
         dels={0x31: wide}, shapes={"inner": 1})
    case("inner_tree_height2", staged=[(0x31, 10 ** 15 + 3)], profiles={0x31: 0},
         dels={0x31: [(i, 1 + i % 7, i % 5, 200 if i % 3 else 7) for i in range(1, 160)]},
         balances=[(i, 1, later) for i in range(1, 160, 9)], shapes={"inner": 2})
    case("inner_tree_epoch_min", dels={0x31: [D(0x31, 600, 100, 200), D(0x71, 400, 50, 100)],
                                       0x41: [D(0x41, 1_000)]}, shapes={"inner": 0})
    case("inner_tree_zero_stakes", dels={0x31: [D(0x31, 0), D(0x71, 0)], 0x41: [D(0x41, 1)]},
         shapes={"inner": 0})
    case("inner_tree_sum_overflow", dels={0x31: [D(0x31, U64), D(0x71, 1)], 0x41: [D(0x41, 1)]},
         shapes={"inner": 0})
    case("inner_tree_pool_rounds_up", staged=[(0x31, (1 << 53) + 3)], profiles={0x31: 0},
         dels={0x31: [D(0x71, 5)]}, shapes={"inner": 0, "staged": 0})
    case("inner_tree_lockups", balances=[(0x71, 10, later), (0x72, 3, NOW)], shapes={"inner": None})

    # +0x228 balances as a B-tree (no demotion here: 0x422abf0 enters 0x3cd7640 with the tree as is)
    # and the ring -> B-tree promotion of a ring with more than 63 rows on a vacant key.
    filler = [(0xA0 + i, 1_000 + i, None) for i in range(40)]
    case("balances_tree_large", balances=filler + [(0x71, 5, later), (0x31, 9, None)], shapes={"balances": 1})
    case("balances_tree_small", balances=[(0x71, 5, later), (0x31, 9, None)], shapes={"balances": 0})
    case("balances_tree_root_none", shapes={"balances": None})
    fill64 = [(0xA0 + i, 1_000 + i, None) for i in range(64)]
    known = [(0x41, 2, None), (0x71, 3, later), (0x72, 4, None)]
    case("balances_ring_63_new_key", balances=fill64[:60] + known)        # 0x31 makes 64 rows: still a ring
    case("balances_ring_64_new_key", balances=fill64[:61] + known)        # 0x31 is the 65th: promoted first
    case("balances_ring_64_two_new_keys", balances=fill64)
    case("balances_ring_64_existing_keys", balances=fill64[:60] + [(0x31, 1, None), (0x41, 2, None),
                                                                     (0x71, 3, later), (0x72, 4, None)])
    case("balances_ring_64_lockups", balances=fill64[:62] + [(0x31, 1, None), (0x41, 2, None)],
         dels={0x31: [D(0x31, 600), D(0x71, 400)], 0x41: [D(0x41, 1_000), D(0x72, 3_000)]})

    # Everything a B-tree at once, and mixed heights.
    every = {"staged": "t", "profiles": "t", "dels": "t", "inner": "t", "balances": "t"}
    case("all_trees", staged=many_staged + [(0x31, 1_000_000)], profiles={**many_prof, 0x31: 500},
         dels={**many_dels, 0x31: wide}, balances=filler + [(0x61, 1, later), (0x62, 2, later)], shapes=every)
    case("all_trees_no_history", rounds=[], staged=many_staged, shapes=every,
         balances=filler, profiles=many_prof, dels=many_dels)
    case("all_trees_leaves", shapes={"staged": 0, "profiles": 0, "dels": 0, "inner": 0, "balances": 0},
         balances=[(0x71, 10, later), (0x31, 4, NOW)])
    return out


# ---------------------------------------------------------------- harness

class Harness(rd.Harness):
    """The ring packet's 0x422abf0 harness with frees recorded and B-tree callees executed."""

    def __init__(self, image, patches):
        super().__init__(image, patches)
        self.m.real = frozenset(set(rd.REAL) | set(REAL))
        self.m.step_limit = 20_000_000
        self.frees = []
        self.m.slots[0x635DE30] = self.dealloc

    def dealloc(self, m):
        self.frees.append((m.regs[RDI], m.regs[RSI]))


def shaped(h, c, name, rows, ring_kw):
    """rows: sorted (key, value) pairs; ring or B-tree per c['shapes']."""
    shapes = c["shapes"]
    if name not in shapes:
        return h.ring([k + bytes(4) + v for k, v in rows], 0x18 + VSIZE[name], **ring_kw)
    nodes = []
    head = put_tree(h, rows, VSIZE[name], shapes[name], nodes)
    h.tree_nodes.setdefault(name, []).extend(nodes)
    return head


def build(h, c):
    mem = h.m.memory
    h.tree_nodes = {}
    st = h.alloc(0x400)
    mem.put_bytes(st, bytes(0x400))
    mem.put_bytes(st + 0x48, h.ring([struct.pack("<Q", r) for r in c["rounds"]], 0x50))
    mem.put_bytes(st + 0x68, struct.pack("<Q", c["anchor"]))
    mem.put_bytes(st + 0x80, struct.pack("<Q", c["clock"]))
    if c["reserve"] is not None:
        mem.put_bytes(st + 0x88, struct.pack("<QQ", 1, c["reserve"]))
    prof = sorted(c["profiles"].items())
    empty = struct.pack("<QQQ", 0, 1, 0)
    mem.put_bytes(st + 0xD0, shaped(h, c, "profiles", [
        (addr(v), empty + empty + struct.pack("<Q", comm) + bytes(4) + addr(0xEE) + bytes(8)) for v, comm in prof],
        dict(head=1 if len(prof) > 1 else 0)))
    drows = []
    for v, ds in sorted(c["dels"].items()):
        ds = sorted(ds)
        inner = shaped(h, c, "inner", [(addr(u), struct.pack("<QQQ", cur, mn, last)) for u, cur, mn, last in ds],
                       dict(head=1 if len(ds) > 1 else 0))
        drows.append((addr(v), inner + struct.pack("<Q", 0)))
    mem.put_bytes(st + 0x110, shaped(h, c, "dels", drows, {}))
    staged = sorted(c["staged"])
    mem.put_bytes(st + 0x208, shaped(h, c, "staged", [(addr(v), struct.pack("<Q", a)) for v, a in staged],
                                     dict(head=2 if len(staged) > 1 else 0)))
    mem.put_bytes(st + 0x228, shaped(h, c, "balances", [(addr(u), struct.pack("<Q", a) + rd.time12(t) + bytes(4))
                                                        for u, a, t in sorted(c["balances"])],
                                     dict(spare=c["spare"])))
    now = h.alloc(16)
    mem.put_bytes(now, jb.time_bytes(c["now"]))
    chain = h.alloc(8)
    mem.put_bytes(chain, bytes([rd.CHAIN]))
    args = h.alloc(32)
    mem.put_bytes(args, struct.pack("<QQQQ", st, now, chain, rd.ARG3))
    ctx = h.alloc(0x28)
    mem.put_bytes(ctx, struct.pack("<QQQQQ", 1, 0, 0, 0, c["enabled"]))
    out = h.alloc(32)
    mem.put_bytes(out, b"\xcc" * 32)
    return st, out, {RDI: out, RSI: ctx, RDX: args}


def post(h, st):
    """The ring packet's post columns (same format), read from either form; then the shapes."""
    mem = h.m.memory
    shape208, srows = read_map(mem, st + 0x208, 8)
    staged = ["%02x:%d" % (k[0], struct.unpack_from("<Q", v)[0]) for k, v in srows]
    shape228, brows = read_map(mem, st + 0x228, 0x18)
    bal = []
    for k, v in brows:
        assert k == addr(k[0]) and v[0x14:] == bytes(4), (k.hex(), v.hex())
        date = struct.unpack_from("<I", v, 8)[0]
        t = jb.read_time(v[8:20]) if date else None
        bal.append("%02x:%d:%s" % (k[0], struct.unpack_from("<Q", v)[0], rd.tfmt(t)))
    tag, reserve = struct.unpack("<QQ", mem.bytes_at(st + 0x88, 16))
    text = ";".join([
        "staged=" + ("+".join(staged) or "-"),
        "reserve=" + ("%d" % reserve if tag & 0xFFFFFFFF == 1 else "none" if tag & 0xFF == 0 else "tag%#x" % tag),
        "balances=" + ("+".join(bal) or "-"),
        "notes=" + ("+".join(h.notes) or "-"),
        "errors=" + ("+".join(h.errors) or "-"),
        "observed=" + ("+".join("%r" % x for x in h.observed) or "-"),
    ])
    freed = set(h.frees)
    nodes208 = h.tree_nodes.get("staged", [])
    shapes = ["208=" + shape208, "228=" + shape228]
    if "staged" in h.tree_nodes or shape208 != "ring":
        shapes.append("freed208=%d/%d" % (sum(1 for n in nodes208 if n in freed), len(nodes208)))
    # Nodes of every other input tree must survive the call (only +0x208 is consumed).
    for name in ("profiles", "dels", "inner"):
        lost = sum(1 for n in h.tree_nodes.get(name, []) if n[0] in {f[0] for f in freed})
        if lost:
            shapes.append("freed_%s=%d" % (name, lost))
    return text, ";".join(shapes)


def fmt_shapes(c):
    return ",".join("%s:%s" % (k, "none" if v is None else v) for k, v in sorted(c["shapes"].items())) or "-"


def run_case(image, c, patches=None):
    h = Harness(image, patches)
    st, out, regs = build(h, c)
    if h.m.run(BODY[0], regs) != out:
        raise Halt("return value is not the output pointer")
    word = h.m.memory.read(out, 8)
    if word >= MIN:
        status, rows = "%#x" % word, "-"
        assert not h.delegated
    else:
        assert struct.unpack("<QQQQ", h.m.memory.bytes_at(out, 32)) == rd.OUT_MARK
        assert len(h.delegated) == 1
        d = h.delegated[0]
        assert d["state"] == st and d["chain"] == rd.CHAIN and d["rcx"] == rd.ARG3, d
        status, rows = "delegated", "+".join(d["rows"]) or "-"
    text, shapes = post(h, st)
    return status, rows, text, shapes


def derive(image, patches=None):
    lines = [HEADER]
    for name, c in cases():
        try:
            status, rows, text, shapes = run_case(image, c, patches)
        except (Halt, AssertionError) as error:
            if not patches:
                raise
            status, rows, text, shapes = "halt", "-", str(error).replace("\t", " "), "-"
        lines.append("\t".join([name, rd.fmt_inputs(c) + ";shapes=" + fmt_shapes(c), status, rows, text, shapes]))
    return "\n".join(lines) + "\n"


def check_static(image):
    if image.exact_fde(BODY[0]) != BODY:
        raise SystemExit("FAIL: distribution FDE is not %#x..%#x" % BODY)
    for start in REAL:
        image.exact_fde(start)
    decoded = {}
    for start in (BODY[0], 0x3905690, 0x37C3960, 0x3CD7640):
        s, e = image.exact_fde(start)
        decoded.update({r.va: r for r in rd.decode_body(image, s, e)})
    for name, rows in DISPLACEMENTS.items():
        lay = layout(VSIZE[name])
        for va, disp in rows:
            values = []
            for o in (decoded[va].a, decoded[va].b):
                if isinstance(o, tuple) and o and o[0] in ("m", "i"):
                    v = o[4] if o[0] == "m" else o[1]
                    values.append(v - (1 << 64) if v >= 1 << 63 else v)
            if disp not in values:
                raise SystemExit("FAIL: %#x does not carry %#x (%s)" % (va, disp, name))
        if not {lay["len"], lay["keys"], lay["edges"]} <= {d for _, d in rows}:
            raise SystemExit("FAIL: %s layout not tied to its instructions" % name)
    for name, va, old, _ in CONTROLS:
        if image.blob[image.offset(va)] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    return sum(1 for va in decoded if BODY[0] <= va < BODY[1])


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
    count = check_static(image)
    # The ring packet's own cases first: which body instructions only the B-tree forms reach.
    rd.derive(image)
    ring_seen = {va for va in rd.SEEN if BODY[0] <= va < BODY[1]}
    rd.SEEN.clear()
    text = derive(image)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    body = [line.split("\t") for line in text.splitlines()[1:]]
    seen = {va for va in rd.SEEN if BODY[0] <= va < BODY[1]}
    statuses = {}
    for row in body:
        statuses[row[2]] = statuses.get(row[2], 0) + 1
    nrows = sum(len(r[3].split("+")) for r in body if r[3] != "-")
    entered = sorted(s for s in REAL if any(s <= va < image.exact_fde(s)[1] for va in rd.SEEN))
    print("target %s" % SHA256)
    print("cases %d; statuses %s; reward rows %d" % (
        len(body), ", ".join("%s x%d" % kv for kv in sorted(statuses.items())), nrows))
    print("body instructions executed %d of %d (ring packet cases: %d; reached only here: %d; union %d)" % (
        len(seen), count, len(ring_seen), len(seen - ring_seen), len(seen | ring_seen)))
    print("B-tree callees entered %d of %d: %s" % (len(entered), len(REAL), " ".join("%#x" % s for s in entered)))
    for name, va, old, new in CONTROLS:
        changed = sum(1 for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()) if a != b)
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
        print("control %-30s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
