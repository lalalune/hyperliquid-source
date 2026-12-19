#!/usr/bin/env python3
"""Run the node #115 reward-delegation chain 0x3c37ae0 -> 0x3c34fd0 over B-tree state maps (issue #3928).

Reads artifacts/node/115/hl-node (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301) and interprets, with
tools/x86_115.py, the loop 0x3c37ae0 and the delegation 0x3c34fd0 (directly, and end to end from
the distribution body 0x422abf0) with the L1Map large form (B-tree, header word 0 =
0x8000000000000000) in the maps RE-008-i3928-reward-delegation-emulation kept as rings: active
stakes +0x10, profiles +0xd0, user delegations +0xf0 and their inner maps, validator delegators
+0x110 and their inner record maps, pending withdrawals +0x268 and runtime rows +0x288. The harness,
stubs, cases and output format are that packet's (imported, pinned by its MANIFEST); only the
container form of those maps changes. The binary is never executed.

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


# RE-008-i3928-reward-delegation-emulation: harness, cases and output format (it imports the
# distribution and jailing-body packets). RE-008-i3928-reward-distribution-btree-emulation: the
# B-tree node builder and reader (layout per value size).
dl = _load("reward_delegation_emulation", "RE-008-i3928-reward-delegation-emulation/emulate.py")
bt = _load("reward_distribution_btree_emulation", "RE-008-i3928-reward-distribution-btree-emulation/emulate.py")
rd, jb = dl.rd, dl.jb

VECTORS = HERE / "vectors.tsv"
HEADER = dl.HEADER + "\tshapes"
MIN = 1 << 63
addr = dl.addr

# Per map: value size and alignment. Value alignment 8: values first (+8), keys after them; the
# runtime rows +0x288 carry a 4-aligned 0x1c-byte value (ring rows: key, then value at +0x14), so
# their B-tree nodes put the keys first (+8) and the values at +0xe4 (0x3c354d9..0x3c3556e).
VSIZE = {"active": 0x10, "profiles": 0x58, "runtime": 0x1C, "pending": 0x10,
         "dlg": 0x20, "dlg_inner": 0x18, "vals": 0x28, "vals_inner": 0x18}
ALIGN4 = {"runtime"}
# Nodes that start with the values, the parent pointer after them and then the keys: +0xf0 (0x20-byte
# value, the inner map header: parent +0x160, keys +0x168; collector 0x3dbd700 at 0x3dbd83e and
# 0x3dbd85a), +0x10 and +0x268 (0x10-byte values: parent +0xb0, keys +0xb8; value pointer
# node - 0x10 + 0x10 per key at 0x4225a8b/0x4225ad1 and 0x3c356fd/0x3c35740).
VALS_FIRST = {"dlg", "active", "pending"}
OFFSET = {"active": 0x10, "profiles": 0xD0, "dlg": 0xF0, "vals": 0x110, "pending": 0x268, "runtime": 0x288}


def layout(name):
    v = VSIZE[name]
    if name in ALIGN4:
        parent, keys, vals = 0, 8, 8 + 11 * 0x14
        end = vals + 11 * v
    elif name in VALS_FIRST:
        vals, parent, keys = 0, 11 * v, 11 * v + 8
        end = keys + 11 * 0x14
    else:
        parent, vals, keys = 0, 8, 8 + 11 * v
        end = keys + 11 * 0x14
    length = end + 2
    edges = (length + 2 + 7) & ~7
    return dict(parent=parent, keys=keys, vals=vals, pidx=end, len=length, edges=edges, leaf=edges,
                internal=edges + 12 * 8)


def put_tree(h, name, rows, height="t"):
    mem = h.m.memory
    lay, v = layout(name), VSIZE[name]
    height = bt.min_height(len(rows)) if height == "t" else height
    nodes = h.tree_nodes.setdefault(name, [])

    def emit(shape):
        entries, children = shape
        size = lay["internal"] if children else lay["leaf"]
        at = h.alloc(size, 8)
        mem.put_bytes(at, bytes(size))
        nodes.append((at, size))
        for i, (k, val) in enumerate(entries):
            assert len(k) == 20 and len(val) == v
            mem.put_bytes(at + lay["keys"] + 0x14 * i, k)
            mem.put_bytes(at + lay["vals"] + v * i, val)
        mem.write(at + lay["len"], 2, len(entries))
        for i, child in enumerate(children or []):
            c = emit(child)
            mem.write(at + lay["edges"] + 8 * i, 8, c)
            mem.write(c + lay["parent"], 8, at)
            mem.write(c + lay["pidx"], 2, i)
        return at

    return struct.pack("<QQQQ", MIN, emit(bt.split(rows, height)), height, len(rows))


def read_map(mem, header, name):
    """(shape, [(key, value)]) of an L1Map in either form."""
    v = VSIZE[name]
    pad = 0 if name in ALIGN4 else 4
    w0, w1, w2, w3 = struct.unpack("<QQQQ", mem.bytes_at(header, 32))
    if w0 != MIN:
        stride = 0x14 + pad + v
        rows = [mem.bytes_at(w1 + ((w2 + i) % w0) * stride, stride) for i in range(w3)]
        return "ring", [(r[:20], r[20 + pad:]) for r in rows]
    lay = layout(name)
    out = []

    def walk(node, depth, parent, index):
        assert mem.read(node + lay["parent"], 8) == parent and (parent == 0 or mem.read(node + lay["pidx"], 2) == index)
        n = mem.read(node + lay["len"], 2)
        for i in range(n + 1):
            if depth:
                walk(mem.read(node + lay["edges"] + 8 * i, 8), depth - 1, node, i)
            if i < n:
                out.append((mem.bytes_at(node + lay["keys"] + 0x14 * i, 20), mem.bytes_at(node + lay["vals"] + v * i, v)))

    if w1:
        walk(w1, w2, 0, 0)
    assert len(out) == w3, (len(out), w3)
    keys = [k for k, _ in out]
    assert keys == sorted(set(keys)), "B-tree keys out of order"
    return "btree%d" % w2, out


REAL = {a: 'discovered' for a in (0x3dbd700, 0x3904f30, 0x393e450, 0x39362c0, 0x3dba1f0, 0x3907060, 0x39392a0,
                                  0x3935a50, 0x3dbcc20, 0x37c3960, 0x370aa20, 0x34fc380, 0x3db4610, 0x370a030,
                                  0x34c2240, 0x3711670, 0x34ce260, 0x3708bb0, 0x4560cc0, 0x43bbb80)}

CONTROLS = (
    ("vals_demotion_never", 0x3CCE710, 0x20, 0x00),        # 0x3cce6e0 (+0x110 entry): cmp $0x20,len -> $0
    ("dlg_demotion_never", 0x3CD4250, 0x20, 0x00),         # 0x3cd4220 (+0xf0 entry)
    ("dlg_inner_demotion_never", 0x3CC7C70, 0x20, 0x00),   # 0x3cc7c40 (inner delegation entry)
    ("vals_inner_demotion_never", 0x3CCD240, 0x20, 0x00),  # 0x3ccd210 (inner record entry)
    ("pending_value_offset", 0x3C35700, 0xF0, 0xF8),       # leaq -0x10(%rax),%r14 -> -0x8
    ("runtime_value_offset", 0x3C354EC, 0xC8, 0xCC),       # leaq 0xc8(%rax),%r15 -> 0xcc
    ("active_value_offset", 0x4225A8E, 0xF0, 0xF8),        # 0x4225a30: leaq -0x10(%rax),%rbp -> -0x8
    ("active_order_inverted", 0x3C350CD, 0x9F, 0x9C),      # setg -> setl in the +0x10 tree search
)


# ---------------------------------------------------------------- state

def shaped(h, c, name, rows, **ring_kw):
    spec = c.get("shapes", {}).get(name, "ring")
    if spec == "ring":
        pad = bytes(0 if name in ALIGN4 else 4)
        return h.ring([k + pad + v for k, v in rows], 0x14 + len(pad) + VSIZE[name], **ring_kw)
    return put_tree(h, name, rows, spec)


def build_state(h, c, st):
    """dl.build_state with each listed map built as a ring or a B-tree per c['shapes']."""
    mem = h.m.memory
    h.tree_nodes = {}
    mem.put_bytes(st + 0x48, h.ring([struct.pack("<Q", r) for r in c["rounds"]], 0x50))
    mem.put_bytes(st + 0x68, struct.pack("<Q", c["anchor"]))
    mem.put_bytes(st + 0x80, struct.pack("<Q", c["clock"]))
    sp = c["spare"]
    mem.put_bytes(st + 0x10, shaped(h, c, "active", [(addr(v), struct.pack("<QQ", mn, cur))
                                                      for v, (mn, cur) in sorted(c["active"].items())], spare=sp))
    empty = struct.pack("<QQQ", 0, 1, 0)
    comm = c.get("commission", {})
    mem.put_bytes(st + 0xD0, shaped(h, c, "profiles", [
        (addr(v), empty + empty + struct.pack("<Q", comm.get(v, 0)) + bytes(4) + addr(0xEE) + bytes([flag]) + bytes(7))
        for v, flag in sorted(c["profiles"].items())], spare=sp))
    mem.put_bytes(st + 0x288, shaped(h, c, "runtime", [(addr(v), bytes(24) + bytes([flag]) + bytes(3))
                                                        for v, flag in sorted(c["runtime"].items())], spare=sp))
    lock = c.get("lockups", {})
    if c.get("bal_tree"):
        mem.put_bytes(st + 0x228, dl.balance_tree(h, [(addr(u), struct.pack("<Q", a) + dl.time12(lock.get(u)) + bytes(4))
                                                      for u, a in sorted(c["balances"].items())]))
    else:
        mem.put_bytes(st + 0x228, h.ring([addr(u) + bytes(4) + struct.pack("<Q", a) + dl.time12(lock.get(u))
                                          for u, a in sorted(c["balances"].items())], 0x30, spare=sp))
    mem.put_bytes(st + 0x268, shaped(h, c, "pending", [(addr(u), struct.pack("<QQ", a, 0))
                                                        for u, a in sorted(c["pending"].items())], spare=sp))
    urows = []
    for u, ds in sorted(c["dlg"].items()):
        inner = shaped(h, c, "dlg_inner", [(addr(v), struct.pack("<Q", a) + dl.time12(t) + bytes(4))
                                           for v, (a, t) in sorted(ds.items())], spare=sp)
        urows.append((addr(u), inner))
    mem.put_bytes(st + 0xF0, shaped(h, c, "dlg", urows, spare=sp))
    vrows = []
    for v, (total, recs) in sorted(c["vals"].items()):
        inner = shaped(h, c, "vals_inner", [(addr(u), struct.pack("<QQQ", *r)) for u, r in sorted(recs.items())],
                       spare=sp)
        vrows.append((addr(v), inner + struct.pack("<Q", total)))
    mem.put_bytes(st + 0x110, shaped(h, c, "vals", vrows, spare=sp))
    if c.get("reserve") is not None:
        mem.put_bytes(st + 0x88, struct.pack("<QQ", 1, c["reserve"]))
    staged = sorted(c.get("staged", {}).items())
    mem.put_bytes(st + 0x208, h.ring([addr(v) + bytes(4) + struct.pack("<Q", a) for v, a in staged], 0x20))


def read(h, header, name):
    shape, rows = read_map(h.m.memory, header, name)
    h.shapes_after.append("%s=%s" % (name, shape))
    for k, _ in rows:
        assert k == addr(k[0]), k.hex()
    return rows


def post_state(h, st):
    """dl.post_state's text, read from either container form; the shapes go to h.shapes_after."""
    mem = h.m.memory
    h.shapes_after = []
    active = ["%02x:%d:%d" % ((k[0],) + struct.unpack_from("<QQ", v)) for k, v in read(h, st + 0x10, "active")]
    for name in ("profiles", "runtime", "pending"):
        read(h, st + OFFSET[name], name)
    bal = []
    shape, rows = dl.read_balances(h, st + 0x228)
    for k, v in rows:
        assert k == addr(k[0]), k.hex()
        date = struct.unpack_from("<I", v, 8)[0]
        bal.append("%02x:%d:%s" % (k[0], struct.unpack_from("<Q", v)[0],
                                   rd.tfmt(jb.read_time(v[8:20]) if date else None)))
    h.shape228 = shape
    dlg = []
    inner_shapes = set()
    for k, v in read(h, st + 0xF0, "dlg"):
        mem.put_bytes(h.scratch, v)
        shape, rows = read_map(mem, h.scratch, "dlg_inner")
        inner_shapes.add(shape)
        dlg.append("%02x>%s" % (k[0], ",".join(
            "%02x:%d:%s" % (q[0], struct.unpack_from("<Q", w)[0], rd.tfmt(jb.read_time(w[8:20]))) for q, w in rows)
            or "~"))
    h.shapes_after.append("dlg_inner=" + ("/".join(sorted(inner_shapes)) or "-"))
    vl = []
    inner_shapes = set()
    for k, v in read(h, st + 0x110, "vals"):
        mem.put_bytes(h.scratch, v[:0x20])
        shape, rows = read_map(mem, h.scratch, "vals_inner")
        inner_shapes.add(shape)
        vl.append("%02x>%d>%s" % (k[0], struct.unpack_from("<Q", v, 0x20)[0], ",".join(
            "%02x:%d:%d:%d" % ((q[0],) + struct.unpack_from("<QQQ", w)) for q, w in rows) or "~"))
    h.shapes_after.append("vals_inner=" + ("/".join(sorted(inner_shapes)) or "-"))
    return ";".join([
        "active=" + ("+".join(active) or "-"),
        "balances=" + ("+".join(bal) or "-"),
        "dlg=" + ("+".join(dlg) or "-"),
        "vals=" + ("+".join(vl) or "-"),
        "notes=" + ("+".join(h.notes) or "-"),
    ])


class Harness(dl.Harness):
    def __init__(self, image, patches):
        super().__init__(image, patches)
        self.m.real = frozenset(set(self.m.real) | set(REAL))
        self.scratch = self.alloc(0x40)
        self.m.memory.put_bytes(self.scratch, bytes(0x40))
        self.frees_at = []
        self.m.slots[0x635DE30] = self.dealloc2

    def dealloc2(self, m):
        self.frees.append((m.regs[RSI], m.regs[RDX]))
        self.frees_at.append((m.regs[RDI], m.regs[RSI]))


# dl.run_case builds through these module globals.
dl.build_state = build_state
dl.post_state = post_state
dl.Harness = Harness


# ---------------------------------------------------------------- cases

TREE_ALL = {k: "t" for k in VSIZE}


def cases():
    base = dict(dl.cases())
    out = []
    old = dl.jb_time(dl.NOW, -86_400)

    def variant(name, src, shapes, **kw):
        c = dict(base[src])
        c.update(kw)
        c["shapes"] = shapes
        out.append((name, c))

    # Small trees: the entries of +0xf0/+0x110 and their inner maps may demote (< 32 rows).
    for src in ("basic", "new_user_row", "new_validator_row", "record_previous_epoch", "existing_lock_kept",
                "delegation_saturates", "unknown_validator", "runtime_missing", "runtime_disabled",
                "profile_disabled_bypassed", "pending_blocks", "insufficient_balance", "active_overflow",
                "key_sum_overflows", "zero_amount", "validator_self_reward", "sixty_five_keys_btree",
                "e2e_basic", "e2e_two_validators", "e2e_new_delegation_rows", "e2e_record_previous_epoch",
                "e2e_lockup_bonus", "e2e_inactive_validator", "e2e_runtime_disabled", "e2e_pending_blocks"):
        variant("tree_" + src, src, TREE_ALL)

    # Large trees (>= 32 rows each) so no demotion applies: filler rows that the rows never touch.
    def large(c):
        c = dict(c)
        c["active"] = {**{0xA0 + i: (1, 1) for i in range(34)}, **c["active"]}
        c["profiles"] = {**{0xA0 + i: 0 for i in range(34)}, **c["profiles"]}
        c["runtime"] = {**{0xA0 + i: 0 for i in range(34)}, **c["runtime"]}
        c["pending"] = {**{0xC0 + i: 1 for i in range(34)}, **c["pending"]}
        c["dlg"] = {**{0xC0 + i: {0xA0 + (i % 5): (1, old)} for i in range(34)},
                    **{u: {**{0xA0 + j: (1, old) for j in range(33)}, **ds} for u, ds in c["dlg"].items()}}
        vals = {0xA0 + i: (0, {}) for i in range(34)}
        for v, (total, recs) in c["vals"].items():
            vals[v] = (total, {**{0xC0 + j: (0, 0, 0) for j in range(33)}, **recs})
        c["vals"] = vals
        return c

    for src in ("basic", "new_user_row", "new_validator_row", "record_previous_epoch", "existing_lock_kept",
                "unknown_validator", "runtime_disabled", "pending_blocks",
                "e2e_basic", "e2e_two_validators", "e2e_new_delegation_rows", "e2e_lockup_bonus"):
        c = large(base[src])
        c["shapes"] = TREE_ALL
        out.append(("large_tree_" + src, c))
        c = large(base[src])
        c["shapes"] = {}
        out.append(("large_ring_" + src, c))
    return out


def fmt_shapes(c):
    return ",".join("%s:%s" % kv for kv in sorted(c.get("shapes", {}).items())) or "-"


def derive(image, patches=None):
    lines = [HEADER]
    for name, c in cases():
        try:
            result, rows, tags, after_ = dl.run_case(image, c, patches)
            shapes = ";".join(dl_last_shapes())
        except (Halt, AssertionError) as error:
            if not patches:
                raise
            result, rows, tags, after_, shapes = "halt", "-", "-", str(error).replace("\t", " "), "-"
        entry = "0x422abf0" if c.get("e2e") else "0x3c37ae0"
        lines.append("\t".join([name, entry, dl.fmt_inputs(c) + ";shapes=" + fmt_shapes(c), result, rows, tags,
                                after_, shapes]))
    return "\n".join(lines) + "\n"


_LAST = []


def dl_last_shapes():
    return _LAST[-1].shapes_after


_orig_init = Harness.__init__


def _tracking_init(self, image, patches):
    _orig_init(self, image, patches)
    _LAST.append(self)
    del _LAST[:-1]


Harness.__init__ = _tracking_init


def check_static(image):
    for start in REAL:
        image.exact_fde(start)
    rel = image.relative()
    for slot, target in ((0x64EACD0, 0x4560CC0), (0x64E6500, 0x43BBB80)):
        if rel.get(slot) != target:
            raise SystemExit("FAIL: slot %#x is not RELATIVE to %#x" % (slot, target))
    for name, va, old, _ in CONTROLS:
        if image.blob[image.offset(va)] != old:
            raise SystemExit("FAIL: control %s byte at %#x is not %#x" % (name, va, old))
    # Node offsets each layout relies on, as encoded in the target (displacement/immediate bytes).
    for va, data in ((0x3DBD83E, "0f10848868010000"), (0x3DBD85A, "488b0c10"),
                     (0x4225A78, "488db0b8000000"), (0x4225A7F, "0fb78896010000"), (0x4225A8B, "488d68f0"),
                     (0x3C356EA, "488db0b8000000"), (0x3C356FD, "4c8d70f0"),
                     (0x3C354D9, "488d7008"), (0x3C354DD, "0fb7881a020000"), (0x3C354E9, "4c8db8c8000000"),
                     (0x3C3556E, "4a8b84f020020000")):
        at = image.offset(va)
        if image.blob[at:at + len(data) // 2].hex() != data:
            raise SystemExit("FAIL: bytes at %#x are not %s" % (va, data))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--only")
    args = ap.parse_args()
    image = load_image()
    if args.only:
        for name, c in cases():
            if name == args.only:
                print("\n".join(dl.run_case(image, c)))
                print(";".join(dl_last_shapes()))
        return
    check_static(image)
    text = derive(image)
    if args.write:
        VECTORS.write_text(text)
    elif VECTORS.read_text() != text:
        raise SystemExit("FAIL: vectors.tsv differs from the derived table")
    body = [line.split("\t") for line in text.splitlines()[1:]]
    entries, tags = {}, {}
    for row in body:
        entries[row[1]] = entries.get(row[1], 0) + 1
        for t in row[5].split("+"):
            if t != "-":
                tags[t] = tags.get(t, 0) + 1
    # Each large_tree_* row must equal its large_ring_* twin outside the shapes column.
    twins = {r[0]: r for r in body}
    for r in body:
        if r[0].startswith("large_tree_"):
            ring = twins["large_ring_" + r[0][len("large_tree_"):]]
            if r[3:7] != ring[3:7]:
                raise SystemExit("FAIL: %s differs from its ring twin" % r[0])
    entered = sorted(s for s in REAL if any(s <= va < image.exact_fde(s)[1] for va in rd.SEEN))
    print("target %s" % SHA256)
    print("cases %d (%s); delegation calls %d (%s)" % (
        len(body), ", ".join("%s x%d" % kv for kv in sorted(entries.items())), sum(tags.values()),
        ", ".join("%s x%d" % kv for kv in sorted(tags.items()))))
    print("large_tree rows equal to their large_ring twins: %d" % sum(1 for r in body if r[0].startswith("large_tree_")))
    print("B-tree callees entered %d of %d" % (len(entered), len(REAL)))
    for name, va, old, new in CONTROLS:
        changed = sum(1 for a, b in zip(text.splitlines(), derive(image, {va: new}).splitlines()) if a != b)
        if not changed:
            raise SystemExit("FAIL: control %s left the table unchanged" % name)
        print("control %-28s %#x %#04x -> %#04x: %d rows changed" % (name, va, old, new, changed))
    print("controls detected %d/%d" % (len(CONTROLS), len(CONTROLS)))
    print("vectors.tsv %s" % ("written" if args.write else "matches"))


if __name__ == "__main__":
    main()
