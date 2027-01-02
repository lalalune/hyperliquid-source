#!/usr/bin/env python3
"""RE-004 #3908: replay node #115 0x2d2d020, the side-two quantity removal, from its entry.

Reads the pinned ELF as data and interprets its instructions with tools/x86_115.py; the
captured binary is never executed. 0x2d2d020 runs from its entry, and so does every map
helper it reaches: the account VecDeque search 0x24c55a0, the quantity VecDeque search
0x24cd630 and wrap copy 0x24da590, the account VecDeque::remove 0x24cddc0 (wrap copy
0x24db830), the quantity and account B-tree removals 0x243f3e0 and 0x243f9d0 with their
rebalancing code, the demotion collectors 0x237a500 and 0x236de50, and the B-tree iteration
and drop helpers. Stubs: the first-store removal 0x2d2f510, whose result routes the call; the
allocator entries behind slots 0x64df480 (allocate) and 0x64df4a0 (free); the libc imports
memcpy, memmove and memcmp, with standard semantics; and the panic and unwind exits, which halt.

The callers pass (out, owner, account pointer, key): the signal route at 0x2d32b38 and the
converted route at 0x2d305ab. Results are compared with an independent Python reading of
0x2d2d020 and written as vectors that src/node115-spot-scalar-conversions/tests/
removal_vectors.rs replays through SideTwoAccounts::remove_quantity. Byte patches and spec
mutants are negative controls: each must change at least one result.
"""
import argparse
import hashlib
import json
import random
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TSV = ROOT / "src/node115-spot-scalar-conversions/tests/removal_vectors.tsv"
RECORDS = HERE / "records.json"

FN, FIRST, GROW = 0x2d2d020, 0x2d2f510, 0x231e050
# Every function 0x2d2d020 can reach, except the stubs, with its exact FDE end.
REAL = {
    0x24c55a0: 0x24c5767,  # account VecDeque binary search (memcmp)
    0x24cd630: 0x24cd74b,  # quantity VecDeque binary search
    0x24da590: 0x24da7c6,  # quantity VecDeque wrap copy
    0x24cddc0: 0x24cdeb3,  # account VecDeque::remove
    0x24db830: 0x24dba66,  # account VecDeque wrap copy
    0x243f3e0: 0x243f66e,  # quantity BTreeMap::remove
    0x1d60b80: 0x1d60f61,
    0x1d4d120: 0x1d4da18,
    0x1ccdf40: 0x1cce3e8,
    0x1cbbd80: 0x1cbc1a7,
    0x1cc6c80: 0x1cc70fe,
    0x243f9d0: 0x243fb18,  # account BTreeMap::remove
    0x26e10e0: 0x26e11eb,
    0x1d64360: 0x1d6466f,
    0x1d4fa10: 0x1d505f6,
    0x1cba190: 0x1cba53b,
    0x1cc3d00: 0x1cc4112,
    0x1c578c0: 0x1c5795b,
    0x26ad260: 0x26ad2fb,
    0x237a500: 0x237a851,  # quantity tree to VecDeque collector
    0x244ea80: 0x244ee2a,  # quantity tree dying iterator
    0x2471630: 0x24716bb,  # quantity tree drop
    0x236de50: 0x236e0b2,  # account tree to VecDeque collector
    0x2442b80: 0x2442f2a,
    0x247f960: 0x247fd39,
    0x2307350: 0x23073a6,
    0x23261c0: 0x23262f4,
    0x23060e0: 0x230618b,
    0x2470130: 0x2470559,
    0x2df6730: 0x2df6918,  # error drop on the signal and converted routes
    0x2df7230: 0x2df7301,
    0x2dfd080: 0x2dfd204,
    0x2d32af0: 0x2d32dde,  # signal route, run from its entry up to the converter call
}
FDE = {**REAL, FN: 0x2d2d959, FIRST: 0x2d2fa7b, GROW: 0x231e0de, 0x2a81550: 0x2a81a68, 0x2a80cb0: 0x2a8113f}
CALLS = [(0x2d2d049, FIRST), (0x2d2d195, 0x24c55a0), (0x2d2d1f6, 0x243f3e0), (0x2d2d210, 0x24cd630),
         (0x2d2d303, 0x24da590), (0x2d2d4b1, 0x237a500), (0x2d2d566, 0x244ea80), (0x2d2d762, 0x243f9d0),
         (0x2d2d7d6, 0x24c55a0), (0x2d2d7f5, 0x24cddc0), (0x2d2d83c, 0x236de50), (0x2d2d85d, 0x2470130),
         (0x2d2d8d7, 0x2471630), (0x2d32b38, FN), (0x2d305ab, FN), (0x2d32baa, 0x2df6730),
         (0x2d32c50, 0x2a81550), (0x2d32c5f, 0x2a80cb0), (0x2d30629, 0x2df6730), (0x2d31455, 0x2d32af0)]
MEMCMP_SLOT, MEMCPY_SLOT, MEMMOVE_SLOT = 0x64dfb50, 0x64df508, 0x64df568
IMPORTS = {MEMCMP_SLOT: b"memcmp", MEMCPY_SLOT: b"memcpy", MEMMOVE_SLOT: b"memmove"}
MEMCMP, MEMCPY, MEMMOVE = 0x7EC0000000, 0x7EC0000010, 0x7EC0000020
ALLOC_SLOT, FREE_SLOT = 0x64df480, 0x64df4a0
RELATIVE = {ALLOC_SLOT: 0x6355830, FREE_SLOT: 0x635de30, 0x64df498: 0x141e264, 0x64df4c0: 0x1680cab,
            0x64df730: 0x1680e60, 0x64df830: 0x1680c10, 0x64df6b8: 0x1680e80}
PANICS = [0x141e264, 0x1680cab, 0x1680e60, 0x1680c10, 0x1680e80]
ANCHORS = [
    (0x2d2d04e, "807c242802"),  # cmp byte [rsp+0x28],2 | first store gave tag 2
    (0x2d2d05f, "483b4318"),  # cmp rax,[rbx+0x18] | account map: tree tag i64::MIN
    (0x2d2d097, "498db42468010000"),  # lea rsi,[r12+0x168] | account tree keys
    (0x2d2d09f, "410fb7842446020000"),  # movzx eax,word [r12+0x246] | account tree length
    (0x2d2d0d9, "ba14000000"),  # mov edx,20 | memcmp length
    (0x2d2d1c9, "486bca38"),  # imul rcx,rdx,0x38 | account ring stride 56
    (0x2d2d1cd, "4c8d2c08"),  # lea r13,[rax+rcx] | entry
    (0x2d2d1d1, "4983c518"),  # add r13,0x18 | store at entry +24
    (0x2d2d250, "486bc170"),  # imul rax,rcx,0x70 | quantity ring stride 112
    (0x2d2d27a, "0fb66c062a"),  # movzx ebp,byte [rsi+rax+0x2a] | value +34 niche
    (0x2d2d2c9, "4d39c8"),  # cmp r8,r9 | tail after the index vs the index: shift the shorter side
    (0x2d2d1d5, "49be0000000000000080"),  # movabs r14,i64::MIN | tree tag of a quantity store
    (0x2d2d38f, "4080fd02"),  # cmp bpl,2 | absent value
    (0x2d2d417, "4883f820"),  # cmp rax,32 | quantity tree demotion
    (0x2d2d610, "4080fd02"),  # cmp bpl,2 | removed value absent: error 212
    (0x2d2d616, "6641c74710d400"),  # mov word [r15+0x10],0xd4 | error 212
    (0x2d2d6a9, "49837d1800"),  # cmp qword [r13+0x18],0 | store emptied
    (0x2d2d6ae, "0f848f000000"),  # je 0x2d2d743 | account cleanup
    (0x2d2d71b, "49c7470801000000"),  # mov qword [r15+8],1 | side two
    (0x2d2d772, "4883f820"),  # cmp rax,32 | account tree demotion
    (0x2d2d7fa, "498d4601"),  # lea rax,[r14+1] | i64::MIN+1: no removed store
    (0x2d32b3d, "833c2401"),  # cmp dword [rsp],1 | signal route: error result
    (0x2d32c3d, "4883bc240001000001"),  # cmp qword [rsp+0x100],1 | side two picks 0x2a81550
    (0x2d305b0, "83bc24e000000001"),  # cmp dword [rsp+0xe0],1 | converted route: error result
    (0x2d305b8, "7574"),  # jne 0x2d3062e | converted route: an Ok result is dropped unread
]
PATCHES = {
    "quantity tree demotion below 33 (cmp rax,32 -> 33)": {0x2d2d41a: 0x21},
    "absent removed value accepted (cmp bpl,2 -> 3)": {0x2d2d613: 0x03},
    "account cleanup when the store is not empty (je -> jne)": {0x2d2d6af: 0x85},
    "account tree demotion below 33 (cmp rax,32 -> 33)": {0x2d2d775: 0x21},
    "account ring entries skip the store offset (add r13,0x18 -> 0x10)": {0x2d2d1d4: 0x10},
}
MUTANTS = ["no_tree_demotion", "demote_at_32", "collect_past_absent", "cleanup_after_absent", "keep_empty_account",
           "no_account_demotion"]
MAX = (1 << 64) - 1
TREE_TAG = 1 << 63
H = x.HEAP_BASE
OUT, OWNER, ACCT = H, H + 0x100, H + 0x200
ARG_ACCOUNT, SIGNAL_PAYLOAD, SIGNAL_CONTEXT, SIGNAL_OUT = H + 0x280, H + 0x300, H + 0x400, H + 0x800
SIGNAL, CONVERT_TWO, CONVERT_ONE, DROP = 0x2d32af0, 0x2a81550, 0x2a80cb0, 0x2df6730
OUTER_RING, OUTER_NODES, STORE_RINGS, INNER_NODES, ALLOC, ALLOC_END = (
    H + 0x1000, H + 0x4000, H + 0x20000, H + 0x50000, H + 0xB0000, H + 0x100000)
USED = 0x100000
INNER = dict(keys=8, kstride=8, vals=0x60, vstride=104, parent=0, pidx=0x4d8, len=0x4da, edges=0x4e0, leaf=0x4e0,
             internal=0x540)
OUTER = dict(keys=0x168, kstride=20, vals=0, vstride=32, parent=0x160, pidx=0x244, len=0x246, edges=0x248,
             leaf=0x248, internal=0x2a8)
B_MIN, B_MAX = 5, 11


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


# ------------------------------------------------------------------ data patterns shared with the Rust test

def value(key, niche):
    raw = bytearray((key * 7 + j * 13 + (key >> 9)) & 0xFF for j in range(104))
    raw[34] = niche
    return bytes(raw)


def account(ident):
    return bytes([0xC0, 0xFF, 0xEE] + [0x11] * 9) + ident.to_bytes(4, "big") + bytes(
        (ident * 7 + j) & 0xFF for j in range(4))


def side_keys(ident):
    """Quantities of every account other than the target: a ring of id % 3 entries."""
    return [ident * 0x1000 + 1 + j for j in range(ident % 3)]


def default_niche(key):
    return key >> 1 & 1


def fnv(data, h=0xcbf29ce484222325):
    for byte in data:
        h = ((h ^ byte) * 0x100000001b3) & MAX
    return h


def digest(outer_kind, accounts):
    """FNV-1a 64 of the logical state: kind, then per account the bytes, kind, count and entries."""
    out = bytearray(outer_kind[0].encode())
    for ident, kind, entries in accounts:
        out += account(ident) + kind[0].encode() + len(entries).to_bytes(8, "little")
        for key, raw in entries:
            out += key.to_bytes(8, "little") + raw
    return fnv(out)


# ------------------------------------------------------------------ B-tree shapes

def bounds(height):
    """Entries in a non-root subtree of this height."""
    require(height >= 0, "tree height")
    if height == 0:
        return B_MIN, B_MAX
    lo, hi = bounds(height - 1)
    return B_MIN + (B_MIN + 1) * lo, B_MAX + (B_MAX + 1) * hi


def root_heights(n):
    options = [0] if 1 <= n <= B_MAX else []
    height = 1
    while True:
        lo, hi = bounds(height - 1)
        if n < 1 + 2 * lo:
            return options
        if n <= B_MAX + (B_MAX + 1) * hi:
            options.append(height)
        height += 1


def shape(n, height, rng, root=True):
    """A leaf is its entry count; an internal node is the list of its children."""
    if height == 0:
        return n
    lo, hi = bounds(height - 1)
    choices = [k for k in range(1 if root else B_MIN, B_MAX + 1) if (k + 1) * lo + k <= n <= (k + 1) * hi + k]
    k = rng.choice(choices)
    sizes = [lo] * (k + 1)
    extra = n - k - (k + 1) * lo
    favoured = rng.sample(range(k + 1), rng.randint(1, k + 1))  # leave some children at the minimum
    while extra:
        i = rng.choice(favoured) if rng.random() < 0.8 else rng.randrange(k + 1)
        add = min(hi - sizes[i], extra, rng.randint(1, extra))
        sizes[i] += add
        extra -= add
    return [shape(s, height - 1, rng, False) for s in sizes]


def shape_text(node):
    return str(node) if isinstance(node, int) else "(" + ",".join(shape_text(c) for c in node) + ")"


# ------------------------------------------------------------------ cases

def make_store(rng, ring_sizes, tree_sizes):
    kind = rng.choice(["ring", "tree", "tree"])
    n = rng.choice(ring_sizes if kind == "ring" else tree_sizes)
    base = rng.randrange(1, 1 << 40)
    step = rng.choice([1, 2, 7, 1000, rng.randrange(1, 1 << 20)])
    keys = [base + step * i for i in range(n)]
    absent = rng.randrange(n) if n and rng.random() < 0.1 else None
    store = {"kind": kind, "keys": keys, "base": base, "step": step, "absent": absent}
    if kind == "ring":
        store["cap"] = n + rng.choice([0, 0, 1, 3])
        store["head"] = rng.randrange(store["cap"]) if store["cap"] else 0
    else:
        store["height"] = rng.choice(root_heights(n))
        store["shape"] = shape(n, store["height"], rng)
    return store


def make_case(rng, index):
    first = 2 if rng.random() < 0.92 else rng.choice([0, 1])
    outer_kind = rng.choice(["ring", "ring", "tree"])
    if outer_kind == "tree":
        n = rng.choice([1, 5, 11, 12, 20, 31, 32, 32, 32, 33, 40, 60, 100, rng.randint(12, 143)])
    else:
        n = rng.choice([1, 1, 2, 3, 5, 10, 31, 32, 33, 63, 64, rng.randint(1, 64)])
    ids = sorted(rng.sample(range(1, 1 << 16), n))
    sel = rng.randrange(n)
    target = ids[sel]
    if rng.random() < 0.05:
        target = rng.choice([t for t in (target - 1, target + 1, 0, 1 << 16) if t not in ids])
    store = make_store(rng, [0, 1, 1, 1, 2, 3, 5, 31, 32, 33, 63, 64, rng.randint(1, 64)],
                       [1, 1, 5, 11, 12, 20, 31, 32, 32, 32, 33, 33, 34, 35, 40, 70, 71, 100, 143,
                        rng.randint(12, 230)])
    keys = store["keys"]
    roll = rng.random()
    if keys and roll < 0.9:
        pick = rng.choice(["first", "last", "absent", "any", "any", "any"])
        i = {"first": 0, "last": len(keys) - 1}.get(pick, store["absent"] if pick == "absent" and
                                                       store["absent"] is not None else rng.randrange(len(keys)))
        key = keys[i]
    else:
        key = rng.choice([store["base"] - 1, store["base"] + store["step"] * len(keys), 0, MAX] +
                         ([store["base"] + 1] if store["step"] > 1 else []))
    outer = {"kind": outer_kind}
    if outer_kind == "ring":
        outer["cap"] = n + rng.choice([0, 0, 1, 3])
        outer["head"] = rng.randrange(outer["cap"])
    else:
        outer["height"] = rng.choice(root_heights(n))
        outer["shape"] = shape(n, outer["height"], rng)
    payload = bytearray(rng.getrandbits(8) for _ in range(88))
    payload[8] = first  # the first store's result tag; 2 routes to the second store
    payload = bytes(payload)
    return {"first": first, "payload": payload, "outer": outer, "ids": ids, "target": target, "store": store,
            "key": key}


def initial(case):
    """Logical state: outer kind and, per account, (id, kind, [(key, niche)])."""
    accounts = []
    for ident in case["ids"]:
        if ident == case["target"]:
            s = case["store"]
            accounts.append([ident, s["kind"], [(k, 2 if i == s["absent"] else default_niche(k))
                                                for i, k in enumerate(s["keys"])]])
        else:
            accounts.append([ident, "ring", [(k, default_niche(k)) for k in side_keys(ident)]])
    return case["outer"]["kind"], accounts


def materialise(outer_kind, accounts):
    return outer_kind, [(i, kind, [(k, value(k, n)) for k, n in entries]) for i, kind, entries in accounts]


# ------------------------------------------------------------------ independent reading of 0x2d2d020

def spec(case, mut=frozenset()):
    """Result and final logical state. Read from 0x2d2d020's control flow, see README."""
    outer_kind, accounts = initial(case)
    if case["first"] != 2:
        return ("first", case["payload"]), materialise(outer_kind, accounts)
    found = [a for a in accounts if a[0] == case["target"]]
    if not found:
        return ("err",), materialise(outer_kind, accounts)
    entry = found[0]
    _, kind, entries = entry
    keys = [k for k, _ in entries]
    removed = None
    if kind == "ring":
        if case["key"] not in keys:
            return ("err",), materialise(outer_kind, accounts)
        removed = entries.pop(keys.index(case["key"]))
    else:
        if case["key"] in keys:
            removed = entries.pop(keys.index(case["key"]))
        limit = 33 if "demote_at_32" in mut else 32
        if len(entries) < limit and "no_tree_demotion" not in mut:
            entry[1] = "ring"
            if "collect_past_absent" not in mut:
                cut = next((i for i, (_, n) in enumerate(entries) if n == 2), len(entries))
                del entries[cut:]
    if removed is None or (removed[1] == 2 and "cleanup_after_absent" not in mut):
        return ("err",), materialise(outer_kind, accounts)
    if not entries and "keep_empty_account" not in mut:
        accounts.remove(entry)
        if outer_kind == "tree" and len(accounts) < 32 and "no_account_demotion" not in mut:
            outer_kind = "ring"
    return ("ok", value(*removed)), materialise(outer_kind, accounts)


# ------------------------------------------------------------------ memory image

class Bump:
    def __init__(self, start, end):
        self.at, self.end = start, end

    def take(self, size):
        at = self.at
        self.at = (self.at + size + 15) & ~15
        require(self.at <= self.end, "region overflow")
        return at


def write_tree(mem, nodes, lay, node_shape, items, parent=0, pidx=None):
    internal = isinstance(node_shape, list)
    node = nodes.take(lay["internal"] if internal else lay["leaf"])
    mem.write(node + lay["parent"], 8, parent)
    if pidx is not None:
        mem.write(node + lay["pidx"], 2, pidx)

    def put(j):
        key, raw = next(items)
        mem.put_bytes(node + lay["keys"] + lay["kstride"] * j, key)
        mem.put_bytes(node + lay["vals"] + lay["vstride"] * j, raw)

    if internal:
        for c, child in enumerate(node_shape):
            mem.write(node + lay["edges"] + 8 * c, 8, write_tree(mem, nodes, lay, child, items, node, c))
            if c < len(node_shape) - 1:
                put(c)
        length = len(node_shape) - 1
    else:
        for j in range(node_shape):
            put(j)
        length = node_shape
    mem.write(node + lay["len"], 2, length)
    return node


def build(mem, case):
    """Lay the owner's account map and every store out in memory; returns the live blocks."""
    rings, nodes = Bump(STORE_RINGS, INNER_NODES), Bump(INNER_NODES, ALLOC)
    blocks = {}
    _, accounts = initial(case)
    descriptors = []
    for ident, kind, entries in accounts:
        if ident == case["target"]:
            s = case["store"]
            if kind == "ring":
                cap, head = s["cap"], s["head"]
            else:
                items = iter([(k.to_bytes(8, "little"), value(k, n)) for k, n in entries])
                root = write_tree(mem, nodes, INNER, s["shape"], items)
                descriptors.append(struct.pack("<QQQQ", TREE_TAG, root, s["height"], len(entries)))
                continue
        else:
            cap = len(entries) + ident % 2
            head = ident % cap if cap else 0
        ptr = rings.take(0x70 * cap) if cap else 8
        if cap:
            blocks[ptr] = 0x70 * cap
        for i, (k, n) in enumerate(entries):
            at = ptr + 0x70 * ((head + i) % cap)
            mem.write(at, 8, k)
            mem.put_bytes(at + 8, value(k, n))
        descriptors.append(struct.pack("<QQQQ", cap, ptr, head, len(entries)))
    outer = case["outer"]
    pairs = [(account(ident), d) for (ident, _, _), d in zip(accounts, descriptors)]
    if outer["kind"] == "ring":
        cap, head = outer["cap"], outer["head"]
        for i, (acct, d) in enumerate(pairs):
            at = OUTER_RING + 0x38 * ((head + i) % cap)
            mem.put_bytes(at, acct + b"\x5a" * 4 + d)
        blocks[OUTER_RING] = 0x38 * cap
        words = (cap, OUTER_RING, head, len(pairs))
    else:
        onodes = Bump(OUTER_NODES, STORE_RINGS)
        root = write_tree(mem, onodes, OUTER, outer["shape"], iter(pairs))
        words = (TREE_TAG, root, outer["height"], len(pairs))
    for k, word in enumerate(words):
        mem.write(OWNER + 0x18 + 8 * k, 8, word)
    mem.write(OWNER, 8, 0x0123456789ABCDEF)
    mem.put_bytes(ACCT, account(case["target"]))
    return blocks


def read_ring(mem, words, stride):
    cap, ptr, head, length = words
    require(length <= cap, "ring length within capacity")
    return [ptr + stride * ((head + i) % cap) for i in range(length)]


def read_tree(mem, lay, root, height, length):
    found, live = [], []

    def walk(node, h, parent, pidx):
        live.append(node)
        n = mem.read(node + lay["len"], 2)
        require(n <= B_MAX and (parent == 0 or n >= B_MIN), "node length %d" % n)
        require(mem.read(node + lay["parent"], 8) == parent, "parent pointer")
        require(parent == 0 or mem.read(node + lay["pidx"], 2) == pidx, "parent index")
        for j in range(n + 1):
            if h:
                walk(mem.read(node + lay["edges"] + 8 * j, 8), h - 1, node, j)
            if j < n:
                found.append((node + lay["keys"] + lay["kstride"] * j, node + lay["vals"] + lay["vstride"] * j))

    if root:
        walk(root, height, 0, 0)
    require(len(found) == length, "tree length %d vs %d" % (len(found), length))
    return found, live


def read_store(mem, at):
    words = struct.unpack("<QQQQ", mem.bytes_at(at, 32))
    if words[0] == TREE_TAG:
        rows, live = read_tree(mem, INNER, words[1], words[2], words[3])
        entries = [(mem.read(k, 8), mem.bytes_at(v, 104)) for k, v in rows]
        return "tree", entries, live
    rows = read_ring(mem, words, 0x70)
    return "ring", [(mem.read(r, 8), mem.bytes_at(r + 8, 104)) for r in rows], [words[1]] if words[0] else []


def read_state(mem):
    words = struct.unpack("<QQQQ", mem.bytes_at(OWNER + 0x18, 32))
    live = []
    if words[0] == TREE_TAG:
        rows, live = read_tree(mem, OUTER, words[1], words[2], words[3])
        pairs = [(mem.bytes_at(k, 20), v) for k, v in rows]
        kind = "tree"
    else:
        pairs = [(mem.bytes_at(r, 20), r + 0x18) for r in read_ring(mem, words, 0x38)]
        live = [words[1]] if words[0] else []
        kind = "ring"
    accounts = []
    for acct, at in pairs:
        ident = int.from_bytes(acct[12:16], "big")
        require(acct == account(ident), "account bytes")
        skind, entries, slive = read_store(mem, at)
        live += slive
        accounts.append((ident, skind, entries))
    return (kind, accounts), live


# ------------------------------------------------------------------ interpreter

def machine(image, patches=None):
    m = x.Machine(image, patches)
    for slot, target in RELATIVE.items():
        m.memory.statics[slot] = target
    m.memory.statics.update({MEMCMP_SLOT: MEMCMP, MEMCPY_SLOT: MEMCPY, MEMMOVE_SLOT: MEMMOVE})
    m.real = frozenset(REAL) | {FN}
    return m


class Reached(Exception):
    """A signal-route run stops at the first call after the removal returned Ok."""


def prepare(m, case, account_at):
    """Lay out memory and install the stubs; returns the live blocks and the allocator log."""
    mem = m.memory
    mem.reset(USED)
    blocks = build(mem, case)
    heap = Bump(ALLOC, ALLOC_END)
    log = {"alloc": [], "free": [], "account_at": []}

    def first(mm):
        r = mm.regs
        require((r[x.RSI], r[x.RCX]) == (OWNER, case["key"]), "first-store arguments")
        require(mem.bytes_at(r[x.RDX], 20) == account(case["target"]), "first-store account")
        log["account_at"].append(r[x.RDX])
        mem.put_bytes(r[x.RDI], case["payload"])

    def halt(name):
        def hook(mm):
            raise x.Halt(name)
        return hook

    def memcmp(mm):
        r = mm.regs
        a, b = mem.bytes_at(r[x.RDI], r[x.RDX]), mem.bytes_at(r[x.RSI], r[x.RDX])
        mm.regs[x.RAX] = next((p - q for p, q in zip(a, b) if p != q), 0) & 0xFFFFFFFF

    def copy(mm):
        r = mm.regs
        if r[x.RDX]:
            mem.copy(r[x.RDI], r[x.RSI], r[x.RDX])
        mm.regs[x.RAX] = r[x.RDI]

    def alloc(mm):
        size = mm.regs[x.RDI]
        ptr = heap.take(size)
        blocks[ptr] = size
        log["alloc"].append(size)
        mm.regs[x.RAX] = ptr

    def free(mm):
        ptr, size = mm.regs[x.RDI], mm.regs[x.RSI]
        if ptr not in blocks:
            raise x.Halt("free of an unknown block %#x" % ptr)
        log["free"].append((ptr, size))
        del blocks[ptr]

    m.calls = {FIRST: first, GROW: halt("VecDeque grow"), 0x2dee0a0: halt("unwind"), 0x63f0a50: halt("unwind")}
    m.slots = {MEMCMP: memcmp, MEMCPY: copy, MEMMOVE: copy, RELATIVE[ALLOC_SLOT]: alloc,
               RELATIVE[FREE_SLOT]: free}
    m.slots.update({p: halt("panic %#x" % p) for p in PANICS})
    # Nodes are known blocks too: a merge or a level pop frees one.
    for addr in list_nodes(mem):
        blocks[addr] = None
    mem.put_bytes(account_at, account(case["target"]))
    return blocks, log


def finish(mem, blocks):
    state, live = read_state(mem)
    for ptr in live:
        if ptr != 8:
            require(ptr in blocks, "live block %#x was freed or never existed" % ptr)
    return state


def interpret(m, case):
    """0x2d2d020 from its entry, called as both routes call it: (out, owner, account, key)."""
    mem = m.memory
    blocks, log = prepare(m, case, ACCT)
    rax = m.run(FN, {x.RDI: OUT, x.RSI: OWNER, x.RDX: ACCT, x.RCX: case["key"]})
    require(rax == OUT, "returns the out pointer")
    out = mem.bytes_at(OUT, 0x78)
    state = finish(mem, blocks)
    if out[0] == 1:
        require(out[16:18] == (212).to_bytes(2, "little"), "error code")
        result = ("err",)
    elif out[8] == 1:
        require(out[:8] == bytes(8), "Ok tag")
        result = ("ok", out[16:120])
    else:
        require(out[:16] == bytes(16), "first-store Ok and side one")
        result = ("first", out[16:104])
    return result, state, log


def interpret_signal(m, case):
    """Signal route: 0x2d32af0 from its entry as 0x2d30eb0 calls it at 0x2d31455, until the
    converter call that follows an Ok removal, or to its return after an error."""
    mem = m.memory
    blocks, log = prepare(m, case, ARG_ACCOUNT)
    mem.write(SIGNAL_PAYLOAD, 8, (1 << 63) + 2)  # the payload 0x2d30eb0 passes (no owned buffer)
    reached = {}

    def converter(kind, size):
        def hook(mm):
            r = mm.regs
            reached["route"] = (kind, mem.bytes_at(r[x.RSI], size))
            require(r[x.RDX] == SIGNAL_CONTEXT + 0x90, "converter context")
            raise Reached()
        return hook

    m.calls.update({CONVERT_TWO: converter("ok", 104), CONVERT_ONE: converter("first", 88)})
    try:
        m.run(SIGNAL, {x.RDI: OWNER, x.RSI: ARG_ACCOUNT, x.RDX: case["key"], x.RCX: SIGNAL_PAYLOAD,
                       x.R8: SIGNAL_CONTEXT, x.R9: SIGNAL_OUT})
        route = ("err",)
    except Reached:
        route = reached["route"]
    require(log["account_at"] and log["account_at"][0] != ARG_ACCOUNT, "the account is passed as a stack copy")
    return route, finish(mem, blocks), log


def list_nodes(mem):
    """Addresses of the B-tree nodes build() wrote, read back from the image before the call."""
    words = struct.unpack("<QQQQ", mem.bytes_at(OWNER + 0x18, 32))
    nodes = []
    if words[0] == TREE_TAG:
        rows, live = read_tree(mem, OUTER, words[1], words[2], words[3])
        nodes += live
        stores = [v for _, v in rows]
    else:
        stores = [r + 0x18 for r in read_ring(mem, words, 0x38)]
    for at in stores:
        sw = struct.unpack("<QQQQ", mem.bytes_at(at, 32))
        if sw[0] == TREE_TAG:
            nodes += read_tree(mem, INNER, sw[1], sw[2], sw[3])[1]
    return nodes


# ------------------------------------------------------------------ driver

def static_checks(image):
    facts = {}
    for start, end in FDE.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    facts["fde"] = {hex(s): [hex(e), e - s, hashlib.sha256(blob_at(image, s, e - s)).hexdigest()]
                    for s, e in sorted(FDE.items())}
    for va, dest in CALLS:
        require(blob_at(image, va, 1) == b"\xe8", "call opcode %#x" % va)
        require(va + 5 + struct.unpack("<i", blob_at(image, va + 1, 4))[0] == dest, "call %#x" % va)
    facts["calls"] = {hex(v): hex(d) for v, d in CALLS}
    rel = image.relative()
    for slot, target in RELATIVE.items():
        require(rel.get(slot) == target, "slot %#x" % slot)
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    for slot, name in IMPORTS.items():
        rows = [(kind, sym) for at, kind, _, sym in image.relocations() if at == slot]
        require(len(rows) == 1 and rows[0][0] == 6, "GLOB_DAT %#x" % slot)
        name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * rows[0][1])[0]
        start = dynstr["offset"] + name_at
        require(bytes(image.blob[start:image.blob.index(b"\0", start)]) == name, "symbol %s" % name)
    facts["slots"] = {**{hex(s): hex(t) for s, t in RELATIVE.items()},
                      **{hex(s): "R_X86_64_GLOB_DAT " + n.decode() for s, n in IMPORTS.items()}}
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    facts["anchors"] = len(ANCHORS)
    return facts


def describe(case, result, state):
    outer, s = case["outer"], case["store"]
    final_kind, accounts = state
    target = [a for a in accounts if a[0] == case["target"]]
    tail = "gone" if case["target"] in case["ids"] and not target else (
        "-" if not target else "%s%d" % (target[0][1][0], len(target[0][2])))
    return "\t".join([
        "r/%d/%d" % (outer["cap"], outer["head"]) if outer["kind"] == "ring" else "t/" + shape_text(outer["shape"]),
        ",".join("%x" % i for i in case["ids"]), "%x" % case["target"],
        "r/%d/%d" % (s["cap"], s["head"]) if s["kind"] == "ring" else "t/" + shape_text(s["shape"]),
        "%d/%x/%x" % (len(s["keys"]), s["base"], s["step"]), "-" if s["absent"] is None else str(s["absent"]),
        "%x" % case["key"], result[0], "%s/%d/%s" % (final_kind[0], len(accounts), tail),
        "%016x" % digest(final_kind, accounts)])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=1536)
    parser.add_argument("--seed", type=int, default=3908)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and records")
    args = parser.parse_args()
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    facts = static_checks(image)
    rng = random.Random(args.seed)
    cases = [make_case(rng, i) for i in range(args.cases)]
    m = machine(image)
    native, lines, kinds = [], [], {}

    def count(name, flag=True):
        kinds[name] = kinds.get(name, 0) + bool(flag)

    for i, case in enumerate(cases):
        result, state, log = interpret(m, case)
        want = spec(case)
        require((result, state) == want, "case %d: native %s spec %s" % (i, result[0], want[0][0]))
        native.append((result, state))
        s, before = case["store"], initial(case)
        count("route/" + ("first" if case["first"] != 2 else "second"))
        count("result/" + result[0])
        if case["first"] != 2:
            continue
        lines.append(describe(case, result, state))
        present = case["target"] in case["ids"]
        count("outer/" + case["outer"]["kind"])
        count("store/" + s["kind"], present)
        count("account_missing", not present)
        target = [a for a in state[1] if a[0] == case["target"]]
        count("account_removed", present and not target)
        count("store_demoted", present and s["kind"] == "tree" and target and target[0][1] == "ring")
        count("outer_demoted", case["outer"]["kind"] == "tree" and state[0] == "ring")
        count("absent_value_removed", present and result[0] == "err" and s["absent"] is not None and
              case["key"] == s["keys"][s["absent"]])
        count("collect_stopped_at_absent", present and target and s["kind"] == "tree" and target[0][1] == "ring" and
              len(target[0][2]) < len(s["keys"]) - (case["key"] in s["keys"]))
        count("tree_height_2", s["kind"] == "tree" and s["height"] == 2)
        count("allocations", len(log["alloc"]))
        count("frees", len(log["free"]))
        kinds["freed_blocks"] = kinds.get("freed_blocks", 0) + len(log["free"])
    # Signal route: 0x2d32af0 from its entry must reach the same result and state.
    sm = machine(image)
    signal_routes = {}
    for i, case in enumerate(cases):
        route, state, _ = interpret_signal(sm, case)
        require((route, state) == native[i], "case %d: signal route %s, removal %s" % (i, route[0], native[i][0][0]))
        signal_routes[route[0]] = signal_routes.get(route[0], 0) + 1
    rows = x.decode_range(image, FN, FDE[FN])
    gaps = []
    for row in rows:
        if row.va in m.seen:
            continue
        if gaps and gaps[-1][1] == row.va:
            gaps[-1][1] = row.next
        else:
            gaps.append([row.va, row.next])
    interpreted = {"instructions": [sum(r.va in m.seen for r in rows), len(rows)],
                   "bytes": [sum(r.size for r in rows if r.va in m.seen), sum(r.size for r in rows)],
                   "uninterpreted": [[hex(a), hex(b)] for a, b in gaps]}
    helpers = {}
    for start, end in sorted(REAL.items()):
        hrows = x.decode_range(image, start, end)
        helpers[hex(start)] = [sum(r.size for r in hrows if r.va in m.seen or r.va in sm.seen), end - start]
    controls = {}
    for name, patch in PATCHES.items():
        pm = machine(image, patch)
        changed = errors = 0
        for i, case in enumerate(cases):
            try:
                got = interpret(pm, case)
                changed += got[:2] != native[i]
            except (Exception, SystemExit):  # noqa: BLE001  a patch may break an invariant check
                errors += 1
        require(changed + errors > 0, "patch %r changes no result" % name)
        controls["patch: " + name] = [changed, errors]
    for mut in MUTANTS:
        changed = sum(spec(case, {mut}) != native[i] for i, case in enumerate(cases))
        require(changed > 0, "mutant %s changes nothing" % mut)
        controls["spec: " + mut] = changed
    header = ("# RE-004 #3908 vectors from machine replay of #115 0x2d2d020 from its entry (see research/work-items/"
              "RE-004-node115-spot-quantity-removal-replay).\n"
              "# Second-store route only (first store returned tag 2). Account id i is bytes c0ffee, 9 x 0x11, i as\n"
              "# u32 BE, then (7i + j) & 0xff. Values: byte j = (7k + 13j + (k >> 9)) & 0xff, byte 34 the niche\n"
              "# ((k >> 1) & 1, or 2 at index `absent`). Other accounts hold a ring of id % 3 keys 0x1000 id + 1 + j.\n"
              "# Target keys: count/base/step. final: outer kind/accounts/target store (kind+len, gone, -); digest is\n"
              "# FNV-1a 64 of the final logical state (see verify.py digest()).\n"
              "outer\taccounts\ttarget\tstore\tkeys\tabsent\tkey\tresult\tfinal\tdigest\n")
    text = header + "\n".join(lines) + "\n"
    records = {"target": TARGET, "seed": args.seed, "static": facts,
               "replay": {"cases": len(cases), "vectors": len(lines), "coverage": dict(sorted(kinds.items())),
                          "signal_route": {"agree": sum(signal_routes.values()), "routes": signal_routes},
                          "interpreted": interpreted, "helpers_interpreted_bytes": helpers, "controls": controls,
                          "vectors_sha256": hashlib.sha256(text.encode()).hexdigest()}}
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(TSV.read_text() == text, "vectors differ from the committed file")
        require(RECORDS.read_text() == out, "records differ from the committed file")
        print("verify: committed vectors and records reproduced")
    else:
        TSV.write_text(text)
        RECORDS.write_text(out)
    print(json.dumps({k: v for k, v in records["replay"].items() if k != "helpers_interpreted_bytes"},
                     indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
