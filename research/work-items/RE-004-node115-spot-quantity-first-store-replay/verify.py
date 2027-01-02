#!/usr/bin/env python3
"""RE-004 #3908: replay node #115 0x2d2f510, the first-store (side-one) quantity removal, from its entry, and
0x2d2d020 from its entry with no stubbed callee.

Reads the pinned ELF as data and interprets its instructions with tools/x86_115.py; the captured binary is never
executed. Every function 0x2d2d020 reaches runs from its own bytes, including the side-one account entry 0x2db1cb0
(account-tree demotion, ring promotion through the sort and bulk push of 0x23a8ae0), the ring searches, VecDeque
removals and wrap copies, both B-tree removals with their rebalancing, the demotion collectors, the dying iterators and
OccupiedEntry::remove_entry 0x2424e80. The set of reachable functions is derived from the decoded direct calls, tail
jumps and RELATIVE slot calls and must equal REAL. Stubs: the allocator entries behind slots 0x64df480 (allocate) and
0x64df4a0 (free); the libc imports memcmp, memcpy and memmove, with standard semantics; and the panic, VecDeque grow and
unwind exits, which halt.

Results are compared with an independent Python reading of 0x2d2f510 and 0x2d2d020 and written as vectors that
src/node115-spot-scalar-conversions/tests/first_store_vectors.rs replays through SideOneAccounts::remove_quantity and
remove_spot_quantity. Byte patches and spec mutants are negative controls: each must change at least one result.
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
TSV = ROOT / "src/node115-spot-scalar-conversions/tests/first_store_vectors.tsv"
RECORDS = HERE / "records.json"

FN, FIRST, ENTRY = 0x2d2d020, 0x2d2f510, 0x2db1cb0
# Every function 0x2d2d020 reaches, except the stubs, with its exact FDE end (checked against the closure below).
REAL = {
    0x2d2d020: 0x2d2d959,  # removal from both stores
    0x2d2f510: 0x2d2fa7b,  # first store (side one)
    0x2db1cb0: 0x2db2088,  # side-one account entry
    0x24c55a0: 0x24c5767,  # account VecDeque binary search (memcmp), both sides
    0x23590b0: 0x2359312,  # account tree to VecDeque collector (side one)
    0x247b480: 0x247b8a9,  # account tree drop (side one)
    0x23a8ae0: 0x23a8cb8,  # account VecDeque to tree (promotion)
    0x2364270: 0x23646dd,  # VecDeque into Vec
    0x4f40410: 0x4f40542,  # stable sort entry
    0x4f7b520: 0x4f7bc2f, 0x4e800b0: 0x4e8072f, 0x5400140: 0x5400981, 0x4e62800: 0x4e628c7,
    0x5b4e320: 0x5b4e454, 0x51e11e0: 0x51e158a, 0x5b18280: 0x5b1832b, 0x4f31980: 0x4f319d6,
    0x1d38ed0: 0x1d394b4,  # bulk push
    0x2669800: 0x2669ac7, 0x1c5d2c0: 0x1c5d3a4, 0x2825bf0: 0x2825d91, 0x277cb40: 0x277cbeb, 0x1c59520: 0x1c595db,
    0x1c569e0: 0x1c56a8b, 0x26c7130: 0x26c726a, 0x2433b90: 0x2433be6,
    0x24b16a0: 0x24b17d4, 0x24b0880: 0x24b092b,  # account slice drop
    0x2442b80: 0x2442f2a, 0x247f4a0: 0x247f879, 0x2307630: 0x2307686, 0x2329a40: 0x2329b84, 0x23063f0: 0x230649b,
    0x243fdb0: 0x243ffc8,  # side-one quantity BTreeMap::remove
    0x1d5f6a0: 0x1d5fa45, 0x1d49240: 0x1d49af8, 0x1ccb8b0: 0x1ccbd38, 0x1cbb000: 0x1cbb3f7, 0x1cc50b0: 0x1cc54ee,
    0x24c6240: 0x24c6377,  # side-one quantity VecDeque binary search
    0x24dfef0: 0x24e01e6,  # side-one quantity VecDeque wrap copy
    0x2346150: 0x2346471,  # side-one quantity tree to VecDeque collector
    0x2442070: 0x244241a,  # side-one quantity tree dying iterator
    0x2424e80: 0x2424fae,  # OccupiedEntry::remove_entry (side one)
    0x26e0430: 0x26e053b, 0x1d5e690: 0x1d5e99f, 0x1d53120: 0x1d53d06, 0x1cc3d00: 0x1cc4112, 0x1c57d30: 0x1c57ddb,
    0x26ad440: 0x26ad4eb,
    0x24db830: 0x24dba66,  # account VecDeque wrap copy
    0x243f3e0: 0x243f66e,  # side-two quantity BTreeMap::remove
    0x1d60b80: 0x1d60f61, 0x1d4d120: 0x1d4da18, 0x1ccdf40: 0x1cce3e8, 0x1cbbd80: 0x1cbc1a7, 0x1cc6c80: 0x1cc70fe,
    0x24cd630: 0x24cd74b,  # side-two quantity VecDeque search
    0x24da590: 0x24da7c6,  # side-two quantity VecDeque wrap copy
    0x237a500: 0x237a851, 0x244ea80: 0x244ee2a, 0x2471630: 0x24716bb,
    0x243f9d0: 0x243fb18,  # side-two account BTreeMap::remove
    0x26e10e0: 0x26e11eb, 0x1d64360: 0x1d6466f, 0x1d4fa10: 0x1d505f6, 0x1cba190: 0x1cba53b, 0x1c578c0: 0x1c5795b,
    0x26ad260: 0x26ad2fb,
    0x24cddc0: 0x24cdeb3,  # side-two account VecDeque::remove
    0x236de50: 0x236e0b2, 0x2470130: 0x2470559, 0x247f960: 0x247fd39, 0x2307350: 0x23073a6, 0x23261c0: 0x23262f4,
    0x23060e0: 0x230618b,
}
# Exits that halt a run if reached. None is reached by these fixtures.
HALTS = {0x141e264: "panic", 0x1680cab: "panic", 0x1680e60: "panic", 0x1680c10: "panic", 0x1680e80: "panic",
         0x1680bd0: "bounds panic", 0x141e251: "allocation failure", 0x16817e0: "slice index panic",
         0x1686060: "sort order panic", 0x231e050: "VecDeque grow", 0x63f0a50: "unwind",
         0x2dee0a0: "landing-pad drop (0x2d2d929)"}
ALLOC, FREE = 0x6355830, 0x635de30
IMPORTS = {"memcmp": 0x7EC0000000, "memcpy": 0x7EC0000010, "memmove": 0x7EC0000020}
CALLS = [(0x2d2d049, FIRST), (0x2d2f535, ENTRY), (0x2d2f598, 0x243fdb0), (0x2d2f5ee, 0x24c6240), (0x2d2f711, 0x24dfef0),
         (0x2d2f821, 0x2346150), (0x2d2f8c6, 0x2442070), (0x2d2f976, 0x2424e80), (0x2d2fa06, 0x2442070),
         (0x2db1d5a, 0x23590b0), (0x2db1d71, 0x247b480), (0x2db1da4, 0x24c55a0), (0x2db1ded, 0x23a8ae0),
         (0x2db1dfd, 0x247b480)]
ANCHORS = [
    (0x2d2d04e, "807c242802"),  # cmp byte [rsp+0x28],2 | 0x2d2d020: first store gave nothing
    (0x2d2d149, "488b442470"),  # mov rax,[rsp+0x70] | copy of a first-store value to out+0x10
    (0x2d2f529, "4883c638"),  # add rsi,0x38 | side one at owner +0x38
    (0x2d2f53a, "83bc247001000001"),  # cmp dword [rsp+0x170],1 | entry occupied
    (0x2d2f5a6, "c6430802"),  # mov byte [rbx+8],2 | vacant account: nothing
    (0x2d2f57c, "49c1e605"),  # shl r14,5 | account tree: stores at node +0, stride 32
    (0x2d2f585, "493b06"),  # cmp rax,[r14] | 0 - tag overflows only for a tree store
    (0x2d2f5d3, "486bc038"),  # imul rax,rax,0x38 | account ring stride 56
    (0x2d2f5db, "4983c618"),  # add r14,0x18 | store at entry +24
    (0x2d2f5f3, "4883f801"),  # cmp rax,1 | quantity ring search missed
    (0x2d2f5f9, "c6430802"),  # mov byte [rbx+8],2 | ring miss: nothing
    (0x2d2f63b, "48837d1800"),  # cmp qword [rbp+0x18],0 | ring account: store emptied?
    (0x2d2f640, "0f85cd030000"),  # jne 0x2d2fa13 | not empty: return
    (0x2d2f676, "488d0449"),  # lea rax,[rcx+rcx*2]
    (0x2d2f67a, "48c1e005"),  # shl rax,5 | quantity ring stride 96
    (0x2d2f687, "440fb6640610"),  # movzx r12d,byte [rsi+rax+0x10] | value byte 8, the Option niche
    (0x2d2f719, "4d897e18"),  # mov [r14+0x18],r15 | ring length after the removal
    (0x2d2f71d, "4180fc02"),  # cmp r12b,2 | removed value absent
    (0x2d2f779, "48b80000000000000080"),  # movabs rax,i64::MIN | tree tag of a quantity store
    (0x2d2f789, "4983ff20"),  # cmp r15,0x20 | quantity tree demotion below 32
    (0x2d2f947, "48837d1800"),  # cmp qword [rbp+0x18],0 | tree account: store emptied?
    (0x2d2f94c, "0f85c1000000"),  # jne 0x2d2fa13
    (0x2db1cd7, "48f7d9"),  # neg rcx | overflow only for the tree tag i64::MIN
    (0x2db1cdd, "4883f820"),  # cmp rax,0x20 | account tree demotion below 32
    (0x2db1da9, "4885c0"),  # test rax,rax | account ring search result
    (0x2db1dae, "49837f183f"),  # cmp qword [r15+0x18],0x3f | promotion of a ring of 64 or more on a miss
    (0x2db1dd3, "49c7470808000000"),  # mov qword [r15+8],8 | dangling pointer of the emptied ring
    (0x2db1e88, "48c70001000000"),  # mov qword [rax],1 | occupied ring entry
    (0x2db1f05, "410fb78546020000"),  # movzx eax,word [r13+0x246] | account tree node length
    (0x2db1f2a, "41be68010000"),  # mov r14d,0x168 | account tree keys
    (0x2db1f40, "ba14000000"),  # mov edx,20 | memcmp length
    (0x2db1f82, "4d8baced48020000"),  # mov r13,[r13+rbp*8+0x248] | account tree edges
    (0x243fdd6, "0fb7b82a040000"),  # movzx edi,word [rax+0x42a] | side-one quantity node length
    (0x243fe2d, "488b84f030040000"),  # mov rax,[rax+rsi*8+0x430] | side-one quantity node edges
    (0x243ff03, "be90040000"),  # mov esi,0x490 | side-one internal node size
    (0x243ff51, "4080fd02"),  # cmp bpl,2 | removed tree value absent
]
PATCHES = {
    "account tree demotion below 33 (0x2db1cdd cmp rax,0x20 -> 0x21)": {0x2db1ce0: 0x21},
    "promotion at 65 accounts (0x2db1dae cmp [r15+0x18],0x3f -> 0x40)": {0x2db1db2: 0x40},
    "quantity tree demotion below 33 (0x2d2f789 cmp r15,0x20 -> 0x21)": {0x2d2f78c: 0x21},
    "ring account erased when its store is not empty (0x2d2f640 jne -> je)": {0x2d2f641: 0x84},
    "tree account erased when its store is not empty (0x2d2f94c jne -> je)": {0x2d2f94d: 0x84},
}
# 0x2d2f71d (cmp r12b,2) is not a usable control: both of its branches leave the tag byte, value byte 8, at 2.
MUTANTS = ["no_entry_demotion", "entry_demote_at_33", "no_promotion", "promote_at_63", "no_store_demotion",
           "collect_past_absent", "absent_is_value", "keep_empty_account", "no_erase_on_miss", "demote_after_erase"]
MAX = (1 << 64) - 1
TREE_TAG = 1 << 63
H = x.HEAP_BASE
OUT, OWNER, ACCT = H, H + 0x100, H + 0x200
SIDE_AT = {1: 0x38, 2: 0x18}
VALUE_SIZE = {1: 88, 2: 104}
NICHE_AT = {1: 8, 2: 34}
REGIONS = {
    2: dict(outer_ring=H + 0x1000, outer_nodes=(H + 0x2000, H + 0x10000), rings=(H + 0x10000, H + 0x30000),
            nodes=(H + 0x30000, H + 0x90000)),
    1: dict(outer_ring=H + 0x90000, outer_nodes=(H + 0x91000, H + 0xA0000), rings=(H + 0xA0000, H + 0xC0000),
            nodes=(H + 0xC0000, H + 0x120000)),
}
ALLOC_REGION = (H + 0x120000, H + 0x200000)
USED = 0x200000
OWNER_FILL = bytes((0x3C + 7 * j) & 0xFF for j in range(0x80))
ACCOUNT_LAYOUT = dict(keys=0x168, kstride=20, vals=0, vstride=32, parent=0x160, pidx=0x244, len=0x246, edges=0x248,
                      leaf=0x248, internal=0x2a8)
STORE_LAYOUT = {
    1: dict(keys=8, kstride=8, vals=0x60, vstride=88, parent=0, pidx=0x428, len=0x42a, edges=0x430, leaf=0x430,
            internal=0x490),
    2: dict(keys=8, kstride=8, vals=0x60, vstride=104, parent=0, pidx=0x4d8, len=0x4da, edges=0x4e0, leaf=0x4e0,
            internal=0x540),
}
B_MIN, B_MAX = 5, 11


def require(condition, message):
    if not condition:
        raise SystemExit("verify: " + message)


def blob_at(image, va, size):
    off = image.offset(va)
    return bytes(image.blob[off:off + size])


# ------------------------------------------------------------------ data patterns shared with the Rust test

def value(side, key, niche):
    if side == 1:
        raw = bytearray((key * 5 + j * 11 + (key >> 7)) & 0xFF for j in range(88))
    else:
        raw = bytearray((key * 7 + j * 13 + (key >> 9)) & 0xFF for j in range(104))
    raw[NICHE_AT[side]] = niche
    return bytes(raw)


def account(ident):
    return bytes([0xC0, 0xFF, 0xEE] + [0x11] * 9) + ident.to_bytes(4, "big") + bytes(
        (ident * 7 + j) & 0xFF for j in range(4))


def other_keys(side, ident):
    """Quantities of every account other than the target."""
    if side == 1:
        return [ident * 0x1000 + 0x801 + j for j in range((ident + 1) % 3)]
    return [ident * 0x1000 + 1 + j for j in range(ident % 3)]


def default_niche(key):
    return key >> 1 & 1


def fnv(data, h=0xcbf29ce484222325):
    for byte in data:
        h = ((h ^ byte) * 0x100000001b3) & MAX
    return h


def digest(side, kind, accounts):
    """FNV-1a 64 of one side's logical state: kind, then per account the bytes, kind, count and entries."""
    out = bytearray(kind[0].encode())
    for ident, skind, entries in accounts:
        out += account(ident) + skind[0].encode() + len(entries).to_bytes(8, "little")
        for key, raw in entries:
            out += key.to_bytes(8, "little") + raw
    return fnv(out)


# ------------------------------------------------------------------ B-tree shapes

def bounds(height):
    """Entries in a non-root subtree of this height."""
    if height == 0:
        return B_MIN, B_MAX
    lo, hi = bounds(height - 1)
    return B_MIN + (B_MIN + 1) * lo, B_MAX + (B_MAX + 1) * hi


def root_heights(n):
    require(n >= 0, "entry count")
    options = [0] if n <= B_MAX else []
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
    favoured = rng.sample(range(k + 1), rng.randint(1, k + 1))
    while extra:
        i = rng.choice(favoured) if rng.random() < 0.8 else rng.randrange(k + 1)
        add = min(hi - sizes[i], extra, rng.randint(1, extra))
        sizes[i] += add
        extra -= add
    return [shape(s, height - 1, rng, False) for s in sizes]


def shape_text(node):
    if node is None:
        return "-"  # empty root: the root pointer is 0
    return str(node) if isinstance(node, int) else "(" + ",".join(shape_text(c) for c in node) + ")"


# ------------------------------------------------------------------ cases

def layout(rng, kind, n):
    """Native shape of a ring (capacity, head) or a tree (height, node sizes) holding n rows. An empty tree has
    either an empty root leaf or no root."""
    if kind == "ring":
        cap = n + rng.choice([0, 0, 1, 3])
        return {"kind": kind, "cap": cap, "head": rng.randrange(cap) if cap else 0}
    if n == 0 and rng.random() < 0.5:
        return {"kind": kind, "height": 0, "shape": None}
    height = rng.choice(root_heights(n))
    return {"kind": kind, "height": height, "shape": shape(n, height, rng)}


def make_store(rng, kind, n):
    base = rng.randrange(1, 1 << 40)
    step = rng.choice([1, 2, 7, 1000, rng.randrange(1, 1 << 20)])
    store = layout(rng, kind, n)
    store.update(keys=[base + step * i for i in range(n)], base=base, step=step,
                 absent=rng.randrange(n) if n and rng.random() < 0.1 else None)
    return store


RING_ACCOUNTS = {1: [0, 1, 1, 2, 3, 5, 31, 32, 33, 63, 64, 64, 64], 2: [1, 1, 2, 3, 5, 10, 31, 32, 33, 63, 64]}
TREE_ACCOUNTS = {1: [0, 1, 3, 5, 11, 12, 20, 31, 31, 32, 32, 33, 40, 64, 65, 100],
                 2: [1, 5, 11, 12, 20, 31, 32, 32, 33, 40, 60, 100]}
RING_ROWS = [0, 0, 1, 1, 2, 3, 5, 31, 32, 33, 63, 64]
TREE_ROWS = [0, 1, 1, 5, 11, 12, 20, 31, 32, 32, 33, 34, 40, 70, 100, 143]


def make_case(rng):
    target = rng.randrange(1, 1 << 16)
    case = {"target": target, "sides": {}}
    for side in (1, 2):
        kind = rng.choice(["ring", "ring", "tree"])
        sizes = (RING_ACCOUNTS if kind == "ring" else TREE_ACCOUNTS)[side]
        n = rng.choice(sizes + [rng.randint(1, 64) if kind == "ring" else rng.randint(12, 143)])
        holds = n > 0 and rng.random() < (0.6 if side == 1 else 0.7)
        pool = [i for i in rng.sample(range(1, 1 << 16), n + 1) if i != target][:n - holds]
        ids = sorted(pool + [target] * holds)
        store = None
        if holds:
            skind = rng.choice(["ring", "tree", "tree"])
            rows = rng.choice((RING_ROWS + [rng.randint(1, 64)]) if skind == "ring" else
                              (TREE_ROWS + [rng.randint(12, 230)]))
            store = make_store(rng, skind, rows)
        case["sides"][side] = {"outer": layout(rng, kind, n), "ids": ids, "store": store}
    one, two = case["sides"][1]["store"], case["sides"][2]["store"]
    roll = rng.random()
    source = one if roll < 0.45 and one and one["keys"] else two if roll < 0.85 and two and two["keys"] else None
    if source:
        keys = source["keys"]
        pick = rng.choice(["first", "last", "absent", "any", "any", "any"])
        i = {"first": 0, "last": len(keys) - 1}.get(
            pick, source["absent"] if pick == "absent" and source["absent"] is not None else rng.randrange(len(keys)))
        case["key"] = keys[i]
    else:
        stores = [s for s in (one, two) if s]
        s = rng.choice(stores) if stores else {"base": rng.randrange(2, 1 << 40), "step": 1, "keys": []}
        case["key"] = rng.choice([s["base"] - 1, s["base"] + s["step"] * len(s["keys"]), 0, MAX] +
                                 ([s["base"] + 1] if s["step"] > 1 else []))
    return case


def review_cases():
    """Fixtures named in the review of 7afb68d0e6: side two holds only account 9 with key 5."""
    def ring(n):
        return {"kind": "ring", "cap": n, "head": 0}
    side_two = {"outer": ring(1), "ids": [9], "store": None}
    cases = []
    for name, outer, ids, store in [
            ("account 7 with an empty store", ring(1), [7], make_fixed_store("ring", [])),
            ("3-account leaf tree", {"kind": "tree", "height": 0, "shape": 3}, [1, 2, 3], None),
            ("64-account ring", ring(64), list(range(100, 164)), None),
            ("empty side one", ring(0), [], None)]:
        cases.append({"name": name, "target": 7, "key": 5, "sides": {1: {"outer": outer, "ids": ids, "store": store},
                                                                      2: dict(side_two)}})
    return cases


def make_fixed_store(kind, keys):
    store = {"kind": kind, "keys": keys, "base": keys[0] if keys else 1, "step": 1, "absent": None}
    store.update(cap=len(keys), head=0)
    return store


def initial(case, side):
    """Logical state of one side: [kind, [[id, kind, [(key, niche)]]]]."""
    s = case["sides"][side]
    accounts = []
    for ident in s["ids"]:
        if ident == case["target"] and s["store"] is not None:
            st = s["store"]
            accounts.append([ident, st["kind"], [(k, 2 if i == st["absent"] else default_niche(k))
                                                  for i, k in enumerate(st["keys"])]])
        else:
            accounts.append([ident, "ring", [(k, default_niche(k)) for k in other_keys(side, ident)]])
    return [s["outer"]["kind"], accounts]


def materialise(side, state):
    kind, accounts = state
    return kind, [(i, k, [(key, value(side, key, n)) for key, n in entries]) for i, k, entries in accounts]


# ------------------------------------------------------------------ independent reading of 0x2d2f510 and 0x2d2d020

def demote(entry, limit, mut):
    """A quantity tree below `limit` rows becomes a ring; collection stops at the first absent value."""
    if entry[1] == "tree" and len(entry[2]) < limit:
        entry[1] = "ring"
        if "collect_past_absent" not in mut:
            cut = next((i for i, (_, n) in enumerate(entry[2]) if n == 2), len(entry[2]))
            del entry[2][cut:]


def spec_first(state, case, mut):
    """0x2d2f510 on side one; returns the removed (key, niche) or None and updates `state`."""
    kind, accounts = state
    target, key = case["target"], case["key"]
    # 0x2db1cb0: an account tree below 32 becomes a ring before the search (0x2db1cdd).
    if kind == "tree" and "no_entry_demotion" not in mut and len(accounts) < (33 if "entry_demote_at_33" in mut else 32):
        kind = "ring"
    found = [a for a in accounts if a[0] == target]
    # A ring miss at 64 or more accounts becomes a tree (0x2db1dae).
    if kind == "ring" and not found and "no_promotion" not in mut and len(accounts) >= (
            63 if "promote_at_63" in mut else 64):
        kind = "tree"
    state[0] = kind
    if not found:
        return None
    entry = found[0]
    keys = [k for k, _ in entry[2]]
    removed = entry[2].pop(keys.index(key)) if key in keys else None
    if "no_store_demotion" not in mut:
        demote(entry, 32, mut)
    hit = removed is not None
    if removed is not None and removed[1] == 2 and "absent_is_value" not in mut:
        removed = None
    if not entry[2] and "keep_empty_account" not in mut and (hit or "no_erase_on_miss" not in mut):
        accounts.remove(entry)  # 0x2424e80, no demotion afterwards
        if "demote_after_erase" in mut and kind == "tree" and len(accounts) < 32:
            state[0] = "ring"
    return removed


def spec_second(state, case):
    """Second store of 0x2d2d020 (see RE-004-node115-spot-quantity-removal-replay)."""
    kind, accounts = state
    found = [a for a in accounts if a[0] == case["target"]]
    if not found:
        return ("err",)
    entry = found[0]
    keys = [k for k, _ in entry[2]]
    if entry[1] == "ring" and case["key"] not in keys:
        return ("err",)
    removed = entry[2].pop(keys.index(case["key"])) if case["key"] in keys else None
    demote(entry, 32, ())
    if removed is None or removed[1] == 2:
        return ("err",)
    if not entry[2]:
        accounts.remove(entry)
        if kind == "tree" and len(accounts) < 32:
            state[0] = "ring"
    return ("two", value(2, *removed))


def spec(case, whole, mut=frozenset()):
    states = {side: initial(case, side) for side in (1, 2)}
    removed = spec_first(states[1], case, mut)
    if removed is not None:
        result = ("one", value(1, *removed))
    elif whole:
        result = spec_second(states[2], case)
    else:
        result = ("none",)
    return result, tuple(materialise(side, states[side]) for side in (1, 2))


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


def build_side(mem, blocks, case, side):
    region, stride = REGIONS[side], 8 + VALUE_SIZE[side]
    rings, nodes = Bump(*region["rings"]), Bump(*region["nodes"])
    s = case["sides"][side]
    descriptors = []
    accounts = initial(case, side)[1]
    for ident, kind, entries in accounts:
        if ident == case["target"] and s["store"] is not None:
            st = s["store"]
            if kind == "tree":
                items = iter([(k.to_bytes(8, "little"), value(side, k, n)) for k, n in entries])
                root = 0 if st["shape"] is None else write_tree(mem, nodes, STORE_LAYOUT[side], st["shape"], items)
                descriptors.append(struct.pack("<QQQQ", TREE_TAG, root, st["height"], len(entries)))
                continue
            cap, head = st["cap"], st["head"]
        else:
            cap = len(entries) + ident % 2
            head = ident % cap if cap else 0
        ptr = rings.take(stride * cap) if cap else 8
        if cap:
            blocks[ptr] = stride * cap
        for i, (k, n) in enumerate(entries):
            at = ptr + stride * ((head + i) % cap)
            mem.write(at, 8, k)
            mem.put_bytes(at + 8, value(side, k, n))
        descriptors.append(struct.pack("<QQQQ", cap, ptr, head, len(entries)))
    outer = s["outer"]
    pairs = [(account(ident), d) for (ident, _, _), d in zip(accounts, descriptors)]
    if outer["kind"] == "ring":
        cap, head = outer["cap"], outer["head"]
        ptr = region["outer_ring"] if cap else 8
        for i, (acct, d) in enumerate(pairs):
            mem.put_bytes(ptr + 0x38 * ((head + i) % cap), acct + b"\x5a" * 4 + d)
        if cap:
            blocks[ptr] = 0x38 * cap
        words = (cap, ptr, head, len(pairs))
    else:
        root = 0 if outer["shape"] is None else write_tree(
            mem, Bump(*region["outer_nodes"]), ACCOUNT_LAYOUT, outer["shape"], iter(pairs))
        words = (TREE_TAG, root, outer["height"], len(pairs))
    for k, word in enumerate(words):
        mem.write(OWNER + SIDE_AT[side] + 8 * k, 8, word)


def read_ring(words, stride):
    cap, ptr, head, length = words
    require(length <= cap and (cap == 0 or head < cap), "ring length and head within capacity")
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

    if root == 0:
        require(length == 0, "empty-root tree length")
        return found, live
    walk(root, height, 0, 0)
    require(len(found) == length, "tree length %d vs %d" % (len(found), length))
    return found, live


def read_store(mem, at, side):
    words = struct.unpack("<QQQQ", mem.bytes_at(at, 32))
    size = VALUE_SIZE[side]
    if words[0] == TREE_TAG:
        rows, live = read_tree(mem, STORE_LAYOUT[side], words[1], words[2], words[3])
        return "tree", [(mem.read(k, 8), mem.bytes_at(v, size)) for k, v in rows], live
    rows = read_ring(words, 8 + size)
    return "ring", [(mem.read(r, 8), mem.bytes_at(r + 8, size)) for r in rows], [words[1]] if words[0] else []


def read_side(mem, side):
    words = struct.unpack("<QQQQ", mem.bytes_at(OWNER + SIDE_AT[side], 32))
    if words[0] == TREE_TAG:
        rows, live = read_tree(mem, ACCOUNT_LAYOUT, words[1], words[2], words[3])
        pairs, kind = [(mem.bytes_at(k, 20), v) for k, v in rows], "tree"
    else:
        pairs = [(mem.bytes_at(r, 20), r + 0x18) for r in read_ring(words, 0x38)]
        live, kind = [words[1]] if words[0] else [], "ring"
    accounts = []
    for acct, at in pairs:
        ident = int.from_bytes(acct[12:16], "big")
        require(acct == account(ident), "account bytes")
        skind, entries, slive = read_store(mem, at, side)
        live += slive
        accounts.append((ident, skind, entries))
    return (kind, accounts), live, words


def list_nodes(mem):
    """B-tree nodes build() wrote, read back from the image before the call."""
    nodes = []
    for side in (1, 2):
        words = struct.unpack("<QQQQ", mem.bytes_at(OWNER + SIDE_AT[side], 32))
        if words[0] == TREE_TAG:
            rows, live = read_tree(mem, ACCOUNT_LAYOUT, words[1], words[2], words[3])
            nodes += live
            stores = [v for _, v in rows]
        else:
            stores = [r + 0x18 for r in read_ring(words, 0x38)]
        for at in stores:
            sw = struct.unpack("<QQQQ", mem.bytes_at(at, 32))
            if sw[0] == TREE_TAG:
                nodes += read_tree(mem, STORE_LAYOUT[side], sw[1], sw[2], sw[3])[1]
    return nodes


# ------------------------------------------------------------------ interpreter

def machine(image, statics, patches=None):
    m = x.Machine(image, patches)
    m.memory.statics.update(statics)
    m.real = frozenset(REAL)
    return m


def prepare(m, case):
    """Lay out memory and install the stubs; returns the live blocks and the allocator log."""
    mem = m.memory
    mem.reset(USED)
    blocks = {}
    mem.put_bytes(OWNER, OWNER_FILL)
    for side in (1, 2):
        build_side(mem, blocks, case, side)
    mem.put_bytes(ACCT, account(case["target"]))
    heap = Bump(*ALLOC_REGION)
    log = {"alloc": [], "free": []}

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

    m.calls = {target: halt(name) for target, name in HALTS.items()}
    m.slots = {IMPORTS["memcmp"]: memcmp, IMPORTS["memcpy"]: copy, IMPORTS["memmove"]: copy, ALLOC: alloc, FREE: free}
    m.slots.update({target: halt(name) for target, name in HALTS.items()})
    for addr in list_nodes(mem):
        blocks[addr] = None
    return blocks, log


def finish(mem, blocks):
    states, words = [], {}
    for side in (1, 2):
        state, live, words[side] = read_side(mem, side)
        for ptr in live:
            if ptr != 8:
                require(ptr in blocks, "live block %#x was freed or never existed" % ptr)
        states.append(state)
    fill = mem.bytes_at(OWNER, 0x80)
    require(fill[:0x18] == OWNER_FILL[:0x18] and fill[0x58:] == OWNER_FILL[0x58:], "owner outside both maps changed")
    return tuple(states), words


def interpret(m, case, whole):
    """0x2d2d020 (whole) or 0x2d2f510 from its entry, called with (out, owner, account, key)."""
    mem = m.memory
    blocks, log = prepare(m, case)
    rax = m.run(FN if whole else FIRST, {x.RDI: OUT, x.RSI: OWNER, x.RDX: ACCT, x.RCX: case["key"]})
    states, words = finish(mem, blocks)
    out = mem.bytes_at(OUT, 0x78)
    if not whole:
        result = ("none",) if out[8] == 2 else ("one", out[:88])
    else:
        require(rax == OUT, "returns the out pointer")
        if out[0] == 1:
            require(out[16:18] == (212).to_bytes(2, "little"), "error code")
            result = ("err",)
        elif out[8] == 1:
            require(out[:8] == bytes(8), "Ok tag")
            result = ("two", out[16:120])
        else:
            require(out[:16] == bytes(16), "Ok tag and side one")
            result = ("one", out[16:104])
    return result, states, log, words


# ------------------------------------------------------------------ static checks

def relocation_names(image):
    dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
    names = {}
    for at, kind, _, sym in image.relocations():
        if kind == 6:  # R_X86_64_GLOB_DAT
            name_at = struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * sym)[0]
            start = dynstr["offset"] + name_at
            names[at] = bytes(image.blob[start:image.blob.index(b"\0", start)]).decode()
    return names


def closure(image, relative, imports):
    """Functions reachable from 0x2d2d020 through direct calls, tail jumps and RELATIVE slot calls, stopping at the
    stubs; every RIP-relative relocation slot their instructions read; and the slots they call through."""
    found, slots, called, edges, todo = {}, {}, set(), set(), [FN]
    stubs = set(HALTS) | {ALLOC, FREE}
    while todo:
        f = todo.pop()
        if f in found or f in stubs:
            continue
        start, end = image.exact_fde(f)
        require(start == f, "%#x starts an FDE" % f)
        found[f] = end
        for r in x.decode_range(image, start, end):
            targets = []
            if r.op == "call" or (r.op in ("jmp", "jcc") and not start <= r.target < end):
                targets.append(r.target)
            for operand in (r.a, r.b):
                if operand and operand[0] == "m" and operand[1] is None and operand[2] is None:
                    slot = operand[4]
                    if slot in relative:
                        slots[slot] = relative[slot]
                        if r.op in ("calli", "jmpi"):
                            called.add(slot)
                            targets.append(relative[slot])
                    elif slot in imports:
                        slots[slot] = imports[slot]
            for t in targets:
                edges.add(t)
                todo.append(t)
    return found, slots, called, edges


def static_checks(image):
    relative, imports = image.relative(), relocation_names(image)
    found, slots, called, edges = closure(image, relative, imports)
    require(found == REAL, "reachable set differs from REAL: extra %s, missing %s" % (
        sorted(hex(f) for f in set(found) - set(REAL)), sorted(hex(f) for f in set(REAL) - set(found))))
    require(all(t in REAL or t in HALTS or t in (ALLOC, FREE) for t in edges), "an edge leaves REAL and the stubs")
    statics = {}
    for slot, target in slots.items():
        if isinstance(target, str):
            require(target in IMPORTS, "unexpected import %s at %#x" % (target, slot))
            statics[slot] = IMPORTS[target]
        else:
            require(slot not in called or target in REAL or target in HALTS or target in (ALLOC, FREE),
                    "called slot %#x -> %#x" % (slot, target))
            statics[slot] = target
    for va, dest in CALLS:
        require(blob_at(image, va, 1) == b"\xe8", "call opcode %#x" % va)
        require(va + 5 + struct.unpack("<i", blob_at(image, va + 1, 4))[0] == dest, "call %#x" % va)
    for va, want in ANCHORS:
        require(blob_at(image, va, len(want) // 2).hex() == want, "anchor %#x" % va)
    for patch in PATCHES.values():
        for va in patch:
            require(any(a <= va < a + len(w) // 2 for a, w in ANCHORS), "patch %#x inside an anchor" % va)
    facts = {
        "fde": {hex(s): [hex(e), e - s, hashlib.sha256(blob_at(image, s, e - s)).hexdigest()]
                for s, e in sorted(REAL.items())},
        "functions": len(REAL), "bytes": sum(e - s for s, e in REAL.items()),
        "stub_edges": sorted(hex(t) for t in edges if t not in REAL),
        "slots": {hex(s): (t if isinstance(t, str) else hex(t)) for s, t in sorted(slots.items())},
        "calls": {hex(v): hex(d) for v, d in CALLS}, "anchors": len(ANCHORS)}
    return facts, statics


# ------------------------------------------------------------------ driver

def side_text(case, side):
    s = case["sides"][side]
    outer, st = s["outer"], s["store"]
    fields = ["r/%d/%d" % (outer["cap"], outer["head"]) if outer["kind"] == "ring" else
              "t/" + shape_text(outer["shape"]), ",".join("%x" % i for i in s["ids"]) or "-"]
    if st is None:
        fields += ["-", "-", "-"]
    else:
        fields += ["r/%d/%d" % (st["cap"], st["head"]) if st["kind"] == "ring" else "t/" + shape_text(st["shape"]),
                   "%d/%x/%x" % (len(st["keys"]), st["base"], st["step"]),
                   "-" if st["absent"] is None else str(st["absent"])]
    return fields


def final_text(case, side, state):
    kind, accounts = state
    target = [a for a in accounts if a[0] == case["target"]]
    held = case["target"] in case["sides"][side]["ids"]
    tail = "gone" if held and not target else ("-" if not target else "%s%d" % (target[0][1][0], len(target[0][2])))
    return ["%s/%d/%s" % (kind[0], len(accounts), tail), "%016x" % digest(side, kind, accounts)]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cases", type=int, default=1200)
    parser.add_argument("--seed", type=int, default=3908)
    parser.add_argument("--check", action="store_true", help="compare with the committed vectors and records")
    args = parser.parse_args()
    image = x.load_image()
    require(hashlib.sha256(image.blob).hexdigest() == TARGET, "target digest")
    facts, statics = static_checks(image)
    rng = random.Random(args.seed)
    cases = review_cases() + [make_case(rng) for _ in range(args.cases)]
    first_m, whole_m = machine(image, statics), machine(image, statics)
    first_native, lines, kinds, review = [], [], {}, {}

    def count(name, flag=True):
        kinds[name] = kinds.get(name, 0) + bool(flag)

    for i, case in enumerate(cases):
        first = interpret(first_m, case, False)
        require(first[:2] == spec(case, False), "case %d: first store differs from the reading" % i)
        whole = interpret(whole_m, case, True)
        require(whole[:2] == spec(case, True), "case %d: 0x2d2d020 differs from the reading" % i)
        require(whole[1][0] == first[1][0], "case %d: side one differs between the two entries" % i)
        first_native.append(first[:2])
        before = [initial(case, side) for side in (1, 2)]
        after = whole[1]
        if "name" in case:
            review[case["name"]] = {"result": whole[0][0], "side_one_before": [before[0][0], len(before[0][1])],
                                    "side_one_after": [after[0][0], len(after[0][1])],
                                    "side_one_words_after": [hex(w) if w == TREE_TAG else w for w in whole[3][1]],
                                    "frees": len(whole[2]["free"]), "side_two_unchanged":
                                        after[1] == materialise(2, before[1])}
            continue
        s1 = case["sides"][1]
        held = case["target"] in s1["ids"]
        count("result/" + whole[0][0])
        count("side_one/" + s1["outer"]["kind"])
        count("side_one/account_held", held)
        count("side_one/account_tree_demoted", before[0][0] == "tree" and after[0][0] == "ring")
        count("side_one/account_ring_promoted", before[0][0] == "ring" and after[0][0] == "tree")
        count("side_one/account_erased", held and case["target"] not in [a[0] for a in after[0][1]])
        count("side_one/account_erased_after_miss", held and first[0][0] == "none" and
              case["target"] not in [a[0] for a in after[0][1]])
        count("side_one/store_tree_demoted", held and s1["store"]["kind"] == "tree" and
              any(a[0] == case["target"] and a[1] == "ring" for a in after[0][1]))
        count("side_one/tree_below_32_kept_after_erase", after[0][0] == "tree" and len(after[0][1]) < 32)
        count("side_one/changed_on_212", whole[0][0] == "err" and after[0] != materialise(1, before[0]))
        s2 = case["sides"][2]
        lookup_miss = whole[0][0] == "err" and (case["target"] not in s2["ids"] or (
            s2["store"]["kind"] == "ring" and case["key"] not in s2["store"]["keys"]))
        count("side_two/account_or_ring_miss", lookup_miss)
        count("side_two/account_or_ring_miss_unchanged", lookup_miss and after[1] == materialise(2, before[1]))
        count("side_two/changed_on_212", whole[0][0] == "err" and after[1] != materialise(2, before[1]))
        count("allocations", len(whole[2]["alloc"]))
        count("frees", len(whole[2]["free"]))
        lines.append("\t".join(side_text(case, 1) + side_text(case, 2) + [
            "%x" % case["target"], "%x" % case["key"], whole[0][0]] + final_text(case, 1, after[0]) +
            final_text(case, 2, after[1])))
    require(all(v["side_two_unchanged"] for v in review.values()), "review fixtures leave side two unchanged")
    require(kinds["side_two/account_or_ring_miss"] == kinds["side_two/account_or_ring_miss_unchanged"],
            "an account or ring-key miss on side two changes side two")
    reached, gaps = {}, {}
    for start, end in sorted(REAL.items()):
        rows = x.decode_range(image, start, end)
        seen = [r.va in first_m.seen or r.va in whole_m.seen for r in rows]
        reached[hex(start)] = [sum(r.size for r, hit in zip(rows, seen) if hit), end - start]
        if start in (FIRST, ENTRY):
            spans = []
            for r, hit in zip(rows, seen):
                if hit:
                    continue
                if spans and spans[-1][1] == r.va:
                    spans[-1][1] = r.next
                else:
                    spans.append([r.va, r.next])
            gaps[hex(start)] = [[hex(a), hex(b)] for a, b in spans]
    controls = {}
    for name, patch in PATCHES.items():
        pm = machine(image, statics, patch)
        changed = errors = 0
        for i, case in enumerate(cases):
            try:
                changed += interpret(pm, case, False)[:2] != first_native[i]
            except (Exception, SystemExit):  # noqa: BLE001  a patch may break an invariant check
                errors += 1
        require(changed + errors > 0, "patch %r changes no result" % name)
        controls["patch: " + name] = [changed, errors]
    for mut in MUTANTS:
        changed = sum(spec(case, False, {mut}) != first_native[i] for i, case in enumerate(cases))
        require(changed > 0, "mutant %s changes nothing" % mut)
        controls["spec: " + mut] = changed
    header = ("# RE-004 #3908 vectors from machine replay of #115 0x2d2d020 from its entry with the first store 0x2d2f510 "
              "real (see\n# research/work-items/RE-004-node115-spot-quantity-first-store-replay). Columns 1-5 describe "
              "side one (owner +0x38), 6-10\n# side two (owner +0x18): account map shape, account ids, then the target "
              "store's shape, count/base/step and absent index.\n# Account id i is bytes c0ffee, 9 x 0x11, i as u32 BE, "
              "then (7i + j) & 0xff. Side-one values: 88 bytes, byte j =\n# (5k + 11j + (k >> 7)) & 0xff, byte 8 the "
              "niche. Side-two values: 104 bytes, byte j = (7k + 13j + (k >> 9)) & 0xff,\n# byte 34 the niche. The "
              "niche is (k >> 1) & 1, or 2 at index `absent`. Other accounts hold a ring: side one (id + 1) % 3\n# keys "
              "0x1000 id + 0x801 + j, side two id % 3 keys 0x1000 id + 1 + j. result: one (side one), two (side two) "
              "or err\n# (212). final: account map kind/accounts/target store (kind+len, gone, -); digest: FNV-1a 64 of "
              "that side's\n# logical state (verify.py digest()).\n"
              "outer1\tids1\tstore1\tkeys1\tabsent1\touter2\tids2\tstore2\tkeys2\tabsent2\ttarget\tkey\tresult\t"
              "final1\tdigest1\tfinal2\tdigest2\n")
    text = header + "\n".join(lines) + "\n"
    records = {"target": TARGET, "seed": args.seed, "static": facts,
               "replay": {"cases": len(cases) - len(review), "vectors": len(lines), "review_fixtures": review,
                          "coverage": dict(sorted(kinds.items())), "functions_interpreted_bytes": reached,
                          "first_store_bytes": reached[hex(FIRST)], "entry_bytes": reached[hex(ENTRY)],
                          "uninterpreted": gaps,
                          "controls": controls, "vectors_sha256": hashlib.sha256(text.encode()).hexdigest()}}
    out = json.dumps(records, indent=1, sort_keys=True) + "\n"
    if args.check:
        require(TSV.read_text() == text, "vectors differ from the committed file")
        require(RECORDS.read_text() == out, "records differ from the committed file")
        print("verify: committed vectors and records reproduced")
    else:
        TSV.write_text(text)
        RECORDS.write_text(out)
    summary = {k: v for k, v in records["replay"].items() if k != "functions_interpreted_bytes"}
    summary["unreached"] = [f for f, (got, _) in reached.items() if got == 0]
    print(json.dumps(summary, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
