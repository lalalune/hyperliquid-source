#!/usr/bin/env python3
"""RE-004 #3913: what the #115 spot fill writer 0x3c10000 does to the fee ledger and the volume maps.

Reads the pinned ELF only; the binary is never executed.

1. Static: FDE extents; the record build 0x3c1095f..0x3c10bc9 passes spot side +0x98/+0xa0/+0xa8
   to the distributor 0x3c1ae50 with no scaler call; the spot fee pass 0x3c0e500 copies 0x88 bytes
   into fill +0x160 = side 1 +0x38 (0x3c0ef8c) and the writer reads side +0x38..+0xbf with the
   quote layout of 0x3c15ba0 (kind, referral, builder, debit, rebate, trial).
2. Interpreted with tools/x86_115.py: 0x3c10000(spot state A, fill, side, fee state) from entry
   to return. Target code: the writer, the price conversion 0x434f660, the mode reader 0x3d4e450
   and its token test 0x3c07600 (slot 0x64e4ec8), the distributor 0x3c1ae50, the credit
   0x3c1a250, the ledger entries 0x3cd7aa0/0x3f14bc0 and their B-tree code, the day-window code
   0x3cd6230/0x3f18230/0x3cd2dd0/0x3f163b0 and the B-tree searches inlined in the writer, on
   real leaf nodes. Hooked (argument-checked): the fee-state user map (hash 0x4717440 with keys
   at state +0xe8/+0xf0, probe 0x3ee6280, entries 0x4717c50/0x4718060, occupied entries only),
   the spot user-volume map at A+0x370 (hash with A+0x3a8/+0x3b0 on the 20-byte user, probe
   0x3ee69c0 at A+0x388 with the entries A+0x378/+0x380, entry 0x4717fb0, occupied entries
   only), the allocator slots,
   memcpy/memmove/memset/memcmp, the report slot 0x64e4ea8 (logged) and the panic slots.

Every case must equal the independent model below in the ledgers of every user (kind, rows, six
words), the second map at state +0x138, each volume value (+0x40, +0x48 and its day window at
+0x20), the exchange window at A+0x4d0 and the report Locations in order. One-byte mutations of
the writer must each change an observation.

    python3 -B research/work-items/RE-004-i3913-spot-fill-writer/verify.py [--write]

--write regenerates cases.tsv (read by the Rust test); without it the file must equal the
regenerated text.
"""

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / rel)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


lane = _load("i3913_lane", "RE-004-node115-volume-maker-lane-115/verify.py")
rl = _load("i3913_ledger", "RE-004-i3913-referral-ledger-writers/verify.py")

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
I64_MIN = 1 << 63
H = x.HEAP_BASE
F = rl.F                                   # fee state (H + 0x1000); second map at +0x138
VALUES = H + 0x2000                        # fee user values, 0x100 bytes each
A, FILL = H + 0x3000, H + 0x3800           # spot state (0x600 bytes), fill (0x290 bytes)
VOLS, VROWS, AGG_ROWS = H + 0x4000, H + 0x4400, H + 0x4C00
NODES, SPOT_ROWS, MAP58, TOKENS = H + 0x5000, H + 0x6100, H + 0x6200, H + 0x6800
FEE_KEYS, VOL_KEYS = (0x3333, 0x4444), (0x5555, 0x6666)
WRITER, DIST, CREDIT, CONVERT, MODE, TOKEN_TEST = 0x3C10000, 0x3C1AE50, 0x3C1A250, 0x434F660, 0x3D4E450, 0x3C07600
SPOT_PASS = 0x3C0E500
HASH, FEE_FIND, FEE_ENTRY, KEYED_ENTRY = 0x4717440, 0x3EE6280, 0x4717C50, 0x4718060
VOL_FIND, VOL_ENTRY = 0x3EE69C0, 0x4717FB0
LOC_ADD, LOC_SUB, LOC_VOL = 0x6487460, 0x6487478, 0x6493948
PANIC_SLOTS = rl.PANIC_SLOTS + (0x64DF6A0,)
DATE = lane.DATE
INDEX = 1                                  # spot index of the fill (row 1 of 2)

ALICE, BOB, REF, BUILDER, S1, S2 = (bytes([6]) * 20, bytes([0x16]) * 20, bytes([7]) * 20,
                                   bytes(range(0x90, 0xA4)), bytes(range(0xA0, 0xB4)),
                                   bytes(range(0xB0, 0xC4)))
USERS = (ALICE, BOB, REF, BUILDER, S1, S2)
SIDE_USERS = (ALICE, BOB)

FDES = {WRITER: 0x3C1128E, DIST: 0x3C1B378, CREDIT: 0x3C1A3EB, CONVERT: 0x434F789, MODE: 0x3D4E558,
        TOKEN_TEST: 0x3C077A0, SPOT_PASS: 0x3C0F56D}

# (VA, bytes, what the instruction does for the claim)
FACTS = [
    (0x3C0EF7F, "488db424b8000000", "spot fee pass: leaq 0xb8(%rsp),%rsi: the 0x88-byte record"),
    (0x3C0EF87, "ba88000000", "movl $0x88,%edx"),
    (0x3C0EF8C, "ff1576058d02", "callq *0x64df508 (memcpy) to rdi = fill +0x160 (0x3c0ef37): side 1 +0x38"),
    (0x3C0EF37, "498dbe60010000", "leaq 0x160(%r14),%rdi"),
    (0x3C105FF, "498d8e28010000", "writer: leaq 0x128(%r14),%rcx: side 1 at fill +0x128"),
    (0x3C10637, "4d8b6f38", "movq 0x38(%r15),%r13: side +0x38, the quote kind"),
    (0x3C1063B, "4983fd02", "cmpq $0x2,%r13"),
    (0x3C1063F, "0f84a8050000", "je 0x3c10bed: kind 2 skips the ledger credits and the record"),
    (0x3C10658, "807c240c00", "cmpb $0x0,0xc(%rsp): unclassified base token"),
    (0x3C1065D, "0f85f2010000", "jne 0x3c10855: only the own credit"),
    (0x3C10663, "498baf98000000", "movq 0x98(%r15),%rbp: debit (quote +0x60)"),
    (0x3C1066F, "492b4740", "subq 0x40(%r15),%rax: - referral (quote +0x08)"),
    (0x3C1068F, "498b4f78", "movq 0x78(%r15),%rcx: builder amount (quote +0x40)"),
    (0x3C10696, "0f86ad000000", "jbe 0x3c10749: no credit unless the fee exceeds the builder amount"),
    (0x3C1082F, "488b542448", "movq 0x48(%rsp),%rdx: ledger key = spot row +0x08"),
    (0x3C10834, "e86772 0c00".replace(" ", ""), "callq 0x3cd7aa0: counterparty cell"),
    (0x3C10847, "4803 4c2410".replace(" ", ""), "addq 0x10(%rsp),%rcx: word V += scaled volume"),
    (0x3C1093E, "e85d710c00", "callq 0x3cd7aa0: own cell"),
    (0x3C1095F, "498baf98000000", "movq 0x98(%r15),%rbp: record +0x60 = quote +0x60"),
    (0x3C10966, "498bbfa0000000", "movq 0xa0(%r15),%rdi: record +0x68 = quote +0x68"),
    (0x3C1096D, "41f6c501", "testb $0x1,%r13b: the record flag is the kind's low bit"),
    (0x3C10AA0, "498b8fa8000000", "movq 0xa8(%r15),%rcx: record +0x70 = quote +0x70, unscaled"),
    (0x3C10BA7, "48898c2438010000", "movq %rcx,0x138(%rsp)"),
    (0x3C10BB7, "488d8c24c8000000", "leaq 0xc8(%rsp),%rcx: the record"),
    (0x3C10BC9, "e882a20000", "callq 0x3c1ae50 (no 0x46a6860 in the FDE)"),
    (0x3C10C7A, "4881bc245801000040420f00", "cmpq $0xf4240,0x158(%rsp): scaled volume below 1e6"),
]

CONTROLS = [
    (0x3C1063E, 0x02, 0x03, "writer: kind 2 no longer skips the credits"),
    (0x3C1065E, 0x85, 0x84, "writer: classified test inverted"),
    (0x3C10666, 0x98, 0xA0, "writer: fee test reads the rebate"),
    (0x3C10AA3, 0xA8, 0xA0, "writer: record +0x70 from the rebate"),
    (0x3C1084B, 0x10, 0x18, "writer: counterparty V gains the raw volume"),
    (0x3C10955, 0x10, 0x18, "writer: own V gains the raw volume"),
    (0x3C1096F, 0xC5, 0xC4, "writer: record flag from r12b"),
    (0x3C10C82, 0x40, 0x41, "writer: volume threshold 1e6 + 1"),
    (0x3C102EE, 0x02, 0x03, "writer: mode 1 divides by 10"),
]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def raw(image, va, count):
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


def f64_bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def f64_at(image, va):
    return struct.unpack("<d", raw(image, va, 8))[0]


# ---------------------------------------------------------------- quote records

def side_record(kind, debit, rebate, trial, referral=None, builder=None):
    """0x88 bytes in the quote layout (side +0x38..+0xbf): +0 kind, +8 referral amount, +0x10
    referrer; +0x28 builder rows (capacity or i64::MIN, pointer, length), +0x40 amount, +0x48
    builder; +0x60 debit, +0x68 rebate, +0x70 trial. The row pointer is patched in by the fixture."""
    rec = bytearray(b"\xcc" * 0x88)
    struct.pack_into("<Q", rec, 0, kind)
    if referral:
        struct.pack_into("<Q20s", rec, 8, referral[1], referral[0])
    if builder:
        shares, amount, address = builder
        struct.pack_into("<QQQQ20s", rec, 0x28, len(shares), 0, len(shares), amount, address)
    else:
        struct.pack_into("<Q", rec, 0x28, I64_MIN)
    struct.pack_into("<QQQ", rec, 0x60, debit, rebate, trial)
    return bytes(rec)


# ---------------------------------------------------------------- spot state

# Token decimals rows (0x158 bytes): +0x48 one byte, +0x49 another; 0x434f660 divides by 10^(b - a).
DECIMALS = {0: (6, 6), 5: (2, 8), 9: (4, 6), 12: (3, 3), 13: (3, 3)}
QUOTE_SET = (5, 13)                          # A+0x350: quote tokens priced through 0x434f660
BASE_SET = (12,)                           # A+0x338: base tokens valued by the A+0x298 entry
PRICES = {0: 1, 5: 3, 9: 11, 12: 250, 13: 1000} # A+0x2a0 B-tree map (A+0x298 = i64::MIN)
FACTOR = 0.4                               # A+0x1c8


def default_spot():
    return {"base": 9, "quote": 0, "set210": (), "map58": None, "mode1": (), "sz": 1_234_567, "px": 2_500_000,
            "marker": 0, "date": DATE}


def spot(**given):
    out = default_spot()
    out.update(given)
    return out


def leaf_set(mem, at, keys):
    mem.put_bytes(at, bytes(0xC0))
    for i, k in enumerate(sorted(keys)):
        mem.write(at + 8 + 8 * i, 8, k)
    mem.write(at + 0x62, 2, len(keys))


def leaf_map(mem, at, pairs):
    mem.put_bytes(at, bytes(0xC0))
    for i, (k, v) in enumerate(sorted(pairs.items())):
        mem.write(at + 8 + 8 * i, 8, k)
        mem.write(at + 0x60 + 8 * i, 8, v)
    mem.write(at + 0xBA, 2, len(pairs))


def put_spot(mem, s):
    mem.put_bytes(A, bytes(0x600))
    w = mem.write
    rows = [(1, 0), (s["base"], s["quote"])]
    for i, (b, q) in enumerate(rows):
        mem.put_bytes(SPOT_ROWS + 32 * i, struct.pack("<QQ16s", b, q, b"\xdd" * 16))
    w(A + 0x18, 8, SPOT_ROWS)
    w(A + 0x20, 8, len(rows))
    for t, (a, b) in DECIMALS.items():
        row = TOKENS + 0x158 * t
        mem.put_bytes(row, bytes(0x158))
        w(row + 0x48, 1, a)
        w(row + 0x49, 1, b)
    w(A + 0x30, 8, TOKENS)                 # meta +0x20
    w(A + 0x38, 8, 16)                     # meta +0x28
    nodes = iter(range(NODES, NODES + 0x800, 0xC0))
    for at, keys in ((A + 0x350, QUOTE_SET), (A + 0x338, BASE_SET), (A + 0x210, s["set210"]),
                     (A + 0x300, s["mode1"])):
        if keys:
            node = next(nodes)
            leaf_set(mem, node, keys)
            w(at, 8, node)
        w(at + 8, 8, 0)                    # height 0
    w(A + 0x2F8, 8, I64_MIN)               # meta +0x2e8: B-tree form
    node = next(nodes)
    leaf_map(mem, node, PRICES)
    w(A + 0x298, 8, I64_MIN)
    w(A + 0x2A0, 8, node)
    w(A + 0x2A8, 8, 0)
    w(A + 0x1C8, 8, f64_bits(FACTOR))
    if s["map58"] is not None:             # one-entry map: (hash, key, value) rows; A+0xf8 = 0
        mem.put_bytes(MAP58, struct.pack("<3Q", 0xABAB, s["map58"], 0x77))
        w(A + 0x60, 8, MAP58)
        w(A + 0x68, 8, 1)
    w(A + 0x3A8, 8, VOL_KEYS[0])
    w(A + 0x3B0, 8, VOL_KEYS[1])
    lane.put_window(mem, A + 0x4D0, AGG_ROWS, lane.AGG_WINDOW, 1)
    if s.get("sat"):
        saturate(mem, AGG_ROWS, lane.AGG_WINDOW[0], s["sat"])


VOL_WINDOW = (6, 4, (DATE - 1, DATE))


def vol_slot(user):
    return USERS.index(user)


def saturate(mem, rows_at, cap, margin):
    for i in range(cap):
        mem.write(rows_at + 24 * i + 8, 8, U64 - margin)
        mem.write(rows_at + 24 * i + 16, 8, U64 - margin)


def put_volumes(mem, sat=0):
    """sat: 0, or the margin below u64::MAX of every volume word."""
    for user in SIDE_USERS:
        k = vol_slot(user)
        at = VOLS + 0x60 * k
        mem.put_bytes(at, bytes(0x60))
        lane.put_window(mem, at + 0x20, VROWS + 0x100 * k, VOL_WINDOW, 3 + k)
        mem.write(at + 0x40, 8, U64 - sat if sat else 10_000 + 100 * k)
        mem.write(at + 0x48, 8, U64 - sat if sat else 20_000 + 100 * k)
        if sat:
            saturate(mem, VROWS + 0x100 * k, VOL_WINDOW[0], sat)


def read_volumes(mem):
    out = {}
    for user in SIDE_USERS:
        at = VOLS + 0x60 * vol_slot(user)
        out[user] = (mem.read(at + 0x40, 8), mem.read(at + 0x48, 8), lane.read_window(mem, at + 0x20))
    return out


# ---------------------------------------------------------------- ledgers

def rows_of(keys, base):
    return [(k, tuple((base * 1_000 + k * 10 + w) for w in range(6))) for k in keys]


def deque(keys, cap, head=0, base=1):
    return {"kind": "deque", "rows": rows_of(keys, base), "cap": cap, "head": head}


def tree(keys, leaves, base=1):
    return {"kind": "tree", "rows": rows_of(keys, base), "leaves": leaves}


EMPTY = {"kind": "deque", "rows": [], "cap": 0, "head": 0}
EVEN = lambda n: [2 * i for i in range(n)]  # noqa: E731


def ledgers(**given):
    out = {u: EMPTY for u in USERS}
    names = {"alice": ALICE, "bob": BOB, "ref": REF, "builder": BUILDER, "s1": S1, "s2": S2}
    for name, spec in given.items():
        out[names[name]] = spec
    return out


def with_words(spec, key, words):
    return dict(spec, rows=[(k, words if k == key else w) for k, w in spec["rows"]])


SHARES = {}


def cases():
    t0 = deque([0, 3], 4, 1)
    tq = deque([0, 5], 4, 3)
    rec1 = side_record(1, 1_000, 30, 200, (REF, 70))
    out = [
        # label, side, spot state, side record, ledgers
        ("unclassified kind 0: own V only", 0, spot(), side_record(0, 900, 0, 5), ledgers(alice=t0)),
        ("unclassified kind 1 referral", 0, spot(), rec1, ledgers(alice=t0, ref=deque([0], 2))),
        ("unclassified kind 2: volume only", 0, spot(), side_record(2, 500, 0, 40, (REF, 9)), ledgers(alice=t0)),
        ("unclassified side 1 adds the exchange window", 1, spot(), rec1, ledgers(bob=deque([0], 2))),
        ("unclassified side 1 kind 2", 1, spot(marker=1), side_record(2, 5, 0, 0), ledgers()),
        ("classified by A+0x210, fee above builder: both V", 0, spot(set210=(9,)), rec1, ledgers(alice=t0, bob=t0)),
        ("classified by the A+0x58 map, side 1", 1, spot(map58=9, marker=1), rec1, ledgers(alice=t0)),
        ("classified, fee net of referral at the builder amount: no V, no volume", 0, spot(set210=(9,)),
         side_record(1, 1_070, 0, 3, (REF, 70), ([], 1_000, BUILDER)), ledgers(alice=t0)),
        ("classified, fee one above the builder amount", 0, spot(set210=(9,)),
         side_record(1, 1_071, 0, 3, (REF, 70), ([], 1_000, BUILDER)), ledgers(alice=t0)),
        ("classified, referral above debit", 0, spot(set210=(9,)), side_record(1, 50, 0, 0, (REF, 70)), ledgers()),
        ("classified kind 2: nothing", 0, spot(set210=(9,)), side_record(2, 500, 0, 40), ledgers(alice=t0)),
        ("classified kind 0 builder rows", 1, spot(set210=(9,), marker=255),
         side_record(0, 5_000, 0, 250, None, ([(30_000, S1), (50_000, S2)], 1_000, BUILDER)), ledgers(alice=t0)),
        ("builder row above 1.01 skipped", 0, spot(),
         side_record(1, 5_000, 0, 250, (REF, 60), ([(101_001, S1), (20_000, S2)], 1_000, BUILDER)), ledgers()),
        ("empty builder list", 0, spot(), side_record(0, 5_000, 0, 250, None, ([], 400, BUILDER)), ledgers()),
        ("kind 3 counts as referred", 0, spot(), side_record(3, 1_000, 0, 10, (REF, 20)), ledgers(ref=deque([0], 2))),
        ("self referral", 0, spot(), side_record(1, 1_000, 0, 100, (ALICE, 50)), ledgers(alice=t0)),
        ("debit below rebate", 0, spot(), side_record(1, 10, 30, 0, (REF, 1)), ledgers(alice=t0)),
        ("V saturates", 0, spot(), side_record(0, 1, 0, 0), ledgers(alice=with_words(t0, 0, (U64 - 5, 2, 3, 4, 5, 6)))),
        ("T saturates", 0, spot(), side_record(0, 1, 0, 9), ledgers(alice=with_words(t0, 0, (1, 2, 3, 4, 5, U64 - 3)))),
        ("mode 1 (A+0x300) divides by 5", 0, spot(mode1=(9,)), side_record(0, 900, 0, 5), ledgers(alice=t0)),
        ("mode 1 and classified", 1, spot(mode1=(9,), set210=(9,)), rec1, ledgers()),
        ("mode 2 scales by A+0x1c8", 0, spot(map58=9), rec1, ledgers()),
        ("scaled below 1e6: raw total only", 0, spot(sz=3, px=100_000), side_record(0, 900, 0, 5), ledgers(alice=t0)),
        ("classified kind 0, fee at the builder amount: no V, no volume", 0, spot(set210=(9,)),
         side_record(0, 1_000, 0, 3, None, ([], 1_000, BUILDER)), ledgers(alice=t0)),
        ("volume words saturate", 1, spot(sat=7), side_record(2, 5, 0, 0), ledgers()),
        ("raw total saturates below 1e6", 0, spot(sat=1, mode1=(9,), sz=4, px=1_000_000), side_record(2, 5, 0, 0),
         ledgers()),
        ("counterparty V saturates", 0, spot(set210=(9,)), rec1,
         ledgers(bob=with_words(t0, 0, (U64 - 5, 2, 3, 4, 5, 6)))),
        ("classified, both users' volume words saturate", 0, spot(sat=7, set210=(9,)), rec1, ledgers()),
        ("scaled exactly 1e6", 0, spot(sz=4, px=250_000), side_record(0, 900, 0, 5), ledgers(alice=t0)),
        ("mode 1 pushes scaled below 1e6", 0, spot(mode1=(9,), sz=4, px=1_000_000), side_record(0, 9, 0, 5), ledgers()),
        ("new day appended", 0, spot(date=DATE + 1), side_record(0, 900, 0, 5), ledgers(alice=t0)),
        ("quote token 5 via 0x434f660 (10^6 divisor)", 0, spot(quote=5), side_record(0, 900, 0, 5), ledgers(alice=tq)),
        ("quote token 5 with the conversion overflowing", 0, spot(quote=5, sz=1 << 40, px=1 << 21),
         side_record(0, 900, 0, 5), ledgers(alice=tq)),
        ("quote token 13: converted value at the limit keeps the product", 0, spot(quote=13, sz=1 << 27, px=1 << 27),
         side_record(0, 900, 0, 5), ledgers()),
        ("quote token 13: failed conversion keeps the product", 0, spot(quote=13, sz=1 << 30, px=1 << 30),
         side_record(0, 900, 0, 5), ledgers()),
        ("unpriced quote token 12 valued by base 12", 0, spot(base=12, quote=12, sz=40_000, px=7_000),
         side_record(0, 900, 0, 5), ledgers()),
        ("unpriced quote token, unlisted base: zero volume", 0, spot(quote=12), side_record(1, 900, 0, 5, (REF, 1)),
         ledgers()),
        ("notional overflow gives zero", 0, spot(sz=1 << 40, px=1 << 30), side_record(0, 900, 0, 5), ledgers()),
        ("token among others, tree of 31 becomes a deque", 0, spot(quote=5), side_record(1, 2_000, 0, 300, (REF, 40)),
         ledgers(alice=tree(EVEN(31), [7, 7, 7, 7]), ref=deque([0, 5, 9], 8, 6))),
        ("deque of 64 becomes a tree", 1, spot(quote=5, set210=(9,)), rec1,
         ledgers(alice=deque(EVEN(64), 64, 10), bob=deque(EVEN(64), 64, 2))),
    ]
    return out


SHARES.update({
    "classified kind 0 builder rows": ((30_000, S1), (50_000, S2)),
    "builder row above 1.01 skipped": ((101_001, S1), (20_000, S2)),
})


# ---------------------------------------------------------------- run

class SpotFill(rl.Run):
    """0x3c10000(rdi = spot state A, rsi = fill, edx = side, rcx = fee state)."""

    def __init__(self, image, label, side, s, record, books, patches=None):  # noqa: C901
        m = x.Machine(image, patches)
        self.m = m
        mem = m.memory
        mem.reset(rl.USED)
        heap = rl.Heap(mem)
        self.side = side
        put_spot(mem, s)
        put_volumes(mem, s.get("sat", 0))
        mem.put_bytes(FILL, bytes(0x290))
        w = mem.write
        w(FILL + 0x250, 8, s["sz"])
        w(FILL + 0x258, 8, INDEX)
        w(FILL + 0x260, 8, s["px"])
        w(FILL + 0x278, 4, s["date"])
        w(FILL + 0x284, 1, s["marker"])
        for k in (0, 1):
            w(FILL + 0x128 * k + 0x38, 8, 2)
            mem.put_bytes(FILL + 0x128 * k + 0x100, SIDE_USERS[k])
        rec = bytearray(record)
        self.share_ptr, self.clones = None, []
        if struct.unpack_from("<Q", rec, 0x28)[0] != I64_MIN:
            count = struct.unpack_from("<Q", rec, 0x38)[0]
            ptr = heap.take(32 * max(count, 1), 8)
            self.share_ptr = ptr
            for i, (num, address) in enumerate(SHARES.get(label, ())):
                mem.put_bytes(ptr + 32 * i, struct.pack("<Q20s4s", num, address, b"\xee" * 4))
            struct.pack_into("<Q", rec, 0x30, ptr)
        mem.put_bytes(FILL + 0x128 * side + 0x38, bytes(rec))
        mem.put_bytes(F, bytes(0x200))
        w(F + 0xE8, 8, FEE_KEYS[0])
        w(F + 0xF0, 8, FEE_KEYS[1])
        mem.put_bytes(F + 0x138, struct.pack("<4Q", 0, 8, 0, 0))
        for i, user in enumerate(USERS):
            value = VALUES + 0x100 * i
            mem.put_bytes(value, bytes(0x100))
            spec = books[user]
            if spec["kind"] == "deque":
                rl.put_deque(mem, heap, value + 0xA0, spec["rows"], spec["cap"], spec.get("head", 0))
            else:
                rl.put_tree(mem, heap, value + 0xA0, spec["rows"], spec["leaves"])
        self.before = {u: rl.read_ledger(mem, VALUES + 0x100 * i + 0xA0) for i, u in enumerate(USERS)}
        self.vol_before = read_volumes(mem)
        self.agg_before = lane.read_window(mem, A + 0x4D0)
        self.fixture_blocks = dict(heap.blocks)
        self.heap_next = rl.ALLOC_LOW
        self.allocs, self.frees = {}, []
        self.calls, self.reports = [], []
        mem.statics.update(rl.got_values(image))
        for slot, mark, hook in ((rl.MEMCPY_SLOT, rl.MARK_COPY, self.on_copy),
                                 (rl.MEMMOVE_SLOT, rl.MARK_COPY, self.on_copy),
                                 (rl.MEMSET_SLOT, rl.MARK_SET, self.on_set), (rl.ALLOC_SLOT, rl.MARK_ALLOC, self.on_alloc),
                                 (rl.DEALLOC_SLOT, rl.MARK_DEALLOC, self.on_dealloc),
                                 (rl.REALLOC_SLOT, rl.MARK_REALLOC, self.on_realloc),
                                 (rl.REPORT_SLOT, rl.MARK_REPORT, self.on_report), (rl.MEMCMP_SLOT, rl.MARK_CMP, self.on_cmp)):
            mem.statics[slot] = mark
            m.slots[mark] = hook
        for slot in PANIC_SLOTS:
            mem.statics[slot] = rl.MARK_PANIC + (slot & 0xFFF)
            m.slots[rl.MARK_PANIC + (slot & 0xFFF)] = self.on_panic
        m.calls.update({rl.MEMCPY: self.on_copy, rl.MEMMOVE: self.on_copy, rl.MEMSET: self.on_set,
                        HASH: self.on_hash, FEE_FIND: self.on_fee_find, FEE_ENTRY: self.on_fee_entry,
                        KEYED_ENTRY: self.on_keyed_entry, VOL_FIND: self.on_vol_find, VOL_ENTRY: self.on_vol_entry})
        m.real = rl.Everything(set(m.calls))

    def user_at(self, address):
        key = self.m.memory.bytes_at(address, 20)
        require(key in USERS, "unknown user key %s" % key.hex())
        return USERS.index(key)

    def on_hash(self, m):
        keys = (m.regs[x.RDI], m.regs[x.RSI])
        if keys == VOL_KEYS:
            at = m.regs[x.RDX]
            user = USERS[self.user_at(at)]
            require(user in SIDE_USERS and m.memory.read(at + 20, 1) in (0, 1),
                    "volume key is a side user followed by its lane bit")
            self.calls.append(("volume hash", user.hex()))
            m.regs[x.RAX] = 0x8000 + vol_slot(user)
            return
        require(keys == FEE_KEYS, "hash keys are A+0x3a8/+0x3b0 or state +0xe8/+0xf0")
        i = self.user_at(m.regs[x.RDX])
        self.calls.append(("hash", i))
        m.regs[x.RAX] = 0x7000 + i

    def on_fee_find(self, m):
        require(m.regs[x.RDI] == F + 0xC8, "probe of state +0xc8")
        i = m.regs[x.RSI] - 0x7000
        require(0 <= i < len(USERS) and self.user_at(m.memory.read(m.regs[x.RDX], 8)) == i, "probe key")
        m.regs[x.RAX] = 0x9000 + i

    def entry_user(self, m):
        at = m.regs[x.RDI]
        words = [m.memory.read(at + 8 * k, 8) for k in range(3)]
        require(words[0] == 0 and words[1] == F + 0xB0 and 0x9000 <= words[2] < 0x9000 + len(USERS),
                "occupied entry of the state +0xb0 map")
        return words[2] - 0x9000

    def on_fee_entry(self, m):
        i = self.entry_user(m)
        self.calls.append(("entry", i))
        m.regs[x.RAX] = VALUES + 0x100 * i

    def on_keyed_entry(self, m):
        i = self.entry_user(m)
        require(self.user_at(m.regs[x.RSI]) == i, "keyed entry: key of the bucket")
        self.calls.append(("keyed entry", i))
        m.regs[x.RAX] = VALUES + 0x100 * i

    def on_vol_find(self, m):
        require(m.regs[x.RDI] == A + 0x388, "probe of A+0x388")
        k = m.regs[x.RSI] - 0x8000
        env = [m.memory.read(m.regs[x.RDX] + 8 * i, 8) for i in range(3)]
        require(env[1:] == [m.memory.read(A + 0x378, 8), m.memory.read(A + 0x380, 8)],
                "probe environment: key and the A+0x378 entries")
        require(0 <= k < len(USERS) and self.user_at(env[0]) == k, "volume probe key")
        m.regs[x.RAX] = 0xA000 + k

    def on_vol_entry(self, m):
        at = m.regs[x.RDI]
        words = [m.memory.read(at + 8 * k, 8) for k in range(3)]
        require(words[0] == 0 and words[1] == A + 0x370 and 0xA000 <= words[2] < 0xA000 + len(USERS),
                "occupied entry of the A+0x370 map")
        self.calls.append(("volume entry", words[2] - 0xA000))
        m.regs[x.RAX] = VOLS + 0x60 * (words[2] - 0xA000)

    def on_copy(self, m):
        if self.share_ptr is not None and m.regs[x.RSI] == self.share_ptr:
            self.clones.append((m.regs[x.RDI], m.regs[x.RDX]))
        super().on_copy(m)

    def run(self):
        mem = self.m.memory
        try:
            self.m.run(WRITER, {x.RDI: A, x.RSI: FILL, x.RDX: self.side, x.RCX: F})
            outcome = "ok"
        except rl.Panic:
            outcome = "panic"
        after = {u: rl.read_ledger(mem, VALUES + 0x100 * i + 0xA0) for i, u in enumerate(USERS)}
        leaked = [c for c in self.clones if c[0] not in self.frees or c[0] not in self.allocs]
        return {"outcome": outcome, "after": after, "second": rl.read_second(mem), "volumes": read_volumes(mem),
                "agg": lane.read_window(mem, A + 0x4D0), "reports": tuple(self.reports), "calls": tuple(self.calls),
                "leaked": leaked, "clones": tuple(self.clones)}


def run_case(image, case, patches=None):
    label, side, s, record, books = case
    run = SpotFill(image, label, side, s, record, books, patches)
    try:
        out = run.run()
    except (x.Halt, ValueError, x.EvidenceError) as error:
        out = {"outcome": "stopped " + type(error).__name__ + ": " + str(error)}
    out["before"], out["vol_before"], out["agg_before"] = run.before, run.vol_before, run.agg_before
    return out, run.m.seen


def run_all(image, patches=None):
    rows, seen = {}, set()
    for case in cases():
        rows[case[0]], s = run_case(image, case, patches)
        seen |= s
    return rows, seen


# ---------------------------------------------------------------- model

def convert(n, token, price):
    """0x434f660 as read: 10^(b - a) from the token row (token 0: 1); n * price / divisor, or on a
    product overflow (n / divisor) * price with the overflow bit as the failure flag."""
    a, b = DECIMALS[token] if token else (0, 0)
    div = 10 ** (b - a)
    product = n * price
    if product <= U64:
        return True, product // div
    second = (n // div) * price
    return second <= U64, second & U64


def mul_sat_zero(a, b):
    p = a * b
    return 0 if p > U64 or p > (1 << 63) - 2 else p


def volumes_of(image, s):
    base, quote = s["base"], s["quote"]
    if quote == 0 or quote in QUOTE_SET:
        n = mul_sat_zero(s["sz"], s["px"])
        ok, value = convert(n, quote, PRICES[quote])
        raw_v = value if ok and value < 0x28F5C28F5C28F5C else n
    elif base in BASE_SET:
        raw_v = mul_sat_zero(PRICES[base], s["px"])
    else:
        raw_v = 0
    classified = base in s["set210"] or s["map58"] == base
    if base in s["mode1"]:
        scaled = raw_v // 5
    elif classified:
        lo, hi, top = f64_at(image, 0x459808), f64_at(image, 0x459360), f64_at(image, 0x458E50)
        v = float(raw_v) * FACTOR
        v = min(max(v, lo), hi)
        scaled = (1 << 63) - 1 if v > top else max(int(v), 0)
    else:
        scaled = raw_v
    return raw_v, scaled, classified


def model(image, label, side, s, record, books, vol_before, agg_before):
    """Independent expectation; see the README for the rules and their addresses."""
    raw_v, scaled_v, classified = volumes_of(image, s)
    raw_usd, scaled_usd = raw_v // 1_000_000, scaled_v // 1_000_000
    key = s["quote"]
    kind = struct.unpack_from("<Q", record, 0)[0]
    tables = {u: [books[u]["kind"], {k: list(wd) for k, wd in books[u]["rows"]}] for u in USERS}
    second, reports = {}, []
    vols = {u: [v[0], v[1], {r[0]: [r[1], r[2]] for r in v[2][2]}] for u, v in vol_before.items()}
    agg = {r[0]: [r[1], r[2]] for r in agg_before[2]}
    own, other = SIDE_USERS[side], SIDE_USERS[1 - side]

    def cell(u):
        t = tables[u]
        if t[0] == "tree" and len(t[1]) < 32:
            t[0] = "deque"
        if t[0] == "deque" and key not in t[1] and len(t[1]) >= 64:
            t[0] = "tree"
        return t[1].setdefault(key, [0] * 6)

    def add(c, word, amount, loc=LOC_ADD):
        total = c[word] + amount
        if total > U64:
            reports.append(loc)
        c[word] = min(total, U64)

    ref_amount, ref_address = struct.unpack_from("<Q20s", record, 8)
    cap, _, count, b_amount, builder = struct.unpack_from("<QQQQ20s", record, 0x28)
    debit, rebate, trial = struct.unpack_from("<QQQ", record, 0x60)
    has_builder = cap != I64_MIN
    net = max(debit - ref_amount, 0) if kind & 1 else debit
    beyond = net > (b_amount if has_builder else 0)
    if kind != 2:
        if not classified:
            add(cell(own), 0, scaled_usd, LOC_VOL)
        elif beyond:
            add(cell(other), 0, scaled_usd, LOC_VOL)
            add(cell(own), 0, scaled_usd, LOC_VOL)
        add(cell(own), 5, trial)
        if kind & 1:
            n = debit - rebate
            if n < 0:
                reports.append(LOC_SUB)
                n = 0
            n -= trial
            if n < 0:
                reports.append(LOC_SUB)
                n = 0
            add(cell(own), 4, n)
            add(cell(own), 3, ref_amount)
            add(cell(ref_address), 1, ref_amount)

        def credit(u, p):
            if p == 0:
                return
            add(cell(u), 1, p)
            total = second.get((u, key), 0) + p
            if total > U64:
                reports.append(LOC_ADD)
            second[(u, key)] = min(total, U64)

        if has_builder and b_amount:
            remaining = b_amount
            for num, address in SHARES.get(label, ()):
                f = num / 100_000.0
                if not f <= 1.01:
                    continue
                p = f * float(b_amount)
                p = 0 if p != p or p <= 0 else (U64 if p >= 2.0 ** 64 else int(p))
                if p > remaining:
                    continue
                credit(address, p)
                remaining -= p
            credit(builder, remaining)

    def vadd(slot, i, amount):
        total = slot[i] + amount
        if total > U64:
            reports.append(LOC_VOL)
        slot[i] = min(total, U64)

    if not classified:
        keys = [(own, int(s["marker"] == side))]
    elif kind != 2 and beyond:
        keys = [(own, int(s["marker"] == side)), (other, int(s["marker"] != side))]
    else:
        keys = []
    for user, flag in keys:
        v = vols[user]
        if scaled_v >= 1_000_000:
            vadd(v, 0, scaled_usd)
            vadd(v, 1, raw_usd)
            day = v[2].setdefault(s["date"], [0, 0])
            vadd(day, flag, scaled_usd)
        else:
            vadd(v, 1, raw_usd)
    if (not classified and side != 0) or (classified and kind != 2 and beyond):
        day = agg.setdefault(s["date"], [0, 0])
        vadd(day, 0, scaled_usd)
        vadd(day, 1, raw_usd)
    return {"tables": tables, "second": second, "reports": reports, "vols": vols, "agg": agg,
            "raw": raw_v, "scaled": scaled_v, "classified": classified}


IMAGE = None


def check_rows(image, rows):
    for label, side, s, record, books in cases():
        row = rows[label]
        require(row["outcome"] == "ok", "%s: %s" % (label, row["outcome"]))
        want = model(image, label, side, s, record, books, row["vol_before"], row["agg_before"])
        require(row["reports"] == tuple(want["reports"]),
                "%s: reports %r, model %r" % (label, row["reports"], want["reports"]))
        for u in USERS:
            kind, rws, _ = row["after"][u]
            want_kind, table = want["tables"][u]
            require(kind == want_kind, "%s: %s kind %s, model %s" % (label, u.hex(), kind, want_kind))
            require(rws == tuple((k, tuple(table[k])) for k in sorted(table)),
                    "%s: %s rows %r differ from the model %r" % (label, u.hex(), rws, table))
        got_second = {(bytes.fromhex(u), k): a for u, inner in row["second"] for k, a in inner}
        require(got_second == want["second"], "%s: second map %r, model %r" % (label, got_second, want["second"]))
        for u, (t40, t48, window) in row["volumes"].items():
            w40, w48, wdays = want["vols"][u]
            got_days = {r[0]: [r[1], r[2]] for r in window[2]}
            require((t40, t48, got_days) == (w40, w48, wdays),
                    "%s: volume %s %r, model %r" % (label, u.hex(), (t40, t48, got_days), (w40, w48, wdays)))
        got_agg = {r[0]: [r[1], r[2]] for r in row["agg"][2]}
        require(got_agg == want["agg"], "%s: exchange window %r, model %r" % (label, got_agg, want["agg"]))
        require(not row["leaked"], "%s: the record's row clone is not freed %r" % (label, row["leaked"]))
        n_rows = len(SHARES.get(label, ()))
        require(len(row["clones"]) == (1 if n_rows else 0) and all(c[1] == 32 * n_rows for c in row["clones"]),
                "%s: one clone of the builder rows per record %r" % (label, row["clones"]))


# ---------------------------------------------------------------- static

def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(raw(image, va, len(data)) == data, "bytes at %#x (%s): %s" % (va, text, raw(image, va, len(data)).hex()))
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    calls = [i.op_str for i in md.disasm(raw(image, WRITER, FDES[WRITER] - WRITER), WRITER) if i.mnemonic == "call"]
    require("0x46a6860" not in calls and "0x3c1ae50" in calls, "the writer calls the distributor and not the scaler")
    return len(FDES), len(FACTS), len(calls)


# ---------------------------------------------------------------- output

def fmt_ledger(ledger):
    kind, rows, _ = ledger
    return kind + "/" + (",".join("%d:%s" % (k, ":".join(map(str, wd))) for k, wd in rows) or "-")


def fmt_vol(vols):
    out = []
    for user, (t40, t48, window) in sorted(vols.items()):
        days = ",".join("%d:%d:%d" % r for r in window[2])
        out.append("%s=%d:%d:%s" % (user.hex(), t40, t48, days))
    return ";".join(out)


def tsv(rows):
    lines = ["# RE-004-i3913-spot-fill-writer: 0x3c10000 run from entry to return",
             "# label, side, side 0 and side 1 users, base token, quote token (ledger key), classified (A+0x210 set / A+0x58 key), mode-1 set,"
             " sz (fill +0x250), px (fill +0x260), date (fill +0x278), marker (fill +0x284), raw volume, scaled volume,"
             " side record (0x88 bytes hex at side +0x38; row pointer 0), shares (numerator:address), reports,"
             " ledgers before and after (address=kind/key:V:U:C:r:F:T rows), second map (address:key:amount),"
             " volumes before and after (address=+0x40:+0x48:date:lane0:lane1 rows),"
             " exchange window before and after (date:lane0:lane1)"]
    for label, side, s, record, books in cases():
        row = rows[label]
        want = model(IMAGE, label, side, s, record, books, row["vol_before"], row["agg_before"])
        rec = bytearray(record)
        if struct.unpack_from("<Q", rec, 0x28)[0] != I64_MIN:
            struct.pack_into("<Q", rec, 0x30, 0)
        shares = ",".join("%d:%s" % (n, a.hex()) for n, a in SHARES.get(label, ())) or "-"
        classified = "set210" if s["set210"] else ("map58" if s["map58"] is not None else "-")
        before = ";".join("%s=%s" % (u.hex(), fmt_ledger(row["before"][u])) for u in USERS)
        after = ";".join("%s=%s" % (u.hex(), fmt_ledger(row["after"][u])) for u in USERS)
        second = ",".join("%s:%d:%d" % (u, k, a) for u, inner in row["second"] for k, a in inner) or "-"
        reports = ",".join("%#x" % r for r in row["reports"]) or "-"
        agg = lambda w: ",".join("%d:%d:%d" % r for r in w[2])  # noqa: E731
        lines.append("\t".join([label, str(side), ",".join(u.hex() for u in SIDE_USERS), str(s["base"]), str(s["quote"]), classified,
                                ",".join(map(str, s["mode1"])) or "-", str(s["sz"]), str(s["px"]), str(s["date"]),
                                str(s["marker"]), str(want["raw"]), str(want["scaled"]), bytes(rec).hex(), shares,
                                reports, before, after, second, fmt_vol(row["vol_before"]), fmt_vol(row["volumes"]),
                                agg(row["agg_before"]), agg(row["agg"])]))
    return "\n".join(lines) + "\n"


def key_of(rows):
    return repr(sorted((k, v.get("outcome"), v.get("after") and sorted(v["after"].items()), v.get("second"),
                        v.get("reports"), v.get("volumes") and sorted(v["volumes"].items()), v.get("agg"))
                       for k, v in rows.items()))


def check(write=False):
    global IMAGE
    image = x.load_image(x.BINARY, SHA)
    IMAGE = image
    fdes, facts, ncalls = static_facts(image)
    rows, seen = run_all(image)
    check_rows(image, rows)
    base = key_of(rows)
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x: %#x" % (address, raw(image, address, 1)[0]))
        mutated, _ = run_all(image, {address: replacement})
        require(key_of(mutated) != base, "control not detected: " + label)
        detected.append(label)
    text = tsv(rows)
    path = HERE / "cases.tsv"
    if write:
        path.write_text(text)
    require(path.read_text() == text, "cases.tsv differs from the interpreted cases")
    ran = {}
    for va in seen:
        try:
            start, _ = image.fde(va)
        except x.EvidenceError:
            continue
        ran[start] = ran.get(start, 0) + 1
    writer = sorted(va for va in seen if WRITER <= va < FDES[WRITER])
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    gaps = []
    for insn in md.disasm(raw(image, WRITER, FDES[WRITER] - WRITER), WRITER):
        if insn.address in seen:
            continue
        if gaps and gaps[-1][1] == insn.address:
            gaps[-1][1], gaps[-1][2] = insn.address + insn.size, gaps[-1][2] + 1
        else:
            gaps.append([insn.address, insn.address + insn.size, 1])
    return {
        "target_sha256": SHA,
        "fdes_checked": fdes,
        "byte_facts": facts,
        "writer_calls": ncalls,
        "cases": len(rows),
        "functions_run_as_target_code": len(ran),
        "distinct_instructions_run": sum(ran.values()),
        "writer_instructions_run": len(writer),
        "writer_instructions_not_run": ["%#x..%#x %d" % tuple(g) for g in gaps],
        "interpreted_instructions": {"%#x" % k: ran.get(k, 0) for k in (WRITER, DIST, CREDIT, CONVERT, MODE, TOKEN_TEST)},
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": hashlib.sha256(base.encode()).hexdigest(),
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1, sort_keys=True))
