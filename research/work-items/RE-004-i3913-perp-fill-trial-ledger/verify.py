#!/usr/bin/env python3
"""RE-004 #3913: the perp fill quote's trial surcharge is what the #115 fee distributor adds to ledger word T.

Reads the pinned ELF only; the binary is never executed.

1. Static: the fee pass 0x44859a0 passes rsp+0x2a0 as the output of the quote 0x3c15ba0
   (0x4485d51, 0x4485d69) and copies those 0x88 bytes into the fill side at +0x30 (0x4486320..
   0x4486334); no instruction of its FDE writes rsp+0x2a0..+0x327 (capstone operand access).
   The volume writer 0x44896f0 builds the 0x78-byte record of the distributor from side +0x30..+0xa8
   and scales it with 0x46a6860.
2. Interpreted with tools/x86_115.py: the writer 0x44896f0 from entry to return on the fee path
   (side record kind 0 or 1) and on kind 2. Target code: the writer, the extra credit 0x3c1a3f0, the
   scaler 0x46a6860, the distributor 0x3c1ae50, the credit 0x3c1a250, the ledger entries and B-tree
   code they reach and the window code. Hooked (argument-checked): the fee-state user map (hash
   0x4717440 with keys at state +0xe8/+0xf0, probe 0x3ee6280, Entry::or_default 0x4717c50 and the
   keyed entry 0x4718060, occupied path only: every user is present), the DEX user map (hash with
   DEX +0x98/+0xa0, probe 0x3ee6740, entry 0x4717ed0), the allocator slots, memcpy/memmove/memset/
   memcmp, the report slot 0x64e4ea8 (logged) and the panic slots (stop the case).
3. Five cases take the side record from the quote 0x3c15ba0 itself, run with the fixture and
   interpreter of RE-010-node115-netting-fees/quotes.py (tools/risk_position_update115.py) on a user
   in an active fee trial (user +0x70 = 1) and outside one; the quote's 0x88 output bytes are put
   at side +0x30 unchanged, as 0x4486334 does.

Every case must equal the independent model below (ledger rows of every user, ledger kind, the
second map at state +0x138, the report Locations in order, panics). One-byte mutations of the
writer, the scaler and the distributor must each change an observation.

    python3 -B research/work-items/RE-004-i3913-perp-fill-trial-ledger/verify.py [--write]

--write regenerates cases.tsv (read by the Rust test); without it the file must equal the
regenerated text.
"""

import hashlib
import importlib.util
import json
import pathlib
import struct
import sys

import capstone
from capstone import x86 as cx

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
quotes = _load("i3913_quotes", "RE-010-node115-netting-fees/quotes.py")
cpu = quotes.cpu

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64 = (1 << 64) - 1
I64_MIN = 1 << 63
H = x.HEAP_BASE
F = rl.F                                   # fee state (H + 0x1000); second map at +0x138
VALUES = H + 0x2000                        # user values, 0x100 bytes each
DEX, FILL, ENTRY, ROWS, AGG_ROWS = H + 0x4000, H + 0x4800, H + 0x5000, H + 0x5400, H + 0x5800
SHARES = H + 0x6000
DEX_BUCKET, DEX_HASH = 0x5A5AB000, 0x5A5A0001
FEE_KEYS = (0x3333, 0x4444)
WRITER, EXTRA, SCALE, DIST, CREDIT = 0x44896F0, 0x3C1A3F0, 0x46A6860, 0x3C1AE50, 0x3C1A250
FEE_PASS, QUOTE = 0x44859A0, 0x3C15BA0
HASH, FEE_FIND, FEE_ENTRY, KEYED_ENTRY = 0x4717440, 0x3EE6280, 0x4717C50, 0x4718060
DEX_FIND, DEX_INSERT = 0x3EE6740, 0x4717ED0
LOC_ADD, LOC_SUB, LOC_EXTRA = 0x6487460, 0x6487478, 0x6493948
PANIC_SLOTS = rl.PANIC_SLOTS + (0x64DF830,)
NOTIONAL, RATE = lane.NOTIONAL, lane.RATE

# Users: the quote's user is [6]*20 and its referrer [7]*20 (quotes.py fixture keys).
ALICE, BOB, REF, BUILDER, S1, S2 = (bytes([6]) * 20, bytes([0x16]) * 20, bytes([7]) * 20,
                                   bytes(range(0x90, 0xA4)), bytes(range(0xA0, 0xB4)),
                                   bytes(range(0xB0, 0xC4)))
USERS = (ALICE, BOB, REF, BUILDER, S1, S2)

FDES = {WRITER: 0x448A362, EXTRA: 0x3C1A50B, SCALE: 0x46A69CF, DIST: 0x3C1B378, CREDIT: 0x3C1A3EB,
        FEE_PASS: 0x448678D, QUOTE: 0x3C16675}

# (VA, bytes, what the instruction does for the claim)
FACTS = [
    (0x4485D51, "488dbc24a0020000", "fee pass: leaq 0x2a0(%rsp),%rdi: quote output"),
    (0x4485D69, "e832fe78ff", "callq 0x3c15ba0"),
    (0x4486320, "4883c530", "addq $0x30,%rbp: side +0x30"),
    (0x4486324, "ba88000000", "movl $0x88,%edx"),
    (0x448632C, "488db424a0020000", "leaq 0x2a0(%rsp),%rsi: the quote output"),
    (0x4486334, "ff15ce910502", "callq *0x64df508 (memcpy): side +0x30 = quote +0x00..+0x88"),
    (0x4489B30, "498b5f30", "writer: movq 0x30(%r15),%rbx: quote +0 (referral tag; 2 = no fee record)"),
    (0x4489B34, "4883fb02", "cmpq $0x2,%rbx"),
    (0x4489B38, "0f847f020000", "je 0x4489dbd: kind 2 skips both credits"),
    (0x4489B71, "e87a0879ff", "callq 0x3c1a3f0: extra credit of the scaled notional"),
    (0x4489B76, "83fb01", "cmpl $0x1,%ebx"),
    (0x4489B79, "756a", "jne: only kind 1 sets the record flag"),
    (0x4489B8D, "498b5738", "movq 0x38(%r15),%rdx: quote +0x08 referral amount"),
    (0x4489B91, "41b801000000", "movl $0x1,%r8d: record flag"),
    (0x4489BA1, "410f108790000000", "movups 0x90(%r15),%xmm0: quote +0x60/+0x68 debit, rebate"),
    (0x4489BA9, "49394f58", "cmpq %rcx,0x58(%r15): quote +0x28 builder niche"),
    (0x4489CC2, "498b8fa0000000", "movq 0xa0(%r15),%rcx: quote +0x70, the trial surcharge"),
    (0x4489CD1, "4c89842490000000", "movq %r8,0x90(%rsp): record +0x00 flag"),
    (0x4489CD9, "4889942498000000", "movq %rdx,0x98(%rsp): record +0x08"),
    (0x4489D37, "48898c2400010000", "movq %rcx,0x100(%rsp): record +0x70 = quote +0x70"),
    (0x4489D47, "488db42490000000", "leaq 0x90(%rsp),%rsi: record"),
    (0x4489D52, "e809cb2100", "callq 0x46a6860"),
    (0x4489D80, "4c89f9", "movq %r15,%rcx: the scaled record"),
    (0x4489D83, "e8c81079ff", "callq 0x3c1ae50"),
    (0x46A6899, "4c8b5670", "scaler: movq 0x70(%rsi),%r10"),
    (0x46A6910, "ba64000000", "movl $0x64,%edx"),
    (0x46A6918, "48f7e2", "mulq %rdx"),
    (0x46A691B, "705e", "jo: overflow panics (0x46a697b)"),
    (0x46A695B, "48894770", "movq %rax,0x70(%rdi): record +0x70 = 100 * input +0x70"),
    (0x3C1AF42, "498b6f70", "distributor: movq 0x70(%r15),%rbp"),
    (0x3C1AF46, "488b5828", "movq 0x28(%rax),%rbx: cell word 5 (T)"),
    (0x3C1AF4D, "4801e8", "addq %rbp,%rax"),
    (0x3C1AF52, "49894528", "movq %rax,0x28(%r13)"),
    (0x3C1AF9D, "498b5f60", "movq 0x60(%r15),%rbx: debit"),
    (0x3C1AFA1, "492b5f68", "subq 0x68(%r15),%rbx: - rebate"),
    (0x3C1AFAB, "4829eb", "subq %rbp,%rbx: - trial"),
]

CONTROLS = [
    (0x4489CC5, 0xA0, 0x98, "writer: record +0x70 from quote +0x68 (rebate)"),
    (0x4489B79, 0x75, 0x74, "writer: referral flag test inverted"),
    (0x4489BA5, 0x90, 0x98, "writer: gross/rebate read one word later"),
    (0x4489B37, 0x02, 0x03, "writer: kind 2 no longer skips"),
    (0x46A6911, 0x64, 0x65, "scaler: trial multiplied by 101"),
    (0x46A689C, 0x70, 0x68, "scaler: protocol word from +0x68"),
    (0x3C1AF45, 0x70, 0x68, "distributor: T gains the rebate"),
    (0x3C1AF49, 0x28, 0x20, "distributor: T computed from word F"),
    (0x3C1AFAD, 0xEB, 0xDB, "distributor: F subtracts itself instead of the trial"),
]


def require(condition, label):
    if not condition:
        raise ValueError(label)


def raw(image, va, count):
    at = image.offset(va)
    require(0 <= at and 0 <= count and at + count <= len(image.blob), "raw extent")
    return bytes(image.blob[at:at + count])


# ---------------------------------------------------------------- quote records

def side_record(kind, debit, rebate, trial, referral=None, builder=None, split=(0, 0)):
    """0x88 bytes in the quote's layout: +0 tag, +8 amount, +0x10 address; +0x28 builder (capacity
    or i64::MIN, pointer, length, amount +0x40, address +0x48); +0x60 debit, +0x68 rebate,
    +0x70 trial, +0x78/+0x80 split. The share pointer is patched in by the fixture."""
    rec = bytearray(b"\xcc" * 0x88)
    struct.pack_into("<Q", rec, 0, kind)
    if referral:
        struct.pack_into("<Q20s", rec, 8, referral[1], referral[0])
    if builder:
        shares, amount, address = builder
        struct.pack_into("<QQQQ20s", rec, 0x28, len(shares), 0, len(shares), amount, address)
    else:
        struct.pack_into("<Q", rec, 0x28, I64_MIN)
    struct.pack_into("<QQQqq", rec, 0x60, debit, rebate, trial, *split)
    return bytes(rec)


QUOTE_CASES = {
    # (user, ref, notional, volume, cross, mode, custom, x, y, tx, ty, level, other, factor,
    #  discount, keep, scale, reduced) as in quotes.py; custom 2 = trial date set (user +0x70).
    "trial, referred": (6, 7, 1_000_000_000, 0, 1, 0, 2, 0.0002, 0.00025, 0.00045, 0.0005, 0.0, 1.0,
                        1.0, 0.05, 0.2, 1.0, 0),
    "trial, not referred": (6, 0, 1_000_000_000, 0, 0, 0, 2, 0.0002, 0.00025, 0.00045, 0.0005, 0.0, 1.0,
                            1.0, 0.0, 0.0, 1.0, 0),
    "trial, add lane, large notional": (6, 7, 123_456_789_000, 0, 0, 0, 2, 0.0001, 0.0003, 0.0002,
                                        0.0007, 0.0, 1.0, 1.0, 0.05, 0.2, 1.0, 0),
    "trial below active rate": (6, 7, 1_000_000_000, 0, 1, 0, 2, 0.0004, 0.0004, 0.0001, 0.0001, 0.0,
                                1.0, 1.0, 0.05, 0.2, 1.0, 0),
    "no trial": (6, 7, 1_000_000_000, 0, 1, 0, 1, 0.0002, 0.00025, 0.00045, 0.0005, 0.0, 1.0, 1.0,
                 0.05, 0.2, 1.0, 0),
}


def quote_output(image, case):
    """Run 0x3c15ba0 as in RE-010-node115-netting-fees/quotes.py and return its 0x88 output bytes."""
    m = cpu.Machine(image)
    for slot, target in quotes.SLOTS.items():
        m.memory.statics[slot] = target
    m.real = {quotes.DISCOUNT, quotes.REWARD}
    m.slots[0x4524E40] = lambda _m: None
    fields = quotes.reference(m, case)
    return m.memory.bytes_at(quotes.OUTPUT, 0x88), fields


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
    rows = [(k, words if k == key else w) for k, w in spec["rows"]]
    return dict(spec, rows=rows)


# label -> (side, token key, record source, ledgers); record source is ("quote", case) or bytes
def cases():
    t0 = deque([0, 3], 4, 1)
    out = [
        ("kind 2 leaves the ledgers alone", 0, 0, side_record(2, 500, 0, 40, (REF, 9)), ledgers(alice=t0)),
        ("kind 0 adds 100 x trial to T", 0, 0, side_record(0, 900, 0, 5), ledgers(alice=t0)),
        ("kind 0 creates the cell", 0, 0, side_record(0, 900, 0, 5), ledgers()),
        ("kind 0 zero trial", 0, 0, side_record(0, 900, 0, 0), ledgers(alice=t0)),
        ("kind 1 referral", 0, 0, side_record(1, 1_000, 30, 200, (REF, 70)), ledgers(alice=t0, ref=deque([0], 2))),
        ("kind 1 debit below rebate", 0, 0, side_record(1, 10, 30, 0, (REF, 1)), ledgers(alice=t0)),
        ("kind 1 debit - rebate below trial", 0, 0, side_record(1, 100, 30, 80, (REF, 1)), ledgers(alice=t0)),
        ("kind 1 self referral", 0, 0, side_record(1, 1_000, 0, 100, (ALICE, 50)), ledgers(alice=t0)),
        ("kind 1 zero referral amount", 0, 0, side_record(1, 1_000, 0, 100, (REF, 0)), ledgers()),
        ("T saturates", 0, 0, side_record(0, 1, 0, 5), ledgers(alice=with_words(t0, 0, (1, 2, 3, 4, 5, U64 - 100)))),
        ("trial x100 overflows", 0, 0, side_record(0, 1, 0, U64 // 100 + 1), ledgers(alice=t0)),
        ("largest trial", 0, 0, side_record(0, 1, 0, U64 // 100), ledgers()),
        ("debit x100 overflows", 0, 0, side_record(0, U64 // 100 + 1, 0, 1), ledgers()),
        ("token 5 among others", 0, 5, side_record(1, 2_000, 0, 300, (REF, 40)),
         ledgers(alice=deque([0, 3, 5, 9], 8, 6), ref=deque([0, 9], 4))),
        ("side 1", 1, 0, side_record(1, 2_000, 0, 300, (REF, 40)), ledgers(bob=deque([0], 2))),
        ("tree of 40 keeps its kind", 0, 0, side_record(0, 1, 0, 7), ledgers(alice=tree(EVEN(40), [9, 9, 9, 10]))),
        ("tree of 31 becomes a deque", 0, 1, side_record(0, 1, 0, 7), ledgers(alice=tree(EVEN(31), [7, 7, 7, 7]))),
        ("deque of 64 becomes a tree", 0, 1, side_record(0, 1, 0, 7), ledgers(alice=deque(EVEN(64), 64, 10))),
        ("builder shares", 0, 0, side_record(1, 5_000, 0, 250, (REF, 60),
                                             ([(30_000, S1), (50_000, S2)], 1_000, BUILDER)),
         ledgers(alice=t0)),
        ("builder share above 1.01 skipped", 0, 0, side_record(0, 5_000, 0, 250, None,
                                                              ([(101_001, S1), (20_000, S2)], 1_000, BUILDER)),
         ledgers()),
        ("builder amount 0", 0, 0, side_record(0, 5_000, 0, 250, None, ([(30_000, S1)], 0, BUILDER)), ledgers()),
    ]
    for label in QUOTE_CASES:
        out.append(("quote: " + label, 0, 0, ("quote", label), ledgers(alice=deque([0, 3], 4, 1), ref=deque([0], 2))))
    return out


# ---------------------------------------------------------------- run

class Fill(rl.Run):
    """0x44896f0(rdi = DEX, rsi = fill, edx = side, rcx = fee state)."""

    def __init__(self, image, side, key, record, books, patches=None):  # noqa: C901
        m = x.Machine(image, patches)
        self.m = m
        mem = m.memory
        mem.reset(rl.USED)
        heap = rl.Heap(mem)
        self.side, self.key = side, key
        # DEX (lane fixture, plain DEX) and fill
        mem.put_bytes(DEX, bytes(0x600))
        w = mem.write
        w(DEX + 0x378, 8, I64_MIN)
        w(DEX + 0x4E0, 8, struct.unpack("<Q", struct.pack("<d", RATE))[0])
        w(DEX + 0x98, 8, 0x1111)
        w(DEX + 0xA0, 8, 0x2222)
        w(DEX + 0x58, 8, key)
        mem.put_bytes(FILL, bytes(0x280))
        w(FILL + 0x240, 8, lane.PRICE)
        w(FILL + 0x248, 8, lane.ASSET)
        w(FILL + 0x250, 8, lane.SIZE)
        w(FILL + 0x258, 8, NOTIONAL)
        w(FILL + 0x268, 4, lane.DATE)
        w(FILL + 0x274, 1, 0)
        w(FILL + 0x275, 1, lane.DECOY)
        side_at = [FILL + 0x120 * k for k in (0, 1)]
        for k, user in ((0, ALICE), (1, BOB)):
            w(side_at[k] + 0x30, 8, 2)
            mem.put_bytes(side_at[k] + 0xF8, user)
        self.shares = []
        rec = bytearray(record)
        if struct.unpack_from("<Q", rec, 0x28)[0] != I64_MIN:
            count = struct.unpack_from("<Q", rec, 0x38)[0]
            self.shares = self.share_rows
            ptr = heap.take(32 * max(count, 1), 8)
            for i, (num, address) in enumerate(self.shares):
                mem.put_bytes(ptr + 32 * i, struct.pack("<Q20s4s", num, address, b"\xee" * 4))
            struct.pack_into("<Q", rec, 0x30, ptr)
        mem.put_bytes(side_at[side] + 0x30, bytes(rec))
        mem.put_bytes(ENTRY, bytes(0xA0))
        lane.put_window(mem, ENTRY + 0x28, ROWS, lane.USER_WINDOW, 0)
        lane.put_window(mem, DEX + 0x2F8, AGG_ROWS, lane.AGG_WINDOW, 1)
        # fee state and users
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
                        KEYED_ENTRY: self.on_keyed_entry, DEX_FIND: self.on_dex_find, DEX_INSERT: self.on_dex_insert})
        m.real = rl.Everything(set(m.calls))

    share_rows = ()

    def user_at(self, address):
        key = self.m.memory.bytes_at(address, 20)
        require(key in USERS, "unknown user key %s" % key.hex())
        return USERS.index(key)

    def on_hash(self, m):
        keys = (m.regs[x.RDI], m.regs[x.RSI])
        if keys == (0x1111, 0x2222):
            require(self.user_at(m.regs[x.RDX]) == self.side, "DEX map hash of the side user")
            self.calls.append(("dex hash",))
            m.regs[x.RAX] = DEX_HASH
            return
        require(keys == FEE_KEYS, "hash keys are DEX +0x98/+0xa0 or state +0xe8/+0xf0")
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

    def on_dex_find(self, m):
        require(m.regs[x.RDI] == DEX + 0x78 and m.regs[x.RSI] == DEX_HASH, "DEX probe")
        m.regs[x.RAX] = DEX_BUCKET

    def on_dex_insert(self, m):
        at = m.regs[x.RDI]
        require([m.memory.read(at + 8 * k, 8) for k in range(3)] == [0, DEX + 0x60, DEX_BUCKET],
                "occupied entry of the DEX +0x60 map")
        m.regs[x.RAX] = ENTRY

    def run(self):
        mem = self.m.memory
        try:
            self.m.run(WRITER, {x.RDI: DEX, x.RSI: FILL, x.RDX: self.side, x.RCX: F})
            outcome = "ok"
        except rl.Panic:
            outcome = "panic"
        after = {u: rl.read_ledger(mem, VALUES + 0x100 * i + 0xA0) for i, u in enumerate(USERS)}
        return {"outcome": outcome, "after": after, "second": rl.read_second(mem),
                "reports": tuple(self.reports), "calls": tuple(self.calls)}


def record_of(image, source):
    if isinstance(source, tuple):
        data, fields = quote_output(image, QUOTE_CASES[source[1]])
        return data, (), fields
    return source, None, None


SHARE_SPECS = {}


def run_case(image, case, patches=None):
    label, side, key, source, books = case
    record, _, fields = record_of(image, source)
    Fill.share_rows = SHARE_SPECS.get(label, ())
    run = Fill(image, side, key, record, books, patches)
    try:
        out = run.run()
    except (x.Halt, ValueError, x.EvidenceError) as error:
        out = {"outcome": "stopped " + type(error).__name__ + ": " + str(error)}
    out["record"], out["before"], out["fields"] = record, getattr(run, "before", None), fields
    return out, run.m.seen


def run_all(image, patches=None):
    rows, seen = {}, set()
    for case in cases():
        rows[case[0]], s = run_case(image, case, patches)
        seen |= s
    return rows, seen


# ---------------------------------------------------------------- model

def model(record, side, key, books, shares):
    """Independent expectation from the quote record: extra credit A to V, then 100 x the record
    words; T += 100 trial; with tag 1, F += (100 debit - 100 rebate) - 100 trial (each borrow
    reports and gives 0), r += 100 referral, the referrer's U += 100 referral; builder rows get
    floor(numerator / 100000 * 100 amount) while it fits, the builder the rest (0x3c1a250: U and
    the second map, nothing for 0). Every touched cell follows the entry kind policy."""
    kind = struct.unpack_from("<Q", record, 0)[0]
    tables = {u: [books[u]["kind"], {k: list(wd) for k, wd in books[u]["rows"]}] for u in USERS}
    second, reports = {}, []
    user = (ALICE, BOB)[side]
    if kind == 2:
        return "ok", tables, second, reports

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

    extra = lane.amounts(IMAGE, False)[0]
    add(cell(user), 0, extra, LOC_EXTRA)
    ref_amount, ref_address = struct.unpack_from("<Q20s", record, 8)
    cap, _, count, amount, builder = struct.unpack_from("<QQQQ20s", record, 0x28)
    debit, rebate, trial = struct.unpack_from("<QQQ", record, 0x60)
    has_builder = cap != I64_MIN
    words = [debit, rebate] + ([ref_amount] if kind == 1 else []) + ([amount] if has_builder else []) + [trial]
    if any(wd * 100 > U64 for wd in words):
        return "panic", tables, second, reports
    debit, rebate, trial, ref_amount, amount = (100 * wd for wd in (debit, rebate, trial, ref_amount, amount))
    add(cell(user), 5, trial)
    if kind == 1:
        net = debit - rebate
        if net < 0:
            reports.append(LOC_SUB)
            net = 0
        net -= trial
        if net < 0:
            reports.append(LOC_SUB)
            net = 0
        add(cell(user), 4, net)
        add(cell(user), 3, ref_amount)
        add(cell(ref_address), 1, ref_amount)

    def credit(u, p):
        if p == 0:
            return
        add(cell(u), 1, p)
        total = second.get((u, key), 0) + p
        if total > U64:
            reports.append(LOC_ADD)
        second[(u, key)] = min(total, U64)

    if has_builder and amount:
        remaining = amount
        for num, address in shares:
            f = num / 100_000.0
            if not f <= 1.01:
                continue
            p = f * float(amount)
            p = 0 if p != p or p == float("inf") or p <= 0 else (U64 if p > 2.0 ** 64 - 2048 else int(p))
            if p > remaining:
                continue
            credit(address, p)
            remaining -= p
        credit(builder, remaining)
    return "ok", tables, second, reports


IMAGE = None


def check_rows(rows):
    for label, side, key, source, books in cases():
        row = rows[label]
        require(row["outcome"] in ("ok", "panic"), "%s: %s" % (label, row["outcome"]))
        outcome, tables, second, reports = model(row["record"], side, key, books, SHARE_SPECS.get(label, ()))
        require(row["outcome"] == outcome, "%s: outcome %s, model %s" % (label, row["outcome"], outcome))
        require(row["reports"] == tuple(reports), "%s: reports %r, model %r" % (label, row["reports"], reports))
        for u in USERS:
            kind, rws, _ = row["after"][u]
            want_kind, table = tables[u]
            require(kind == want_kind, "%s: %s kind %s, model %s" % (label, u.hex(), kind, want_kind))
            require(rws == tuple((k, tuple(table[k])) for k in sorted(table)),
                    "%s: %s rows differ from the model" % (label, u.hex()))
        got_second = {(bytes.fromhex(u), k): a for u, inner in row["second"] for k, a in inner}
        require(got_second == second, "%s: second map %r, model %r" % (label, got_second, second))


SHARE_SPECS.update({
    "builder shares": ((30_000, S1), (50_000, S2)),
    "builder share above 1.01 skipped": ((101_001, S1), (20_000, S2)),
    "builder amount 0": ((30_000, S1),),
})


# ---------------------------------------------------------------- static

def static_facts(image):
    for start, end in FDES.items():
        require(image.exact_fde(start) == (start, end), "FDE %#x" % start)
    for va, hexbytes, text in FACTS:
        data = bytes.fromhex(hexbytes)
        require(raw(image, va, len(data)) == data, "bytes at %#x (%s): %s" % (va, text, raw(image, va, len(data)).hex()))
    # Nothing in the fee pass writes the quote output between the call and the copy.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    start, end = FEE_PASS, FDES[FEE_PASS]
    touches = []
    for insn in md.disasm(raw(image, start, end - start), start):
        for op in insn.operands:
            if op.type == cx.X86_OP_MEM and op.mem.base == cx.X86_REG_RSP and 0x2A0 <= op.mem.disp < 0x328:
                touches.append((insn.address, insn.mnemonic, bool(op.access & capstone.CS_AC_WRITE)))
    require(touches and not any(t[2] for t in touches), "a store to the quote output in 0x44859a0")
    return len(FDES), len(FACTS), [("%#x" % a, mn) for a, mn, _ in touches]


# ---------------------------------------------------------------- output

def fmt_ledger(ledger):
    kind, rows, _ = ledger
    return kind + "/" + (",".join("%d:%s" % (k, ":".join(map(str, wd))) for k, wd in rows) or "-")


def tsv(rows):
    lines = ["# RE-004-i3913-perp-fill-trial-ledger: 0x44896f0 run from entry to return (plain DEX, notional %d,"
             " DEX +0x4e0 = %r, extra credit %d)" % (NOTIONAL, RATE, lane.amounts(IMAGE, False)[0]),
             "# label, side, side user, token key, extra credit amount, side record (0x88 bytes hex, at side +0x30; share pointer 0), shares"
             " (numerator:address), outcome, reports, then per user (address=kind/key:V:U:C:r:F:T rows) before"
             " and after, second map (address:key:amount)"]
    for label, side, key, source, books in cases():
        row = rows[label]
        rec = bytearray(row["record"])
        if struct.unpack_from("<Q", rec, 0x28)[0] != I64_MIN:
            struct.pack_into("<Q", rec, 0x30, 0)
        shares = ",".join("%d:%s" % (n, a.hex()) for n, a in SHARE_SPECS.get(label, ())) or "-"
        before = ";".join("%s=%s" % (u.hex(), fmt_ledger(row["before"][u])) for u in USERS)
        after = ";".join("%s=%s" % (u.hex(), fmt_ledger(row["after"][u])) for u in USERS)
        second = ",".join("%s:%d:%d" % (u, k, a) for u, inner in row["second"] for k, a in inner) or "-"
        reports = ",".join("%#x" % r for r in row["reports"]) or "-"
        lines.append("\t".join([label, str(side), (ALICE, BOB)[side].hex(), str(key), str(lane.amounts(IMAGE, False)[0]),
                                bytes(rec).hex(), shares, row["outcome"], reports,
                                before, after, second]))
    return "\n".join(lines) + "\n"


def key_of(rows):
    return repr(sorted((k, v.get("outcome"), v.get("after") and sorted(v["after"].items()), v.get("second"),
                        v.get("reports")) for k, v in rows.items()))


def check(write=False):
    global IMAGE
    image = x.load_image(x.BINARY, SHA)
    IMAGE = image
    fdes, facts, touches = static_facts(image)
    rows, seen = run_all(image)
    check_rows(rows)
    trials = {label: rows["quote: " + label]["fields"] for label in QUOTE_CASES}
    require(all(trials[k][2] > 0 for k in QUOTE_CASES if k.startswith("trial") and "below" not in k),
            "the trial quotes carry a surcharge")
    require(trials["no trial"][2] == 0, "no surcharge outside a trial")
    base = key_of(rows)
    detected = []
    for address, original, replacement, label in CONTROLS:
        require(raw(image, address, 1)[0] == original, "control byte %#x" % address)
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
    fee_path = [va for va in seen if 0x4489B3E <= va < 0x4489DBD]
    return {
        "target_sha256": SHA,
        "fdes_checked": fdes,
        "byte_facts": facts,
        "quote_output_reads_in_fee_pass": touches,
        "cases": len(rows),
        "outcomes": {o: sum(r["outcome"] == o for r in rows.values()) for o in ("ok", "panic")},
        "quote_cases_debit_rebate_trial": {k: list(v[:3]) for k, v in trials.items()},
        "functions_run_as_target_code": len(ran),
        "distinct_instructions_run": sum(ran.values()),
        "writer_fee_path_instructions_run": len(fee_path),
        "interpreted_instructions": {"%#x" % k: ran.get(k, 0) for k in (WRITER, SCALE, DIST, EXTRA, CREDIT)},
        "controls_detected": "%d of %d" % (len(detected), len(CONTROLS)),
        "outputs_sha256": hashlib.sha256(base.encode()).hexdigest(),
        "cases_tsv_sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


if __name__ == "__main__":
    print(json.dumps(check("--write" in sys.argv[1:]), indent=1))
