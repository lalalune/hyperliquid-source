#!/usr/bin/env python3
"""RE-001 #3925: interpret node #115 vault follower FDEs for the Rust `vaults` crate.

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The captured node is never executed. tools/x86_115.py interprets authenticated .eh_frame FDEs read from
artifacts/node/115/hl-node; the Rust integration tests in src/vaults/tests replay the committed rows.

Sections (each: authenticated FDE, interpreted rows, byte-patch mutation controls):
  follower_equity_projection  0x44ab020..0x44ab49b  -> src/vaults/tests/follower_equity_projection_115.tsv
  follower_state_summary      0x44ac610..0x44acdb8  -> src/vaults/tests/follower_state_summary_115.tsv
  relationship_equity_helper  0x44acdc0..0x44ad02c  -> src/vaults/tests/relationship_equity_helper_115.tsv

    python3 research/work-items/RE-001-node115-vaults-behavior-followers/verify.py           # re-derive and compare
    python3 research/work-items/RE-001-node115-vaults-behavior-followers/verify.py --write   # regenerate rows
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

TESTS = ROOT / "src/vaults/tests"
RESULT = PACKET / "verification.json"
M64 = (1 << 64) - 1
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def s64(value):
    value &= M64
    return (value ^ (1 << 63)) - (1 << 63)


def address(number):
    return number.to_bytes(20, "big")


def lcg(seed):
    state = seed
    while True:
        state = (state * 6364136223846793005 + 1442695040888963407) & M64
        yield state


# --------------------------------------------------------------------------- shared B-tree & deque builders
def leaf(count):
    return ("k",) * count


def tree(height, fanout):
    """Every node at each inner level has `fanout` edges separated by single keys."""
    shape = leaf(fanout - 1)
    for _ in range(height):
        shape = (shape,) + ("k", shape) * (fanout - 1)
    return shape


def shape_size(shape):
    return sum(shape_size(part) if isinstance(part, tuple) else 1 for part in shape)


# --------------------------------------------------------------------------- follower_equity_projection
FOL_EQ, FOL_EQ_END = 0x44AB020, 0x44AB49B
DEQUE_BSEARCH, DEQUE_BSEARCH_END = 0x45578E0, 0x4557ACC
AMOUNT_FN = 0x44A9430
MEMCMP_SLOT, MEMCMP_TOKEN = 0x64DFB50, 0x70000010
REPORT_SLOT, REPORT_TARGET = 0x64E4EA8, 0x4524E40
OVERFLOW_LOC = 0x648B9C0

VAULT = x.HEAP_BASE + 0x100
USER_BUF = x.HEAP_BASE + 0x300
CONTEXT = x.HEAP_BASE + 0x400
ARENA_START = x.HEAP_BASE + 0x1000
USED = 0x80000
PARENT_ADDR = 5000


class FollowerEquityRig(x.Machine):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[MEMCMP_SLOT] = MEMCMP_TOKEN
        self.memory.statics[REPORT_SLOT] = REPORT_TARGET
        self.real = frozenset({DEQUE_BSEARCH})
        self.calls = {AMOUNT_FN: self.amount}
        self.slots = {
            MEMCMP_TOKEN: self.memcmp,
            REPORT_TARGET: self.report,
        }

    def memcmp(self, m):
        n = m.regs[x.RDX]
        a = m.memory.bytes_at(m.regs[x.RDI], n)
        b = m.memory.bytes_at(m.regs[x.RSI], n)
        res = 0
        for x_, y_ in zip(a, b):
            if x_ != y_:
                res = x_ - y_
                break
        m.regs[x.RAX] = res & 0xFFFFFFFF

    def amount(self, m):
        if m.regs[x.RDI] != CONTEXT or len(self.lookups) == len(self.amounts):
            raise x.Halt("unexpected amount lookup")
        m.regs[x.RAX] = self.amounts[len(self.lookups)] & M64
        self.lookups.append(int.from_bytes(m.memory.bytes_at(m.regs[x.RSI], 20), "big"))

    def report(self, m):
        if m.regs[x.RDI] != 0 or m.regs[x.RSI] != OVERFLOW_LOC:
            raise x.Halt("unexpected overflow report args")
        self.overflows += 1

    def alloc(self, size):
        at = self.arena
        self.arena += (size + 15) & ~15
        if self.arena > x.HEAP_BASE + USED:
            raise x.Halt("arena exhausted")
        return at

    def set_node(self, shape, keys):
        """std::collections::BTreeSet<[u8; 20]> node: parent 0x0, keys 0x8, parent_idx 0xe4, len 0xe6, edges 0xe8."""
        at = self.alloc(0x150)
        memory, count = self.memory, 0
        memory.write(at, 8, 0)
        for slot, part in enumerate(shape):
            if isinstance(part, tuple):
                child = self.set_node(part, keys)
                edge = slot // 2
                memory.write(child, 8, at)
                memory.write(child + 0xE4, 2, edge)
                memory.write(at + 0xE8 + 8 * edge, 8, child)
            else:
                memory.put_bytes(at + 8 + 20 * count, address(next(keys)))
                count += 1
        memory.write(at + 0xE6, 2, count)
        return at

    def map_node(self, shape, entries):
        """std::collections::BTreeMap<[u8; 20], FollowerState(48B)> node:
        vals 0x0..0x210 (11*0x30), parent 0x210, keys 0x218..0x2f4 (11*20),
        parent_idx 0x2f4, len 0x2f6, edges 0x2f8..0x358 (12*8)."""
        at = self.alloc(0x360)
        memory, count = self.memory, 0
        memory.write(at + 0x210, 8, 0)
        for slot, part in enumerate(shape):
            if isinstance(part, tuple):
                child = self.map_node(part, entries)
                edge = slot // 2
                memory.write(child + 0x210, 8, at)
                memory.write(child + 0x2F4, 2, edge)
                memory.write(at + 0x2F8 + 8 * edge, 8, child)
            else:
                key, share_bits = next(entries)
                memory.write(at + 0x30 * count, 8, share_bits)
                memory.put_bytes(at + 0x218 + 20 * count, address(key))
                count += 1
        memory.write(at + 0x2F6, 2, count)
        return at

    def write_deque(self, entries, cap, head):
        """VecDeque<([u8; 20], FollowerState(48B))> at VAULT+0x50:
        cap (+0x0), ptr (+0x8), head (+0x10), len (+0x18); 72-byte entries (key +0x0, share +0x18)."""
        memory = self.memory
        buf = self.alloc(cap * 72) if cap else 0x1000
        for idx, (key, share_bits) in enumerate(entries):
            slot = (head + idx) % cap
            entry_addr = buf + slot * 72
            memory.put_bytes(entry_addr, address(key))
            memory.write(entry_addr + 0x18, 8, share_bits)
        memory.write(VAULT + 0x50, 8, cap)
        memory.write(VAULT + 0x58, 8, buf)
        memory.write(VAULT + 0x60, 8, head)
        memory.write(VAULT + 0x68, 8, len(entries))

    def write_btree_map(self, entries, shape, height):
        """Map::Large(BTreeMap) at VAULT+0x50: tag i64::MIN (+0x0), root (+0x8), height (+0x10), len (+0x18)."""
        memory = self.memory
        root = self.map_node(shape, iter(entries)) if entries else 0
        memory.write(VAULT + 0x50, 8, 1 << 63)
        memory.write(VAULT + 0x58, 8, root)
        memory.write(VAULT + 0x60, 8, height)
        memory.write(VAULT + 0x68, 8, len(entries))

    def project(self, map_spec, user, followers, mode, parent, child_shape, child_height, children, amounts):
        memory = self.memory
        memory.reset(USED)
        self.arena, self.lookups, self.overflows, self.amounts = ARENA_START, [], 0, amounts
        memory.write(VAULT, 4, mode)
        memory.write(VAULT + 0x08, 8, self.set_node(child_shape, iter(children)) if children else 0)
        memory.write(VAULT + 0x10, 8, child_height)
        memory.write(VAULT + 0x18, 8, len(children))
        if map_spec[0] == "deque":
            _, cap, head = map_spec
            self.write_deque(followers, cap, head)
        else:
            _, map_shape, map_height = map_spec
            self.write_btree_map(followers, map_shape, map_height)
        memory.put_bytes(VAULT + 0x8C, address(parent))
        memory.put_bytes(USER_BUF, address(user))
        raw = self.run(FOL_EQ, {x.RDI: VAULT, x.RSI: USER_BUF, x.RDX: CONTEXT})
        return s64(raw), self.overflows, self.lookups


def fol_eq_cases():
    # 1. Follower map forms: BTreeMap (empty, leaf, height 1, height 2) - hits and misses
    yield ("btree", leaf(0), 0), 10, (), 0, PARENT_ADDR, leaf(0), 0, (), [1000]
    for count in (1, 3, 11):
        entries = tuple((10 * (i + 1), bits(0.1 * (i + 1))) for i in range(count))
        for query in (5, 10, 10 * (count // 2 + 1), 10 * count, 10 * count + 5):
            yield ("btree", leaf(count), 0), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [1_000_000]
    for height, fanout in ((1, 3), (2, 3)):
        sh = tree(height, fanout)
        n = shape_size(sh)
        entries = tuple((10 * (i + 1), bits((i + 1) / (n + 1))) for i in range(n))
        queries = (5, 10, 10 * (n // 3), 10 * (n // 2), 10 * (n // 2) + 5, 10 * n, 10 * n + 5)
        for query in queries:
            yield ("btree", sh, height), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [2_500_000]

    # 2. Follower map forms: VecDeque (empty, unwrapped, wrapped front & wrapped back slices)
    yield ("deque", 4, 0), 10, (), 0, PARENT_ADDR, leaf(0), 0, (), [1000]
    for cap, head, count in ((4, 0, 1), (8, 0, 2), (8, 0, 5), (4, 3, 3), (8, 6, 7), (8, 5, 6)):
        entries = tuple((10 * (i + 1), bits(0.125 * (i + 1))) for i in range(count))
        queries = sorted({5, 10, 10 * (count // 2 + 1), 10 * (count // 2 + 1) + 5, 10 * count, 10 * count + 5})
        for query in queries:
            yield ("deque", cap, head), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [800_000]

    # 3. Relationship modes and inlined BTreeSet child equity walk (heights 0..9, fanouts, overflows)
    single_fol = ((42, bits(0.5)),)
    for mode in (0, 1, 2, 3, 0x102, 0xFFFFFFFF):
        yield ("deque", 4, 0), 42, single_fol, mode, PARENT_ADDR, leaf(2), 0, (1, 2), [600, 400, 30]
    yield ("btree", leaf(1), 0), 42, single_fol, 2, PARENT_ADDR, leaf(0), 0, (), [600]
    for count in (1, 2, 5, 11):
        kids = tuple(range(1, count + 1))
        amts = [700 + 13 * i for i in range(count + 1)]
        yield ("btree", leaf(1), 0), 42, single_fol, 2, PARENT_ADDR, leaf(count), 0, kids, amts
    for height, fanout in [(1, 2), (1, 6), (1, 12), (2, 3), *((h, 2) for h in range(2, 10))]:
        sh = tree(height, fanout)
        n = shape_size(sh)
        kids = tuple(range(1, n + 1))
        amts = [(700 + 13 * i) * (-1 if i % 4 == 3 else 1) for i in range(n + 1)]
        yield ("btree", leaf(1), 0), 42, single_fol, 2, PARENT_ADDR, sh, height, kids, amts
    # Vault itself stored as child + positive/negative signed overflows (including post-saturation delta visible in f64)
    yield ("deque", 4, 0), 42, single_fol, 2, 1, leaf(2), 0, (1, 2), [600, 600, 400]
    yield ("btree", leaf(1), 0), 42, ((42, bits(1.0)),), 2, PARENT_ADDR, leaf(2), 0, (1, 2), [I64_MAX, 1, -(I64_MAX - 100)]
    yield ("btree", leaf(1), 0), 42, ((42, bits(-1.0)),), 2, PARENT_ADDR, leaf(2), 0, (1, 2), [I64_MIN, -1, I64_MAX - 100]
    yield ("deque", 4, 2), 42, ((42, bits(0.5)),), 2, PARENT_ADDR, leaf(3), 0, (1, 2, 3), [I64_MAX, 5, I64_MAX, -(I64_MAX - 200)]
    yield ("deque", 4, 2), 42, ((42, bits(-0.5)),), 2, PARENT_ADDR, leaf(3), 0, (1, 2, 3), [I64_MIN, -5, I64_MIN, I64_MAX - 200]

    # 4. Float share * equity clamping and edge bit patterns
    shares = [
        0, 1 << 63,
        bits(1.0), bits(-1.0), bits(0.5), bits(-0.5), bits(0.25), bits(1.0 / 3.0),
        bits(0.9999999), bits(2.0), bits(-2.0), bits(1e-15), bits(-1e-15),
        bits(1e20), bits(-1e20), bits(1.7976931348623157e308), bits(-1.7976931348623157e308),
        bits(2.2250738585072014e-308), bits(5e-324),
        0x3FEFFFFFFFFFFFFF,  # 1.0 - eps/2
        0x43DFFFFFFFFFFFFF,  # largest f64 < 2^63 (9223372036854774784.0)
        0x43E0000000000000,  # +2^63
        0xC3E0000000000000,  # -2^63
        0x7FF0000000000000,  # +Inf
        0xFFF0000000000000,  # -Inf
        0x7FF8000000000000,  # +qNaN
        0xFFF8000000000000,  # -qNaN
        0x7FF4000000000000,  # sNaN
    ]
    equities = [0, 1, -1, 2, -2, 100, -100, 1_000_000, 1 << 62, -(1 << 62), 9223372036854774784, I64_MAX, I64_MIN]
    for sh_bits in shares:
        for eq in equities:
            yield ("deque", 2, 0), 7, ((7, sh_bits),), 0, PARENT_ADDR, leaf(0), 0, (), [eq]

    # 5. Deterministic LCG random vectors mixing map forms, wrapping, children, and float shares
    rng = lcg(0x115F01)
    for idx in range(120):
        use_btree = bool(idx & 1)
        nfol = 1 + (next(rng) % 7)
        base_keys = sorted({1 + (next(rng) % 50) for _ in range(nfol)})
        entries = tuple((k, next(rng) if (next(rng) % 5 == 0) else bits(((next(rng) % 4000) - 1000) / 1000.0)) for k in base_keys)
        query = base_keys[next(rng) % len(base_keys)] if (idx % 4 != 0) else (1 + (next(rng) % 60))
        if use_btree:
            map_spec = ("btree", leaf(len(entries)), 0)
        else:
            cap = max(2, len(entries) + (next(rng) % 4))
            head = next(rng) % cap
            map_spec = ("deque", cap, head)
        mode = 2 if (idx % 3 == 0) else (idx % 3)
        nkids = (next(rng) % 5) if mode == 2 else (next(rng) % 3)
        kids = tuple(100 + i for i in range(nkids))
        amts = [s64(next(rng)) // (1 << (next(rng) % 40)) for _ in range(1 + nkids)]
        yield map_spec, query, entries, mode, PARENT_ADDR, leaf(nkids), 0, kids, amts


FOL_EQ_HEADER = "map_kind\tuser\tfollowers\tmode\tparent\tchildren\tamounts\tequity_projected\tlookups\toverflows"


def fol_eq_rows(image, patches=None, sink=None):
    rig = FollowerEquityRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for map_spec, user, followers, mode, parent, child_shape, child_height, children, amounts in fol_eq_cases():
        projected, overflows, lookups = rig.project(
            map_spec, user, followers, mode, parent, child_shape, child_height, children, amounts
        )
        is_follower = any(k == user for k, _ in followers)
        expected_lookups = [parent, *(children if mode == 2 else ())] if is_follower else []
        if lookups != expected_lookups:
            raise x.EvidenceError("lookups mismatch for user=%d: got %s want %s" % (user, lookups[:8], expected_lookups[:8]))
        map_kind = "%s:%d:%d" % map_spec if map_spec[0] == "deque" else "btree"
        fol_str = ",".join("%d:%#018x" % (k, b) for k, b in followers) or "-"
        kids_str = ",".join(map(str, children)) or "-"
        amts_str = ",".join(map(str, amounts))
        lookups_str = ",".join(map(str, lookups)) or "-"
        yield "\t".join((map_kind, str(user), fol_str, str(mode), str(parent), kids_str, amts_str,
                         str(projected), lookups_str, str(overflows)))


FOL_EQ_CONTROLS = (  # (va, original, replacement)
    (0x44AB044, 0x81, 0x80),  # jno -> jo: Map::Small (VecDeque) vs Map::Large (BTreeMap) discriminant
    (0x44AB06E, 0x18, 0x19),  # BTreeMap node key offset +0x218 -> +0x219
    (0x44AB0C3, 0x30, 0x38),  # BTreeMap FollowerState stride 0x30 -> 0x38
    (0x44AB128, 0x43, 0x42),  # cmovae -> cmovb: VecDeque ring-buffer wraparound check
    (0x44AB13C, 0x18, 0x20),  # VecDeque entry FollowerState offset +0x18 -> +0x20
    (0x44AB158, 0x8C, 0x8D),  # vault address offset +0x8c -> +0x8d
    (0x44AB16F, 0x02, 0x03),  # relationship parent tag 2 -> 3
    (0x44AB36E, 0x70, 0x71),  # jo -> jno: child equity signed overflow branch
    (0x44AB3B3, 0x3F, 0x3E),  # sar rcx, 0x3f -> 0x3e: saturation sign
    (0x44AB3F7, 0x59, 0x58),  # mulsd -> addsd: share * equity
    (0x44AB41C, 0x7F, 0x7E),  # jg -> jle: non-finite product -> 0 guard
    (0x44AB45B, 0x47, 0x46),  # cmova -> cmovbe: >= 2^63 saturation to i64::MAX
    (0x44AB46C, 0x4E, 0x4F),  # cmovle -> cmovg: max(0, projected) clamp
)


# --------------------------------------------------------------------------- follower_state_summary (max_distributable)
FOL_SUM, FOL_SUM_END = 0x44AC610, 0x44ACDB8
DEC_FROM_F64 = 0x5C43C60
DROP_ERR1 = 0x42320D0
DROP_ERR2 = 0x44E0810
SCALE_SLOT, SCALE_TARGET = 0x64E6468, 0x421E9D0
USER_MAP_GET = 0x4716BE0
PERP_TOTALS_SLOT, PERP_TOTALS_TARGET = 0x64E6D20, 0x3BEB980
ONCE_CALL_SLOT, ONCE_CALL_TARGET = 0x64DF9F0, 0x5C87D50
EMPTY_PERP_STATE = 0x64FDAF8
EMPTY_PERP_ADDR = 0x64FDA80
SUB_OVERFLOW_LOC = 0x648BA50

DECIMAL_REAL_SLOTS = (
    (0x64E6468, 0x421E9D0),
    (0x64EA6A0, 0x5C457A0),
    (0x64EA6B0, 0x5C442F0),
    (0x64EA6A8, 0x5C448A0),
    (0x64E0B20, 0x1560A40),
)
DECIMAL_REAL_FNS = frozenset({
    DEQUE_BSEARCH,
    DEC_FROM_F64,
    DROP_ERR1,
    DROP_ERR2,
    0x421E9D0,
    0x5C457A0,
    0x5C442F0,
    0x5C448A0,
    0x1560A40,
    0x5C46BB0,
    0x5C456C0,
    0x5C45180,
    0x5C46390,
    0x5C465C0,
    0x5C45560,
    0x5C46330,
})

PERPS_ADDR = x.HEAP_BASE + 0x500
PERP_ACC_PTR = x.HEAP_BASE + 0x800
LEADER_ADDR = 9001


class FollowerStateSummaryRig(FollowerEquityRig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        for slot, target in DECIMAL_REAL_SLOTS:
            self.memory.statics[slot] = target
        self.memory.statics[PERP_TOTALS_SLOT] = PERP_TOTALS_TARGET
        self.memory.statics[ONCE_CALL_SLOT] = ONCE_CALL_TARGET
        self.memory.statics[EMPTY_PERP_STATE] = 0
        self.real = DECIMAL_REAL_FNS
        self.calls = {
            AMOUNT_FN: self.amount,
            USER_MAP_GET: self.user_map_get,
        }
        self.slots = {
            MEMCMP_TOKEN: self.memcmp,
            REPORT_TARGET: self.report_any,
            PERP_TOTALS_TARGET: self.perp_totals,
            ONCE_CALL_TARGET: self.once_call,
        }

    def report_any(self, m):
        if m.regs[x.RDI] != 0:
            raise x.Halt("unexpected report kind")
        loc = m.regs[x.RSI]
        if loc == OVERFLOW_LOC:
            self.add_overflows += 1
        elif loc == SUB_OVERFLOW_LOC:
            self.sub_overflows += 1
        else:
            raise x.Halt("unexpected overflow location: %#x" % loc)

    def user_map_get(self, m):
        if m.regs[x.RDI] != PERPS_ADDR + 0x60:
            raise x.Halt("unexpected perps accounts ptr")
        key = int.from_bytes(m.memory.bytes_at(m.regs[x.RSI], 20), "big")
        self.perps_queries.append(key)
        m.regs[x.RAX] = PERP_ACC_PTR if self.perp_present else 0

    def once_call(self, m):
        if m.regs[x.RDI] != EMPTY_PERP_STATE:
            raise x.Halt("unexpected Once::call target")
        self.once_calls += 1
        self.memory.statics[EMPTY_PERP_STATE] = 0

    def perp_totals(self, m):
        expected_acc = PERP_ACC_PTR if self.perp_present else EMPTY_PERP_ADDR
        if m.regs[x.RSI] != expected_acc:
            raise x.Halt("unexpected perp account ptr: %#x != %#x" % (m.regs[x.RSI], expected_acc))
        if (m.regs[x.RDX] & 0xFF) != 1 or (m.regs[x.RCX] & 0xFF) != 1:
            raise x.Halt("unexpected totals flags")
        if m.regs[x.R9] != PERPS_ADDR + 0x148:
            raise x.Halt("unexpected assets ptr")
        if m.memory.read(m.regs[x.RSP], 8) != PERPS_ADDR:
            raise x.Halt("unexpected stack perps ptr")
        self.totals_calls += 1
        sret = m.regs[x.RDI]
        m.memory.write(sret, 8, self.perp_value & M64)
        m.memory.write(sret + 8, 8, 0)
        m.memory.write(sret + 16, 8, 0)
        m.memory.write(sret + 24, 8, 0)

    def summarize(
        self, map_spec, leader, followers, mode, parent, child_shape, child_height, children,
        amounts, perp_present, perp_value, lazy_uninit=False,
    ):
        memory = self.memory
        memory.reset(USED)
        self.arena = ARENA_START
        self.lookups = []
        self.add_overflows = 0
        self.sub_overflows = 0
        self.perps_queries = []
        self.totals_calls = 0
        self.once_calls = 0
        self.amounts = amounts
        self.perp_present = perp_present
        self.perp_value = perp_value
        memory.statics[EMPTY_PERP_STATE] = 1 if lazy_uninit else 0
        memory.write(CONTEXT, 8, PERPS_ADDR)
        memory.write(VAULT, 4, mode)
        memory.write(VAULT + 0x08, 8, self.set_node(child_shape, iter(children)) if children else 0)
        memory.write(VAULT + 0x10, 8, child_height)
        memory.write(VAULT + 0x18, 8, len(children))
        if map_spec[0] == "deque":
            _, cap, head = map_spec
            self.write_deque(followers, cap, head)
        else:
            _, map_shape, map_height = map_spec
            self.write_btree_map(followers, map_shape, map_height)
        memory.put_bytes(VAULT + 0x8C, address(parent))
        memory.put_bytes(VAULT + 0xA0, address(leader))
        raw = self.run(FOL_SUM, {x.RDI: VAULT, x.RSI: CONTEXT})
        return (raw & M64), self.add_overflows, self.sub_overflows, self.lookups, self.perps_queries, self.totals_calls


def fol_sum_cases():
    # 1. Leader lookup in BTreeMap & VecDeque (hits, misses, empty, multi-level, wrapped)
    yield ("btree", leaf(0), 0), LEADER_ADDR, (), 0, PARENT_ADDR, leaf(0), 0, (), [500_000_000], True, 400_000_000, False
    for count in (1, 3, 11):
        entries = tuple((10 * (i + 1), bits(0.1 * (i + 1))) for i in range(count))
        for query in (5, 10, 10 * (count // 2 + 1), 10 * count, 10 * count + 5):
            yield ("btree", leaf(count), 0), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [2_000_000_000], True, 1_500_000_000, False
    for height, fanout in ((1, 3), (2, 3)):
        sh = tree(height, fanout)
        n = shape_size(sh)
        entries = tuple((10 * (i + 1), bits((i + 1) / (n + 1))) for i in range(n))
        for query in (5, 10, 10 * (n // 2), 10 * n, 10 * n + 5):
            yield ("btree", sh, height), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [5_000_000_000], True, 4_000_000_000, False
    yield ("deque", 4, 0), LEADER_ADDR, (), 0, PARENT_ADDR, leaf(0), 0, (), [500_000_000], True, 400_000_000, False
    for cap, head, count in ((4, 0, 1), (8, 0, 5), (4, 3, 3), (8, 6, 7)):
        entries = tuple((10 * (i + 1), bits(0.2 * (i + 1))) for i in range(count))
        for query in (5, 10, 10 * (count // 2 + 1), 10 * count, 10 * count + 5):
            yield ("deque", cap, head), query, entries, 0, PARENT_ADDR, leaf(0), 0, (), [2_000_000_000], True, 1_500_000_000, False

    # 2. Inlined equity child walk (modes, heights 0..9, fanouts, add overflows)
    l_fol = ((LEADER_ADDR, bits(0.5)),)
    for mode in (0, 1, 2, 3, 0xFFFFFFFF):
        yield ("deque", 4, 0), LEADER_ADDR, l_fol, mode, PARENT_ADDR, leaf(2), 0, (1, 2), [300_000_000, 200_000_000, 50_000_000], True, 900_000_000, False
    yield ("btree", leaf(1), 0), LEADER_ADDR, l_fol, 2, PARENT_ADDR, leaf(0), 0, (), [300_000_000], True, 500_000_000, False
    for height, fanout in [(1, 2), (1, 6), (1, 12), (2, 3), *((h, 2) for h in range(2, 10))]:
        sh = tree(height, fanout)
        n = shape_size(sh)
        kids = tuple(range(1, n + 1))
        amts = [(10_000_000 + 130_000 * i) * (-1 if i % 4 == 3 else 1) for i in range(n + 1)]
        yield ("btree", leaf(1), 0), LEADER_ADDR, l_fol, 2, PARENT_ADDR, sh, height, kids, amts, True, 9_000_000_000, False
    # Add overflow + sub overflow
    yield ("btree", leaf(1), 0), LEADER_ADDR, ((LEADER_ADDR, bits(1.0)),), 2, PARENT_ADDR, leaf(2), 0, (1, 2), [I64_MAX, 1, -50], True, I64_MAX, False
    yield ("btree", leaf(1), 0), LEADER_ADDR, ((LEADER_ADDR, bits(1.0)),), 2, PARENT_ADDR, leaf(2), 0, (1, 2), [I64_MIN, -1, 10], True, I64_MAX, False
    yield ("deque", 4, 0), LEADER_ADDR, ((LEADER_ADDR, bits(1.0)),), 0, PARENT_ADDR, leaf(0), 0, (), [I64_MIN], True, 500_000_000, False
    yield ("deque", 4, 0), LEADER_ADDR, ((LEADER_ADDR, bits(1.0)),), 0, PARENT_ADDR, leaf(0), 0, (), [I64_MIN + 50_000_000], True, 500_000_000, False
    yield ("deque", 4, 0), LEADER_ADDR, ((LEADER_ADDR, bits(1.0)),), 0, PARENT_ADDR, leaf(0), 0, (), [I64_MIN + 100_000_000], True, 500_000_000, False

    # 3. Perps account absent / present, LazyLock uninit / init, perp_value cap boundaries
    for present in (False, True):
        for uninit in (False, True):
            for pv in (I64_MIN, -100, -1, 0, 1, 50_000_000, 100_000_000, 100_000_001, 500_000_000, I64_MAX):
                yield ("deque", 4, 0), LEADER_ADDR, ((LEADER_ADDR, bits(0.5)),), 0, PARENT_ADDR, leaf(0), 0, (), [300_000_000], present, pv, uninit

    # 4. Share & decimal scaling edge cases (invalid, 1e-15 boundary, scaler Err(0xac), half-to-even ties, huge shares)
    tiny = bits(1e-15)
    shares = [
        0, 1 << 63,
        bits(-1.0), bits(-1e-15), bits(5e-16), tiny - 1, tiny, tiny + 1,
        0x7FF0000000000000, 0xFFF0000000000000, 0x7FF8000000000000, 0xFFF8000000000000, 0x7FF4000000000000,
        bits(1e-14), bits(1e-12), bits(1e-11), bits(1.0842021724855044e-11), bits(1.0842021724855045e-11),
        bits(1e-10), bits(1e-8), bits(1e-6), bits(1e-4), bits(0.001), bits(0.01), bits(0.05),
        bits(0.1), bits(0.125), bits(0.25), bits(0.3), bits(1.0 / 3.0), bits(0.5), bits(0.7), bits(1.0),
        bits(1.5), bits(2.0), bits(3.0), bits(7.0), bits(100.0), bits(1e6),
        bits(100.0 / 100.0000005), bits(100.0 / 100.0000015),
        bits(200_000_000.0), bits(200_000_000.0 / 3.0), bits(200_000_000.0 / 5.0), bits(200_000_000.0 / 7.0),
        bits(80_000_000.0), bits(40_000_000.0), bits(1e12), bits(1e20), bits(1.7976931348623157e308),
    ]
    for sh_bits in shares:
        for eq in (0, 100_000_000, 500_000_000, 10_000_000_000_000, I64_MAX):
            yield ("deque", 2, 0), LEADER_ADDR, ((LEADER_ADDR, sh_bits),), 0, PARENT_ADDR, leaf(0), 0, (), [eq], True, I64_MAX, False

    # 5. Deterministic LCG random vectors
    rng = lcg(0x115F02)
    for idx in range(100):
        use_btree = bool(idx & 1)
        nfol = 1 + (next(rng) % 6)
        base_keys = sorted({1 + (next(rng) % 40) for _ in range(nfol)})
        entries = tuple((k, bits(max(1e-16, ((next(rng) % 20000) / 10000.0) * (10.0 ** ((next(rng) % 10) - 5))))) for k in base_keys)
        leader = base_keys[next(rng) % len(base_keys)] if (idx % 5 != 0) else (1 + (next(rng) % 50))
        if use_btree:
            map_spec = ("btree", leaf(len(entries)), 0)
        else:
            cap = max(2, len(entries) + (next(rng) % 4))
            head = next(rng) % cap
            map_spec = ("deque", cap, head)
        mode = 2 if (idx % 3 == 0) else (idx % 3)
        nkids = (next(rng) % 4) if mode == 2 else (next(rng) % 2)
        kids = tuple(200 + i for i in range(nkids))
        amts = [s64(next(rng)) // (1 << (16 + (next(rng) % 30))) for _ in range(1 + nkids)]
        pv = s64(next(rng)) // (1 << (16 + (next(rng) % 30)))
        yield map_spec, leader, entries, mode, PARENT_ADDR, leaf(nkids), 0, kids, amts, bool(idx % 2), pv, (idx % 7 == 0)


FOL_SUM_HEADER = (
    "map_kind\tleader\tfollowers\tmode\tparent\tchildren\tamounts\tperp_present\tperp_value\t"
    "max_distributable\tlookups\tperps_called\tadd_overflows\tsub_overflows"
)


def fol_sum_rows(image, patches=None, sink=None):
    rig = FollowerStateSummaryRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for (
        map_spec, leader, followers, mode, parent, child_shape, child_height, children,
        amounts, perp_present, perp_value, lazy_uninit,
    ) in fol_sum_cases():
        dist, add_ovf, sub_ovf, lookups, perps_queries, totals_calls = rig.summarize(
            map_spec, leader, followers, mode, parent, child_shape, child_height, children,
            amounts, perp_present, perp_value, lazy_uninit,
        )
        expected_lookups = [parent, *(children if mode == 2 else ())]
        if lookups != expected_lookups:
            raise x.EvidenceError("lookups mismatch: got %s want %s" % (lookups[:8], expected_lookups[:8]))
        is_leader_follower = any(k == leader for k, _ in followers)
        expected_perps = [parent] if is_leader_follower else []
        if perps_queries != expected_perps or totals_calls != len(expected_perps):
            raise x.EvidenceError("perps call mismatch: queries=%s totals=%d want=%s" % (
                perps_queries, totals_calls, expected_perps))
        map_kind = "%s:%d:%d" % map_spec if map_spec[0] == "deque" else "btree"
        fol_str = ",".join("%d:%#018x" % (k, b) for k, b in followers) or "-"
        kids_str = ",".join(map(str, children)) or "-"
        amts_str = ",".join(map(str, amounts))
        lookups_str = ",".join(map(str, lookups)) or "-"
        yield "\t".join((
            map_kind, str(leader), fol_str, str(mode), str(parent), kids_str, amts_str,
            "1" if perp_present else "0", str(perp_value),
            str(dist), lookups_str, str(totals_calls), str(add_ovf), str(sub_ovf),
        ))


FOL_SUM_CONTROLS = (  # (va, original, replacement)
    (0x44AC627, 0x8C, 0x8D),  # vault address offset +0x8c -> +0x8d
    (0x44AC642, 0x02, 0x03),  # relationship parent tag 2 -> 3
    (0x44AC8CB, 0xA0, 0xA1),  # leader address offset +0xa0 -> +0xa1
    (0x44AC8DB, 0x81, 0x80),  # jno -> jo: VecDeque vs BTreeMap discriminant
    (0x44AC90C, 0x18, 0x19),  # BTreeMap node key offset +0x218 -> +0x219
    (0x44AC9E9, 0x43, 0x42),  # cmovae -> cmovb: VecDeque ring-buffer wraparound
    (0x44AC9FE, 0x18, 0x20),  # VecDeque FollowerState offset +0x18 -> +0x20
    (0x44ACA24, 0x9F, 0x9E),  # setg -> setle: share finite guard
    (0x44ACA3B, 0x97, 0x96),  # seta -> setbe: 1e-15 > share threshold
    (0x44ACA4F, 0x5E, 0x59),  # divsd -> mulsd: 100.0 / share
    (0x44ACB44, 0x02, 0x00),  # Rounding::Always (2) -> Exact (0)
    (0x44ACB49, 0x06, 0x05),  # scaler decimal digits 6 -> 5
    (0x44ACB79, 0x80, 0x81),  # jo -> jno: equity - keep overflow branch
    (0x44ACB85, 0x4F, 0x4E),  # cmovg -> cmovle: max(0, equity - keep)
    (0x44ACCEA, 0x4F, 0x4E),  # cmovg -> cmovle: max(0, perp_value)
    (0x44ACCF1, 0x43, 0x42),  # cmovae -> cmovb: min(spare, perp_value)
)


# --------------------------------------------------------------------------- relationship_equity_helper (lockup_until)
LOCKUP, LOCKUP_END = 0x44ACDC0, 0x44AD02C
DUR_FROM_SECS_SLOT, DUR_FROM_SECS_TARGET = 0x64E0F70, 0x15ED960
NAIVE_TIME_ADD_SLOT, NAIVE_TIME_ADD_TARGET = 0x64E0F78, 0x162A9A0
NAIVE_DATE_ADD_SLOT, NAIVE_DATE_ADD_TARGET = 0x64E0AA0, 0x16290D0
NAIVE_DATETIME_MAX_VA = 0x4679D0

SRET_BUF = x.HEAP_BASE + 0x200
LOCKUP_REAL_FNS = frozenset({
    DEQUE_BSEARCH,
    NAIVE_TIME_ADD_TARGET,
    NAIVE_DATE_ADD_TARGET,
})


def is_leap_year(year):
    return (year % 4 == 0) and (year % 100 != 0 or year % 400 == 0)


def days_from_civil(year, month, day):
    """Howard Hinnant's proleptic Gregorian days since 1970-01-01."""
    y = year - (1 if month <= 2 else 0)
    era = y // 400
    yoe = y - era * 400
    doy = (153 * (month + (-3 if month > 2 else 9)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def pack_chrono_date(year, month, day):
    """Pack (year, month, day) into chrono 0.4 NaiveDate raw i32: (year<<13) | (ord<<4) | flags."""
    jan1_days = days_from_civil(year, 1, 1)
    ordinal = days_from_civil(year, month, day) - jan1_days + 1
    r = (jan1_days + 2) % 7
    low3 = 7 if r == 0 else r
    flags = (0 if is_leap_year(year) else 8) | low3
    return ((year << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF


class LockupUntilRig(FollowerEquityRig):
    def __init__(self, image, patches=None):
        super().__init__(image, patches)
        self.memory.statics[DUR_FROM_SECS_SLOT] = DUR_FROM_SECS_TARGET
        self.memory.statics[NAIVE_TIME_ADD_SLOT] = NAIVE_TIME_ADD_TARGET
        self.memory.statics[NAIVE_DATE_ADD_SLOT] = NAIVE_DATE_ADD_TARGET
        self.real = LOCKUP_REAL_FNS
        self.calls = {}
        self.slots = {
            MEMCMP_TOKEN: self.memcmp,
            DUR_FROM_SECS_TARGET: self.duration_from_secs,
        }

    def duration_from_secs(self, m):
        if (m.xmm[0] & M64) != self.expected_lockup_bits:
            raise x.Halt("lockup_secs xmm0 mismatch: got %#x want %#x" % (
                m.xmm[0] & M64, self.expected_lockup_bits))
        self.dur_calls += 1
        m.keep_rdx = True
        m.regs[x.RAX] = self.dur_secs & M64
        m.regs[x.RDX] = self.dur_nanos & 0xFFFFFFFF

    def map_node_lockup(self, shape, entries):
        """BTreeMap<[u8; 20], FollowerState(48B)> with lockup_start (12B) at value +0x24."""
        at = self.alloc(0x360)
        memory, count = self.memory, 0
        memory.write(at + 0x210, 8, 0)
        for slot, part in enumerate(shape):
            if isinstance(part, tuple):
                child = self.map_node_lockup(part, entries)
                edge = slot // 2
                memory.write(child + 0x210, 8, at)
                memory.write(child + 0x2F4, 2, edge)
                memory.write(at + 0x2F8 + 8 * edge, 8, child)
            else:
                key, dt_raw, secs, frac = next(entries)
                val_addr = at + 0x30 * count
                memory.write(val_addr + 0x24, 4, dt_raw)
                memory.write(val_addr + 0x28, 4, secs)
                memory.write(val_addr + 0x2C, 4, frac)
                memory.put_bytes(at + 0x218 + 20 * count, address(key))
                count += 1
        memory.write(at + 0x2F6, 2, count)
        return at

    def write_deque_lockup(self, entries, cap, head):
        """VecDeque<([u8; 20], FollowerState(48B))> with lockup_start at entry +0x18 +0x24 = +0x3c."""
        memory = self.memory
        buf = self.alloc(cap * 72) if cap else 0x1000
        for idx, (key, dt_raw, secs, frac) in enumerate(entries):
            slot = (head + idx) % cap
            val_addr = buf + slot * 72 + 0x18
            memory.put_bytes(buf + slot * 72, address(key))
            memory.write(val_addr + 0x24, 4, dt_raw)
            memory.write(val_addr + 0x28, 4, secs)
            memory.write(val_addr + 0x2C, 4, frac)
        memory.write(VAULT + 0x50, 8, cap)
        memory.write(VAULT + 0x58, 8, buf)
        memory.write(VAULT + 0x60, 8, head)
        memory.write(VAULT + 0x68, 8, len(entries))

    def write_btree_map_lockup(self, entries, shape, height):
        memory = self.memory
        root = self.map_node_lockup(shape, iter(entries)) if entries else 0
        memory.write(VAULT + 0x50, 8, 1 << 63)
        memory.write(VAULT + 0x58, 8, root)
        memory.write(VAULT + 0x60, 8, height)
        memory.write(VAULT + 0x68, 8, len(entries))

    def lockup_until(self, map_spec, user, followers, lockup_bits, dur_secs, dur_nanos):
        memory = self.memory
        memory.reset(USED)
        self.arena = ARENA_START
        self.dur_calls = 0
        self.expected_lockup_bits = lockup_bits
        self.dur_secs = dur_secs
        self.dur_nanos = dur_nanos
        if map_spec[0] == "deque":
            _, cap, head = map_spec
            self.write_deque_lockup(followers, cap, head)
        else:
            _, map_shape, map_height = map_spec
            self.write_btree_map_lockup(followers, map_shape, map_height)
        memory.write(VAULT + 0x78, 8, lockup_bits)
        memory.put_bytes(USER_BUF, address(user))
        ret = self.run(LOCKUP, {x.RDI: SRET_BUF, x.RSI: VAULT, x.RDX: USER_BUF})
        if ret != SRET_BUF:
            raise x.Halt("sret return pointer mismatch: %#x" % ret)
        out_date = memory.read(SRET_BUF, 4)
        out_secs = memory.read(SRET_BUF + 4, 4)
        out_frac = memory.read(SRET_BUF + 8, 4)
        return out_date, out_secs, out_frac, self.dur_calls


def lockup_cases():
    d_epoch = pack_chrono_date(1970, 1, 1)
    d_2025 = pack_chrono_date(2025, 6, 15)
    d_leap = pack_chrono_date(2024, 2, 28)
    d_nonleap = pack_chrono_date(2023, 2, 28)
    d_y2k = pack_chrono_date(1999, 12, 31)
    d_pre = pack_chrono_date(1969, 12, 31)
    d_near_max = pack_chrono_date(262142, 12, 30)
    d_max_day = pack_chrono_date(262142, 12, 31)
    d_262000 = pack_chrono_date(262000, 1, 1)
    d_min = pack_chrono_date(-262143, 1, 1)

    # 1. Follower map forms: BTreeMap (empty, leaf, height 1, height 2) - hits and misses
    yield ("btree", leaf(0), 0), 10, (), bits(86400.0), 86400, 0
    for count in (1, 3, 11):
        entries = tuple((10 * (i + 1), d_2025, 1000 * i, 123_456 * i) for i in range(count))
        for query in (5, 10, 10 * (count // 2 + 1), 10 * count, 10 * count + 5):
            yield ("btree", leaf(count), 0), query, entries, bits(86400.0), 86400, 0
    for height, fanout in ((1, 3), (2, 3)):
        sh = tree(height, fanout)
        n = shape_size(sh)
        entries = tuple((10 * (i + 1), d_2025, 60 * i, i) for i in range(n))
        for query in (5, 10, 10 * (n // 2), 10 * n, 10 * n + 5):
            yield ("btree", sh, height), query, entries, bits(20.0), 20, 0

    # 2. Follower map forms: VecDeque (empty, unwrapped, wrapped front & back)
    yield ("deque", 4, 0), 10, (), bits(20.0), 20, 0
    for cap, head, count in ((4, 0, 1), (8, 0, 5), (4, 3, 3), (8, 6, 7)):
        entries = tuple((10 * (i + 1), d_2025, 3600 * (i + 1), 500_000_000) for i in range(count))
        for query in (5, 10, 10 * (count // 2 + 1), 10 * count, 10 * count + 5):
            yield ("deque", cap, head), query, entries, bits(86400.0), 86400, 250_000_000

    # 3. Calendar boundaries (midnight, leap day, non-leap Feb 28, Y2K, pre-epoch, NaiveDate::MIN)
    calendar_starts = (
        (d_epoch, 0, 0),
        (d_pre, 86399, 500_000_000),
        (d_leap, 86300, 999_999_999),
        (d_nonleap, 86300, 999_999_999),
        (d_y2k, 86390, 0),
        (d_2025, 43200, 123_456_789),
        (d_min, 0, 0),
        (d_near_max, 43200, 0),
        (d_max_day, 86399, 0),
        (d_262000, 0, 0),
    )
    durations = (
        (0, 0),
        (0, 1),
        (0, 500_000_000),
        (0, 999_999_999),
        (1, 0),
        (20, 0),
        (100, 1),
        (86399, 999_999_999),
        (86400, 0),
        (86400, 500_000_000),
        (172800, 0),
        (365 * 86400, 0),
        (366 * 86400, 0),
        # i64::MAX nanosecond clamping edges (both 64-bit cmovae and 128-bit rdx!=0 cmovne)
        (9_223_372_036, 854_775_806),  # i64::MAX - 1 ns
        (9_223_372_036, 854_775_807),  # i64::MAX ns
        (9_223_372_036, 854_775_808),  # i64::MAX + 1 ns (cmovae)
        (18_446_744_073, 709_551_615), # ~u64::MAX ns (rdx==0, cmovae)
        (18_446_744_074, 0),           # > 2^64 ns with low 64 bits < i64::MAX (rdx!=0, cmovne)
        (100_000_000_000, 123_456_789),# large rdx!=0
        (M64, 999_999_999),            # Duration::MAX
    )
    for dt_raw, st_secs, st_frac in calendar_starts:
        for d_secs, d_nanos in durations:
            lf_bits = bits(float(d_secs) + d_nanos * 1e-9)
            yield ("deque", 2, 0), 7, ((7, dt_raw, st_secs, st_frac),), lf_bits, d_secs, d_nanos

    # 4. Deterministic LCG random vectors
    rng = lcg(0x115F03)
    for idx in range(80):
        use_btree = bool(idx & 1)
        nfol = 1 + (next(rng) % 6)
        base_keys = sorted({1 + (next(rng) % 40) for _ in range(nfol)})
        entries = []
        for k in base_keys:
            yr = 262140 + (next(rng) % 3) if (idx % 6 == 0) else (1970 + (next(rng) % 80))
            mo = 1 + (next(rng) % 12)
            dy = 1 + (next(rng) % 28)
            entries.append((k, pack_chrono_date(yr, mo, dy), next(rng) % 86400, next(rng) % 1_000_000_000))
        entries = tuple(entries)
        query = base_keys[next(rng) % len(base_keys)] if (idx % 4 != 0) else (1 + (next(rng) % 50))
        if use_btree:
            map_spec = ("btree", leaf(len(entries)), 0)
        else:
            cap = max(2, len(entries) + (next(rng) % 4))
            head = next(rng) % cap
            map_spec = ("deque", cap, head)
        d_secs = next(rng) % (1000 * 86400) if (idx % 5 != 0) else (next(rng) % (1 << 40))
        d_nanos = next(rng) % 1_000_000_000
        yield map_spec, query, entries, bits(float(d_secs) + d_nanos * 1e-9), d_secs, d_nanos


LOCKUP_HEADER = (
    "map_kind\tuser\tfollowers\tlockup_secs_bits\tdur_secs\tdur_nanos\t"
    "out_date_raw\tout_secs\tout_frac\tdur_called"
)


def lockup_rows(image, patches=None, sink=None):
    rig = LockupUntilRig(image, patches)
    if sink is not None:
        sink.append(rig)
    for map_spec, user, followers, lockup_bits, dur_secs, dur_nanos in lockup_cases():
        out_date, out_secs, out_frac, dur_calls = rig.lockup_until(
            map_spec, user, followers, lockup_bits, dur_secs, dur_nanos
        )
        is_follower = any(k == user for k, _, _, _ in followers)
        if dur_calls != (1 if is_follower else 0):
            raise x.EvidenceError("duration_from_secs call count mismatch: got %d want %d" % (
                dur_calls, 1 if is_follower else 0))
        map_kind = "%s:%d:%d" % map_spec if map_spec[0] == "deque" else "btree"
        fol_str = ",".join("%d:%#010x:%d:%d" % e for e in followers) or "-"
        yield "\t".join((
            map_kind, str(user), fol_str, "%#018x" % lockup_bits, str(dur_secs), str(dur_nanos),
            "%#010x" % out_date, str(out_secs), str(out_frac), str(dur_calls),
        ))


LOCKUP_CONTROLS = (  # (va, original, replacement)
    (0x44ACDE2, 0x81, 0x80),  # jno -> jo: VecDeque vs BTreeMap discriminant
    (0x44ACE10, 0x18, 0x19),  # BTreeMap node key offset +0x218 -> +0x219
    (0x44ACE63, 0x30, 0x38),  # BTreeMap FollowerState stride 0x30 -> 0x38
    (0x44ACECC, 0x43, 0x42),  # cmovae -> cmovb: VecDeque ring-buffer wraparound
    (0x44ACEE0, 0x18, 0x20),  # VecDeque FollowerState offset +0x18 -> +0x20
    (0x44ACEF0, 0x1A, 0x1B),  # non-follower Unix epoch raw date 0xf6401a -> 0xf6401b
    (0x44ACF0C, 0x24, 0x28),  # FollowerState lockup_start offset +0x24 -> +0x28
    (0x44ACF17, 0x78, 0x70),  # Vault lockup_secs offset +0x78 -> +0x70
    (0x44ACF43, 0x43, 0x42),  # cmovae -> cmovb: 64-bit i64::MAX nanos saturation
    (0x44ACF4A, 0x45, 0x44),  # cmovne -> cmove: 128-bit high-word i64::MAX nanos saturation
    (0x44ACF62, 0x00, 0x01),  # 1_000_000_000 ns/s multiplier low byte
    (0x44ACFE9, 0x74, 0x75),  # je -> jne: NaiveDate::add_days overflow -> NaiveDateTime::MAX
    (0x44AD006, 0xC6, 0xC7),  # NaiveDateTime::MAX .rodata RIP displacement
)


# --------------------------------------------------------------------------- driver
def mutate(image, rows_fn, address_, original, replacement, baseline):
    if image.blob[image.offset(address_)] != original:
        raise x.EvidenceError("control byte moved: %#x (got %#x want %#x)" % (
            address_, image.blob[image.offset(address_)], original))
    changed, stopped = 0, False
    try:
        for want, got in zip(baseline, rows_fn(image, {address_: replacement})):
            changed += want != got
    except (x.Halt, x.EvidenceError):
        stopped = True
    if not changed and not stopped:
        raise x.EvidenceError("control %#x has no effect" % address_)
    return {"va": hex(address_), "from": original, "to": replacement, "rows_changed": changed, "stopped": stopped}


def run_section(image, name, start, end, header, rows_fn, controls, out_path, write):
    if image.exact_fde(start) != (start, end):
        raise x.EvidenceError("%s FDE moved" % name)
    sink = []
    lines = list(rows_fn(image, None, sink))
    body = [row.va for row in x.decode_range(image, start, end)]
    missed = [hex(va) for va in body if va not in sink[0].seen]
    control_results = [mutate(image, rows_fn, *c, lines) for c in controls]
    table = header + "\n" + "\n".join(lines) + "\n"
    if write:
        out_path.write_text(table)
    elif out_path.read_text() != table:
        raise x.EvidenceError("%s rows differ" % out_path)
    offset = image.offset(start)
    return {
        "start": hex(start),
        "end": hex(end),
        "instructions": len(body),
        "executed": len(body) - len(missed),
        "not_executed": missed,
        "body_sha256": hashlib.sha256(image.blob[offset:offset + end - start]).hexdigest(),
        "controls": control_results,
        "rows": {
            "path": str(out_path.relative_to(ROOT)),
            "count": len(lines),
            "sha256": hashlib.sha256(table.encode()).hexdigest(),
        },
    }


EXPECTED_OFFLINE_LOG_EXACT = ['follower_equity_projection: 574 rows, 263/276 insns, 13 controls', 'follower_state_summary: 460 rows, 393/423 insns, 16 controls', 'relationship_equity_helper: 327 rows, 153/154 insns, 13 controls', '   Compiling vaults v0.1.0 (/workspace/workers/vaults-fol/src/vaults)', '    Finished `release` profile [optimized] target(s) in 1.50s', '     Running tests/follower_equity_projection_115.rs (src/vaults/target/release/deps/follower_equity_projection_115-4ec470bb56752a2f)', '', 'running 1 test', 'test follower_equity_projection_matches_interpreted_binary_rows ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/follower_state_summary_115.rs (src/vaults/target/release/deps/follower_state_summary_115-0461d5d130ccc502)', '', 'running 1 test', 'test follower_state_summary_matches_interpreted_binary_rows ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '', '     Running tests/relationship_equity_helper_115.rs (src/vaults/target/release/deps/relationship_equity_helper_115-a7d5b74fe0bc436c)', '', 'running 1 test', 'test relationship_equity_helper_matches_interpreted_binary_rows ... ok', '', 'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s', '']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    write = parser.parse_args().write
    image = x.load_image()
    if image.exact_fde(DEQUE_BSEARCH) != (DEQUE_BSEARCH, DEQUE_BSEARCH_END):
        raise x.EvidenceError("VecDeque binary_search FDE moved")
    if image.relative().get(REPORT_SLOT) != REPORT_TARGET:
        raise x.EvidenceError("overflow report slot moved")
    for slot, target in (
        *DECIMAL_REAL_SLOTS,
        (PERP_TOTALS_SLOT, PERP_TOTALS_TARGET),
        (ONCE_CALL_SLOT, ONCE_CALL_TARGET),
        (DUR_FROM_SECS_SLOT, DUR_FROM_SECS_TARGET),
        (NAIVE_TIME_ADD_SLOT, NAIVE_TIME_ADD_TARGET),
        (NAIVE_DATE_ADD_SLOT, NAIVE_DATE_ADD_TARGET),
    ):
        if image.relative().get(slot) != target:
            raise x.EvidenceError("slot %#x moved" % slot)
    sections = {
        "follower_equity_projection": run_section(
            image, "follower_equity_projection", FOL_EQ, FOL_EQ_END, FOL_EQ_HEADER,
            fol_eq_rows, FOL_EQ_CONTROLS, TESTS / "follower_equity_projection_115.tsv", write,
        ),
        "follower_state_summary": run_section(
            image, "follower_state_summary", FOL_SUM, FOL_SUM_END, FOL_SUM_HEADER,
            fol_sum_rows, FOL_SUM_CONTROLS, TESTS / "follower_state_summary_115.tsv", write,
        ),
        "relationship_equity_helper": run_section(
            image, "relationship_equity_helper", LOCKUP, LOCKUP_END, LOCKUP_HEADER,
            lockup_rows, LOCKUP_CONTROLS, TESTS / "relationship_equity_helper_115.tsv", write,
        ),
    }
    result = {"target_sha256": x.SHA256, "sections": sections}
    text = json.dumps(result, indent=1) + "\n"
    if write:
        RESULT.write_text(text)
    elif RESULT.read_text() != text:
        raise x.EvidenceError("verification.json differs")
    for name, info in sections.items():
        print("%s: %d rows, %d/%d insns, %d controls" % (
            name, info["rows"]["count"], info["executed"], info["instructions"], len(info["controls"])))


if __name__ == "__main__":
    main()
