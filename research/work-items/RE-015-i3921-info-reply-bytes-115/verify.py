#!/usr/bin/env python3
"""RE-015 #3921: complete /info reply bytes of node #115, interpreted from the selector 0x2f00c30.

The reply selector 0x2f00c30 takes an info reply by value, jumps through its 55-entry table at
0x642598 to one arm, and that arm calls the reply's JSON constructor (serde_json::to_vec, a
HeaderMap with Content-Type, Bytes, status 200) and drops the payload. This script interprets
that code from the pinned ELF with tools/x86_115.py (the binary is read as data, never run).
Every function the selector reaches runs from #115 bytes: the arm, the constructor, the type's
Serialize impl, serde_json's map/sequence/escape code, the f64 text helper 0x44a61d0 with the
core::fmt float formatter, http's HeaderMap insert and Bytes::from. Only the allocator entry
points (jemalloc malloc/realloc/sdallocx) and libc memcpy/memmove/memset are served by Python.

Each case builds one reply in memory, runs the selector, and records the status, the
Content-Type value and the body bytes. The payload's heap blocks are allocated by the served
allocator; the run must free every one of them with its exact size, and leave live only the
four blocks of the reply (body buffer, Bytes shared header, HeaderMap indices and entries).
That check ties each payload layout used here to the node's own drop code.

    python3 verify.py --write      # regenerate replies.tsv
    python3 verify.py --check      # recompute, compare with replies.tsv, run mutation controls
"""
from __future__ import annotations

import argparse
import calendar
import collections
import datetime
import hashlib
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import x86_115 as X  # noqa: E402

OUT_TSV = HERE / 'replies.tsv'

SELECTOR, TABLE, TABLE_LEN = 0x2F00C30, 0x642598, 55
ESCAPE_SLOT = 0x64E13D8          # serde_json ESCAPE table, read by format_escaped_str 0x2ecabd0
ALLOCATOR = {  # slot -> (RELATIVE target, role)
    0x64DF480: (0x6355830, 'malloc'),
    0x64DF588: (0x635A7A0, 'realloc'),
    0x64DF4A0: (0x635DE30, 'sdallocx'),
    0x64DF590: (0x63577F0, 'mallocx'),
    0x64DF580: (0x635A790, 'rallocx'),
    0x64DF498: (0x141E264, 'alloc_error'),
}
SERVED = ('malloc', 'realloc', 'sdallocx')
H = X.HEAP_BASE
OUT, REPLY, ARENA = H + 0x100, H + 0x400, H + 0x10000
STEP_LIMIT = 3_000_000

# Reply layout written by the constructors (observed in this run, offsets into OUT).
HDR_ENTRIES_CAP, HDR_ENTRIES_PTR, HDR_ENTRIES_LEN = 0x20, 0x28, 0x30
HDR_INDICES_PTR, HDR_INDICES_LEN = 0x50, 0x58
BODY_VTABLE, BODY_PTR, BODY_LEN, BODY_DATA, STATUS = 0x68, 0x70, 0x78, 0x80, 0x88
# HeaderMap bucket: value Bytes at +0x18 (vtable, ptr, len, data), key repr at +0x40/+0x48.
BUCKET_VALUE_PTR, BUCKET_VALUE_LEN, BUCKET_KEY_TAG, BUCKET_KEY_STD = 0x20, 0x28, 0x40, 0x48

# Jump-table index -> constructor the arm calls (read from the selector, checked below).
ARMS = {
    7: ('outcomeDeployerLimits', 0x2EFD690),
    16: ('userVaultEquities', 0x2EF8D60),
    22: ('userRateLimit', 0x2EFE1A0),
    26: ('votes', 0x2EFCAA0),
    24: ('spotPairDeployAuctionStatus', 0x2EFFC50),
    25: ('perpDeployAuctionStatus', 0x2EFFC50),
    27: ('delegations', 0x2EFBF90),
    28: ('delegatorSummary', 0x2EF4290),
    29: ('maxBuilderFee', 0x2F00030),
    30: ('userToMultiSigSigners', 0x2EF76E0),
    34: ('marginTable', 0x2EFB720),
    38: ('perpDexStatus', 0x2EFC6F0),
    36: ('perpDexLimits', 0x2EF6430),
    33: ('validatorL1Votes', 0x2EF9DD0),  # -> 0x2eb6900 -> row writer 0x2ed6430
    0: ('fileSnapshot', 0x2EFB430),
    14: ('maxMarketOrderNtls', 0x2EF6820),  # -> 0x2eb1920
    31: ('userRole', 0x2EFDDF0),  # -> 0x2ee27b0
    32: ('perpsAtOpenInterestCap', 0x2EF4640),
    37: ('userDexAbstraction', 0x2EF7AC0),
    42: ('userAbstraction', 0x2EF6BD0),  # -> 0x2ede720
    44: ('perpCategories', 0x2EF9940),
    50: ('approvedBuilders', 0x2EF6F80),  # -> 0x2eb1d90
    40: ('borrowLendReserveState', 0x2EF85D0),
    43: ('perpAnnotation', 0x2EF81E0),  # -> 0x2f052a0
    46: ('tokenAnnotation', 0x2EF81E0),
    52: ('outcomeTemplates', 0x2EF49F0),
    23: ('spotDeployState', 0x2EF89B0),
    53: ('aqav2InterestHistory', 0x2EFBAD0),
    51: ('gossipPriorityAuctionStatus', 0x2F003B0),
    48: ('settledOutcome', 0x2EF4DA0),
    49: ('settledQuestion', 0x2EF7DF0),
    39: ('borrowLendUserState', 0x2EF5180),
    41: ('allBorrowLendReserveStates', 0x2EF94C0),
    10: ('openOrders', 0x2EFE900),
    12: ('frontendOpenOrders', 0x2EFC340),
    11: ('exchangeStatus', 0x2EFF8A0),
    35: ('perpDexs', 0x2EF5530),
    6: ('outcomeMeta', 0x2EFECB0),
    54: ('userStarState', 0x2F00880),
    17: ('leadingVaults', 0x2EFA530),
    18: ('extraAgents', 0x2EFB080),
    3: ('meta', 0x2EFDA40),
    4: ('allPerpMetas', 0x2EFA8E0),
    5: ('spotMeta', 0x2EF5C90),
    45: ('perpConciseAnnotations', 0x2EFD200),
    47: ('tokenConciseAnnotations', 0x2EFF060),
    8: ('clearinghouseState', 0x2EFA180),
    9: ('spotClearinghouseState', 0x2EFE550),
    13: ('activeAssetData', 0x2EFF4F0),
    15: ('vaultSummaries', 0x2EF7330),
    19: ('subAccounts', 0x2EF6040),
    20: ('subAccounts2', 0x2EFAC90),
    21: ('userFees', 0x2EF9110),
    1: ('webData2', 0x2EFCE50),  # Box<WebData2> -> 0x2f13180
    2: ('webData3', 0x2EF58E0),  # -> 0x2f134b0
}


class Fail(Exception):
    pass


def need(cond, why):
    if not cond:
        raise Fail(why)


def f64(v: float) -> int:
    return struct.unpack('<Q', struct.pack('<d', v))[0]


class Heap:
    """Bump allocator that never reuses memory; a free must name a live block and its size."""

    def __init__(self):
        self.calls = collections.Counter()
        self.next, self.live = ARENA, {}

    def take(self, size):
        need(0 < size <= 0x10000, 'allocation of %#x bytes' % size)
        at = self.next
        self.next += -(-size // 16) * 16 + 16
        need(self.next <= H + X.HEAP_SIZE, 'arena exhausted')
        self.live[at] = size
        return at

    def malloc(self, m):
        self.calls['malloc'] += 1
        m.regs[X.RAX] = self.take(m.regs[X.RDI])

    def realloc(self, m):
        self.calls['realloc'] += 1
        old, size = m.regs[X.RDI], m.regs[X.RSI]
        need(old in self.live, 'realloc of %#x, not live' % old)
        at = self.take(size)
        m.memory.copy(at, old, min(size, self.live.pop(old)))
        m.regs[X.RAX] = at

    def sdallocx(self, m):
        self.calls['sdallocx'] += 1
        at, size, flags = m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX] & 0xFFFFFFFF
        need(self.live.get(at) == size and flags == 0, 'sdallocx(%#x, %#x, %#x), live %r' % (at, size, flags, self.live.get(at)))
        del self.live[at]


def refuse(role):
    def hook(m):
        raise Fail('unexpected %s call' % role)
    return hook


def memcpy(m):
    m.memory.copy(m.regs[X.RDI], m.regs[X.RSI], m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def memset(m):
    m.memory.put_bytes(m.regs[X.RDI], bytes([m.regs[X.RSI] & 0xFF]) * m.regs[X.RDX])
    m.regs[X.RAX] = m.regs[X.RDI]


def machine(img, patches=None):
    m = X.Machine(img, patches)
    m.step_limit = STEP_LIMIT
    m.memory.statics.update(img.relative())
    heap = Heap()
    replaced = set()
    for _slot, (target, role) in ALLOCATOR.items():
        m.slots[target] = m.calls[target] = getattr(heap, role) if role in SERVED else refuse(role)
        replaced.add(target)
    dynsym, dynstr = img.named['.dynsym'], img.named['.dynstr']
    hooks = {b'memcpy': memcpy, b'memmove': memcpy, b'memset': memset}
    found = set()
    for slot, kind, _, sym in img.relocations():
        if kind in (6, 7) and sym:
            at = struct.unpack_from('<I', img.blob, dynsym['offset'] + 24 * sym)[0] + dynstr['offset']
            name = img.blob[at:img.blob.index(b'\0', at)]
            if name in hooks:
                fake = 0xFEED0000 + 8 * len(found)
                m.memory.statics[slot] = fake
                m.slots[fake] = hooks[name]
                found.add(name)
    need(found == set(hooks), 'libc slots %s' % sorted(found))
    m.real = frozenset(img.starts) - replaced
    return m, heap


# ---------------------------------------------------------------- payload builders

class Builder:
    def __init__(self, m, heap):
        self.m, self.heap = m, heap

    def string(self, dst, text: bytes):
        """String {cap, ptr, len}; an empty String has no block (dangling ptr 1)."""
        if text:
            p = self.heap.take(len(text))
            self.m.memory.put_bytes(p, text)
            self.m.memory.put_bytes(dst, struct.pack('<3Q', len(text), p, len(text)))
        else:
            self.m.memory.put_bytes(dst, struct.pack('<3Q', 0, 1, 0))

    def vec(self, dst, rows: list[bytes], stride: int, align: int = 8):
        if rows:
            p = self.heap.take(stride * len(rows))
            for i, row in enumerate(rows):
                need(len(row) == stride, 'row size')
                self.m.memory.put_bytes(p + i * stride, row)
            self.m.memory.put_bytes(dst, struct.pack('<3Q', len(rows), p, len(rows)))
        else:
            self.m.memory.put_bytes(dst, struct.pack('<3Q', 0, align, 0))


# B-tree node layouts (std BTreeMap, capacity 11). Parent and keys normally start at +0 and +8.
# The leaf ends with parent_idx and len (u16 each). An internal node appends 12 edge pointers.
#   BTreeSet<[u8; 20]>: leaf 0xe8 (keys 20 B; parent_idx +0xe4, len +0xe6; destructor 0x2f0c9d0).
#   BTreeMap<String, f64>: leaf 0x170 (keys 24 B, values 8 B from +0x110; parent_idx +0x168,
#   len +0x16a; edges +0x170 -- the loads in the coinToOiCap writer 0x2eb3470).
TREE = (0,)


def RING(cap, head):  # noqa: N802
    return (1, cap, head)


SET20 = dict(leaf=0xE8, key=20, val_at=None, val=0, pidx=0xE4, len=0xE6)
MAP_STR_F64 = dict(leaf=0x170, key=24, val_at=0x110, val=8, pidx=0x168, len=0x16A)
SET_STR = dict(leaf=0x118, key=24, val_at=None, val=0, pidx=0x110, len=0x112)
MAP_STR_STR = dict(leaf=0x220, key=24, val_at=0x110, val=24, pidx=0x218, len=0x21A)
MAP_STR_HINT = dict(leaf=0x120, key=24, val_at=0x114, val=1, pidx=0x110, len=0x112)
# 0x2eb79a0, 0x2eb7a60: eleven 32-byte values, parent link, then four-byte NaiveDate keys.
MAP_DAY_SUPPLY = dict(leaf=0x198, parent=0x160, key_at=0x168, key=4, val_at=0, val=32, pidx=0x194, len=0x196)
# BTreeSet<u64> (namedOutcomes writer 0x2ec5f70, drop 0x2f0cfc0): leaf 0x68 (parent +0, 11 u64 keys
# from +8, parent_idx +0x60, len +0x62), internal 0xc8 (12 edges from +0x68).
SET_U64 = dict(leaf=0x68, key=8, val_at=None, val=0, pidx=0x60, len=0x62)
# BTreeMap<u64, BorrowLendTokenState> (arm 39 writer 0x2eae410, drop 0x2f0e190): leaf 0x278 (11 48-B
# values from +0, parent +0x210, 11 u64 keys from +0x218, parent_idx +0x270, len +0x272), internal 0x2d8.
MAP_U64_TOKEN_STATE = dict(leaf=0x278, parent=0x210, key_at=0x218, key=8, val_at=0, val=0x30,
                           pidx=0x270, len=0x272)
# BTreeMap<u64, Option<BorrowLendReserveState>> (arm 41 writer 0x2eb1f00, drop 0x2f0d460): leaf 0x488
# (11 96-B values from +0, parent +0x420, 11 u64 keys from +0x428, parent_idx +0x480, len +0x482),
# internal 0x4e8.
MAP_U64_OPT_RESERVE = dict(leaf=0x488, parent=0x420, key_at=0x428, key=8, val_at=0, val=0x60,
                           pidx=0x480, len=0x482)
# BTreeMap<SubDeployerVariant, BTreeSet<[u8; 20]>> (arm 35 writer 0x2eafcb0, drop 0x2f0cd20 ->
# 0x2f099c0): leaf 0x120 (parent +0, 11 24-B BTreeSet values from +8, parent_idx +0x110,
# len +0x112, 11 1-B variant keys from +0x114), internal 0x180 (12 edges from +0x120).
MAP_SUB_DEPLOYERS = dict(leaf=0x120, parent=0, key_at=0x114, key=1, val_at=0x8, val=24,
                         pidx=0x110, len=0x112)
# BTreeMap<String, Option<UserStarDexState>> (arm 54 writer 0x2eb5d00, drop 0x2f02f50 ->
# 0x2f0b3a0): leaf 0x130 (parent +0, 11 24-B String keys from +8, parent_idx +0x110, len +0x112,
# 11 2-B Option<UserStarDexState> values from +0x114, 6 B pad), internal 0x190 (12 edges from +0x130).
MAP_STR_OPT_STAR = dict(leaf=0x130, key=24, val_at=0x114, val=2, pidx=0x110, len=0x112)
# BTreeMap<u32, MarginTable> (arm 3/4 writer 0x2eb8dd0, drop 0x2f0d370 -> 0x2f0a4d0): leaf 0x248
# (11 48-B MarginTable values from +0, parent +0x210, 11 u32 keys from +0x218, parent_idx +0x244,
# len +0x246), internal 0x2a8 (12 edges from +0x248).
MAP_U32_MARGIN_TABLE = dict(leaf=0x248, parent=0x210, key_at=0x218, key=4, val_at=0, val=0x30,
                            pidx=0x244, len=0x246)
# BTreeMap<String, ConciseAnnotation> (arm 45 writer 0x2eb9be0, drop 0x2f0df30 -> 0x2f09250):
# leaf 0x430 (parent +0, 11 24-B String keys from +8, 11 72-B ConciseAnnotation values from +0x110,
# parent_idx +0x428, len +0x42a), internal 0x490 (12 edges from +0x430).
MAP_STR_CONCISE = dict(leaf=0x430, parent=0, key_at=0x8, key=24, val_at=0x110, val=0x48,
                       pidx=0x428, len=0x42A)
# BTreeMap<u64, ConciseAnnotation> (arm 47 writer 0x2eb8340, drop 0x2f0de70 -> 0x2f09d70):
# leaf 0x380 (parent +0, 11 u64 keys from +8, 11 72-B ConciseAnnotation values from +0x60,
# parent_idx +0x378, len +0x37a), internal 0x3e0 (12 edges from +0x380).
MAP_U64_CONCISE = dict(leaf=0x380, parent=0, key_at=0x8, key=8, val_at=0x60, val=0x48,
                       pidx=0x378, len=0x37A)
# BTreeMap<u64, f64> (arm 9 tokenToPortfolio* writer 0x2eac9e0, drop 0x2f0d7c0): leaf 0xc0
# (parent +0, 11 u64 keys from +8, 11 f64 values from +0x60, parent_idx +0xb8, len +0xba),
# internal 0x120 (12 edges from +0xc0).
MAP_U64_F64 = dict(leaf=0xC0, parent=0, key_at=0x8, key=8, val_at=0x60, val=8, pidx=0xB8, len=0xBA)
# BTreeMap<String, ClearinghouseState> (arm 20 dexToClearinghouseState writer 0x2eaefc0,
# drop 0x2f0e030 -> 0x2f09600): leaf 0x5e8 (11 0x70-B ClearinghouseState values from +0,
# parent +0x4d0, 11 24-B String keys from +0x4d8, parent_idx +0x5e0, len +0x5e2),
# internal 0x648 (12 edges from +0x5e8).
MAP_STR_CH = dict(leaf=0x5E8, parent=0x4D0, key_at=0x4D8, key=24, val_at=0, val=0x70,
                  pidx=0x5E0, len=0x5E2)
# BTreeMap<u64, TwapState> (arm 1 twapStates writer 0x2eb29b0, drop 0x2f08ea0): leaf 0x590 (parent +0,
# 11 u64 keys from +8, 11 0x78-B TwapState values from +0x60, parent_idx +0x588, len +0x58a),
# internal 0x5f0 (12 edges from +0x590).
MAP_U64_TWAP = dict(leaf=0x590, parent=0, key_at=0x8, key=8, val_at=0x60, val=0x78, pidx=0x588, len=0x58A)


def btree(b: Builder, layout, entries, put):
    """Build a tree of height 0 or 1 from sorted entries; put(addr_key, addr_val, entry) writes one.
    Returns (root, height, length). Twelve or more entries use one internal root over leaves of at
    least five keys, so the writers' ascend/descend paths run on #115 code."""
    mem, n = b.m.memory, len(entries)
    parent = layout.get('parent', 0)
    if not n:
        return 0, 0, 0

    def node(items, internal):
        size = layout['leaf'] + (12 * 8 if internal else 0)
        at = b.heap.take(size)
        mem.put_bytes(at, b'\xa5' * size)
        mem.write(at + parent, 8, 0)
        for i, e in enumerate(items):
            val_at = at + layout['val_at'] + layout['val'] * i if layout['val_at'] is not None else None
            put(at + layout.get('key_at', 8) + layout['key'] * i, val_at, e)
        mem.write(at + layout['len'], 2, len(items))
        return at

    if n <= 11:
        return node(entries, False), 0, n
    leaves = -(-(n + 1) // 12)
    per = (n - (leaves - 1)) // leaves
    need(per >= 5, 'leaf occupancy')
    groups, seps, i = [], [], 0
    for k in range(leaves):
        take = per + (1 if k < (n - (leaves - 1)) % leaves else 0)
        groups.append(entries[i:i + take])
        i += take
        if k < leaves - 1:
            seps.append(entries[i])
            i += 1
    need(i == n, 'split')
    root = node(seps, True)
    for k, g in enumerate(groups):
        leaf = node(g, False)
        mem.write(leaf + parent, 8, root)
        mem.write(leaf + layout['pidx'], 2, k)
        mem.write(root + layout['leaf'] + 8 * k, 8, leaf)
    return root, 1, n


def address_set(b: Builder, dst, keys: list[bytes]):
    """BTreeSet<[u8; 20]> {root, height, length}."""
    need(keys == sorted(set(keys)), 'sorted unique keys')
    root, height, n = btree(b, SET20, keys, lambda k, _v, e: b.m.memory.put_bytes(k, e))
    b.m.memory.put_bytes(dst, struct.pack('<3Q', root, height, n))


def coin_pairs(b: Builder, dst, shape, pairs):
    """The coinToOiCap pairs (32 B, writer 0x2ebbe50): either a BTreeMap<String, f64>, marked by
    i64::MIN in the first word with {root, height, length} after it, or a VecDeque<(String, f64)>
    {cap, ptr, head, len} of 32-byte rows (String +0x00, f64 +0x18). shape is TREE, (0,), or
    RING(cap, head), (1, cap, head); pairs are in iteration order."""
    mem = b.m.memory
    if shape == TREE:
        need([k for k, _ in pairs] == sorted(set(k for k, _ in pairs)), 'sorted unique coins')

        def put(k, v, e):
            b.string(k, e[0])
            mem.write(v, 8, f64(e[1]))
        root, height, n = btree(b, MAP_STR_F64, pairs, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(pairs) <= cap and (cap == 0 or head < cap), 'ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(32 * cap)
    mem.put_bytes(buf, b'\xa5' * 32 * cap)
    for i, (coin, cap_value) in enumerate(pairs):
        row = buf + 32 * ((head + i) % cap)
        b.string(row, coin)
        mem.write(row + 0x18, 8, f64(cap_value))
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(pairs)))


def template_keywords(b: Builder, dst, shape, pairs):
    """The keyword map at row +0x48. 0x2eb6a40 iterates (String, one-byte hint)."""
    mem = b.m.memory

    def put(key, value, pair):
        b.string(key, pair[0])
        mem.write(value, 1, pair[1])

    if shape == TREE:
        need([k for k, _ in pairs] == sorted(set(k for k, _ in pairs)), 'sorted unique keywords')
        root, height, n = btree(b, MAP_STR_HINT, pairs, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
    else:
        _, cap, head = shape
        need(len(pairs) <= cap and (0 <= head < cap or head == cap == 0), 'keyword ring shape')
        buf = b.heap.take(32 * cap) if cap else 8
        if cap:
            mem.put_bytes(buf, b'\xa5' * (32 * cap))
        for i, pair in enumerate(pairs):
            at = buf + 32 * ((head + i) % cap)
            put(at, at + 24, pair)
        mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(pairs)))


def collect_templates(b: Builder, dst, rows):
    """Feed the #115 collector a borrowed, two-slice iterator, then use its owned Vec as the reply."""
    mem = b.m.memory
    # Keep borrowed inputs separate from the allocations owned by the reply. Place
    # the first pair at the end of the ring so multi-row cases cross the wrap.
    src = Builder(b.m, Heap())
    n = len(rows)
    buf = src.heap.take(152 * n) if n else 8
    head = buf + 152 * max(0, n - 1)
    for i, (ident, role, name, description, shape, pairs) in enumerate(rows):
        row = head if i == 0 else buf + 152 * (i - 1)
        mem.put_bytes(row, b'\xa5' * 152)
        src.string(row, ident)
        src.string(row + 24, name)
        src.string(row + 48, description)
        template_keywords(src, row + 72, shape, pairs)
        # At +104 the first side's String capacity also encodes the two other roles.
        if role[0] == 0:
            src.string(row + 104, role[1])
            src.string(row + 128, role[2])
        elif role[0] == 1:
            mem.write(row + 104, 8, 1 << 63)
        else:
            need(role[0] == 2, 'template role')
            mem.write(row + 104, 8, (1 << 63) + 1)
            src.string(row + 112, role[1])

    # Iterator tag 2 selects two half-open ranges. The collector advances them
    # in place and allocates after the borrowed arena, which it may only read.
    it = REPLY + 0x200
    mem.put_bytes(it, struct.pack('<5Q', 2, head, buf + 152 * n, buf, head))
    b.heap.next = src.heap.next
    borrowed = mem.bytes_at(ARENA, src.heap.next - ARENA)
    b.m.run(0x2EE5920, {X.RDI: dst, X.RSI: it})
    need(mem.read(dst + 16, 8) == n, 'template count')
    need(mem.bytes_at(ARENA, len(borrowed)) == borrowed, 'collector changed borrowed templates')


ACTION_ENTRIES = (0, 1, 2, 3, 4, 6)  # jump-table entries of 0x2ee2f60 built here: D Q C P G E


def vote_action(b: Builder, at, action):
    """The voted action (176 B at row +0x20), serialized by 0x2ee2f60. Its first word is the niche
    discriminant: a value above 0x800000000000000c selects table entry (word - 0x800000000000000d)
    of the jump table at 0x64233c, whose arms write the one-letter keys D Q C P G O E (0x6423e1).
    Entry 5 (O) is the dataful variant and is not built here. Layouts read from the arms:
      D: String +0x08                     Q: bool +0x08, [u8;20] +0x09 (0x2ede1b0)
      C: String +0x08, [u8;20] +0x20      P, G: String +0x08, bool +0x20 (G joins P at 0x2ee325e)
      E: u64 token +0x08 (0x2ebf150), [u8;20] at +0x10, +0x24 (0x2ec45d0), +0x38, +0x4c (0x2ee43d0)
    action is (table entry, fields...). Unused bytes stay 0xa5."""
    mem = b.m.memory
    mem.put_bytes(at, b'\xa5' * 0xB0)
    index, *f = action
    need(index in ACTION_ENTRIES, 'action entry %r' % index)
    tag = 'DQCPG-E'[index]
    mem.write(at, 8, 0x800000000000000D + index)
    if tag == 'D':
        b.string(at + 8, f[0])
    elif tag == 'Q':
        mem.write(at + 8, 1, f[1])
        mem.put_bytes(at + 9, addr(f[0]))
    elif tag == 'C':
        b.string(at + 8, f[0])
        mem.put_bytes(at + 0x20, addr(f[1]))
    elif tag in 'PG':
        b.string(at + 8, f[0])
        mem.write(at + 0x20, 1, f[1])
    else:
        mem.write(at + 8, 8, f[0])
        for k, off in enumerate((0x10, 0x24, 0x38, 0x4C)):
            mem.put_bytes(at + off, addr(f[1 + k]))


def addr(hex40: str) -> bytes:
    raw = bytes.fromhex(hex40)
    need(len(raw) == 20, 'address')
    return raw


def amount_row(amount: float, ts: int, address: str) -> bytes:
    # Delegation / vault equity row (40 B): f64 +0x00, u64 +0x08, [u8;20] +0x10 (0x2ed8120, 0x2ed8510)
    return struct.pack('<dQ', amount, ts) + addr(address) + b'\0' * 4


def auction_bytes(args) -> bytes:
    """56-byte DeployAuctionStatus row serialized by 0x2f05cc0."""
    start, duration, price, current, end = args
    return struct.pack('<QdQdQQd',
                       int(current is not None), 0.0 if current is None else current,
                       int(end is not None), 0.0 if end is None else end,
                       start, duration, price)


def auction(mem, dst, args):
    """Optional 56-byte auction shared by arms 23, 24 and 25."""
    if args is None:
        mem.write(dst, 4, 2)  # outer None uses the first Option<f64> tag
        return
    mem.put_bytes(dst, auction_bytes(args))


def gossip_priority_auction_status(b: Builder, dst, args):
    """Option<(Vec<Option<Ipv4Addr>>, Vec<DeployAuctionStatus>)> (48 B, arm 51).
    Outer None is i64::MIN in the first Vec's capacity slot (0x2f00404, dropped at 0x2f027b7).
    Each slot is 5 B: tag u8 (0 = None, 1 = Some) + 4 octets (0x2eac810 -> 0x2ede2c0/0x2ede5f0);
    unused bytes in None slots and None outer payloads stay 0xa5 so wider reads would show."""
    mem = b.m.memory
    if args is None:
        mem.put_bytes(dst, struct.pack('<Q', 1 << 63) + b'\xa5' * 40)
        return
    slots, auctions = args
    slot_rows = [b'\x00' + b'\xa5' * 4 if slot is None else bytes([1, *slot]) for slot in slots]
    b.vec(dst, slot_rows, 5, align=1)
    b.vec(dst + 24, [auction_bytes(row) for row in auctions], 56, align=8)


def settled_outcome(b: Builder, dst, args):
    """Option<SettledOutcome> (0x100 B, arm 48, constructor 0x2ef4da0, writer 0x2f16720, drop 0x2f02240).
    Tag word at +0x00 packs two Option layers around the 2-variant question id enum (0x2f162c0):
      0 = Some(Active(u64)), 1 = Some(Settled(u64)), 2 = question None (omitted), 3 = outer None (null).
    spec at +0x40 (0xa0 B, writer 0x2f16d90): name +0, description +0x18, [SideSpec; 2] +0x30 (0x2f01c60 -> 0x2f16640),
    quoteToken +0x60, Option<String> venue +0x78 (None = i64::MIN), u64 outcome +0x90, f64 deployerFeeScale +0x98
    (skipped iff bits == 0). details String at +0xe0, f64 settleFraction at +0xf8 (0x2ebfd30 -> 0x2edf980)."""
    mem = b.m.memory
    mem.put_bytes(dst, b'\xa5' * 0x100)
    if args is None:
        mem.write(dst, 8, 3)
        return
    spec, settle_fraction, details, qref = args
    outcome, name, desc, sides, quote, venue, fee = spec
    if qref is None:
        mem.write(dst, 8, 2)
    else:
        qtag, qid, qname, qdesc = qref
        need(qtag in (0, 1), 'settledOutcome question tag %r' % (qtag,))
        mem.put_bytes(dst, struct.pack('<2Q', qtag, qid))
        b.string(dst + 0x10, qname)
        b.string(dst + 0x28, qdesc)
    sp = dst + 0x40
    b.string(sp + 0x00, name)
    b.string(sp + 0x18, desc)
    need(len(sides) == 2, 'sideSpecs must have 2 sides')
    b.string(sp + 0x30, sides[0])
    b.string(sp + 0x48, sides[1])
    b.string(sp + 0x60, quote)
    if venue is None:
        mem.write(sp + 0x78, 8, 1 << 63)
    else:
        b.string(sp + 0x78, venue)
    mem.put_bytes(sp + 0x90, struct.pack('<Qd', outcome, fee))
    b.string(dst + 0xE0, details)
    mem.write(dst + 0xF8, 8, f64(settle_fraction))


def settled_question(b: Builder, dst, args):
    """Option<SettledQuestion> (0x58 B, arm 49, constructor 0x2ef7df0, writer 0x2f16880, drop 0x2f02350).
    Outer None is i64::MIN in name's capacity slot at +0x00 (0x2ef7e3e). Present layout: name String +0x00,
    description String +0x18, u64 question +0x30, u64 fallbackOutcome +0x38, BTreeSet<u64> namedOutcomes
    +0x40 (writer 0x2ec5f70, drop 0x2f0cfc0)."""
    mem = b.m.memory
    mem.put_bytes(dst, b'\xa5' * 0x58)
    if args is None:
        mem.write(dst, 8, 1 << 63)
        return
    qid, name, desc, fallback, named = args
    need(named == sorted(set(named)), 'sorted unique namedOutcomes')
    b.string(dst + 0x00, name)
    b.string(dst + 0x18, desc)
    mem.put_bytes(dst + 0x30, struct.pack('<2Q', qid, fallback))
    root, height, n = btree(b, SET_U64, named, lambda k, _v, e: mem.write(k, 8, e))
    mem.put_bytes(dst + 0x40, struct.pack('<3Q', root, height, n))


def _opt_borrow_lend_amount(amount) -> bytes:
    """Option<BorrowLendAmount> (24 B, field writer 0x2ebef70 -> 0x2f0fc70): u8 tag at +0, f64 basis +8, value +0x10."""
    if amount is None:
        return b'\x00' + b'\xa5' * 23
    basis, value = amount
    return b'\x01' + b'\xa5' * 7 + struct.pack('<2d', basis, value)


def _opt_reserve_state_bytes(res) -> bytes:
    """Option<BorrowLendReserveState> (0x60 B): u32 tag 2 at +0 is None (0x2eb245f/0x2eb2859);
    Some holds four Option<f64> (utilization +0, oraclePx +0x10, totalSupplied +0x20, totalBorrowed +0x30)
    and four f64 (borrowYearlyRate +0x40, supplyYearlyRate +0x48, balance +0x50, ltv +0x58)."""
    if res is None:
        return struct.pack('<I', 2) + b'\xa5' * 0x5C
    util, oracle, supplied, borrowed, borrow_rate, supply_rate, balance, ltv = res
    parts = [
        struct.pack('<I', 0) + b'\xa5' * 12 if v is None
        else struct.pack('<I', 1) + b'\xa5' * 4 + struct.pack('<d', v)
        for v in (util, oracle, supplied, borrowed)
    ]
    parts.append(struct.pack('<4d', borrow_rate, supply_rate, balance, ltv))
    return b''.join(parts)


def borrow_lend_user_state(b: Builder, dst, args):
    """BorrowLendUserState (0x38 B, arm 39, ctor 0x2ef5180, writer 0x2f0fd90, drop 0x2f02b40):
    healthFactor Option<f64> +0x00 (16 B, 0x2ec4170), tokenToState L1Map<u64, BorrowLendTokenState>
    +0x10 (32 B, 0x2ebf8b0 -> 0x2eae410), health Option<BorrowLendHealth> +0x30 (1 B, 0x2ebed90 -> 0x2edeef0)."""
    mem = b.m.memory
    mem.put_bytes(dst, b'\xa5' * 0x38)
    shape, rows, health, health_factor = args
    need(0 <= health <= 4, 'borrowLend health tag %r' % (health,))
    if health_factor is None:
        mem.put_bytes(dst, b'\x00' + b'\xa5' * 15)
    else:
        mem.put_bytes(dst, b'\x01' + b'\xa5' * 7 + struct.pack('<d', health_factor))
    if shape == TREE:
        need([k for k, _, _ in rows] == sorted(set(k for k, _, _ in rows)), 'sorted unique borrowLend tokens')

        def put(k_at, v_at, row):
            tok, borrow, supply = row
            mem.write(k_at, 8, tok)
            mem.put_bytes(v_at, _opt_borrow_lend_amount(borrow) + _opt_borrow_lend_amount(supply))
        root, height, n = btree(b, MAP_U64_TOKEN_STATE, rows, put)
        mem.put_bytes(dst + 0x10, struct.pack('<4Q', 1 << 63, root, height, n))
    else:
        _, cap, head = shape
        need(len(rows) <= cap and (cap == 0 or head < cap), 'borrowLendUserState ring shape')
        if cap == 0:
            mem.put_bytes(dst + 0x10, struct.pack('<4Q', 0, 8, 0, 0))
        else:
            buf = b.heap.take(0x38 * cap)
            mem.put_bytes(buf, b'\xa5' * (0x38 * cap))
            for i, (tok, borrow, supply) in enumerate(rows):
                row_at = buf + 0x38 * ((head + i) % cap)
                mem.write(row_at, 8, tok)
                mem.put_bytes(row_at + 8, _opt_borrow_lend_amount(borrow) + _opt_borrow_lend_amount(supply))
            mem.put_bytes(dst + 0x10, struct.pack('<4Q', cap, buf, head, len(rows)))
    mem.put_bytes(dst + 0x30, bytes([health]) + b'\xa5' * 7)


def all_borrow_lend_reserve_states(b: Builder, dst, args):
    """L1Map<u64, Option<BorrowLendReserveState>> (32 B, arm 41, ctor 0x2ef94c0, writer 0x2eb1f00, drop 0x2f02740)."""
    mem = b.m.memory
    shape, rows = args
    if shape == TREE:
        need([k for k, _ in rows] == sorted(set(k for k, _ in rows)), 'sorted unique reserve tokens')

        def put(k_at, v_at, row):
            tok, res = row
            mem.write(k_at, 8, tok)
            mem.put_bytes(v_at, _opt_reserve_state_bytes(res))
        root, height, n = btree(b, MAP_U64_OPT_RESERVE, rows, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(rows) <= cap and (cap == 0 or head < cap), 'allBorrowLendReserveStates ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(0x68 * cap)
    mem.put_bytes(buf, b'\xa5' * (0x68 * cap))
    for i, (tok, res) in enumerate(rows):
        row_at = buf + 0x68 * ((head + i) % cap)
        mem.write(row_at, 8, tok)
        mem.put_bytes(row_at + 8, _opt_reserve_state_bytes(res))
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(rows)))


def _opt_cloid_bytes(cloid) -> bytes:
    """Option<[u8; 16]> (17 B): u8 tag +0, 16-byte cloid +1 (0x2ec83c0 -> 0x2ede1b0 -> 0x2eabb50)."""
    if cloid is None:
        return b'\x00' + b'\xa5' * 16
    need(len(cloid) == 16, 'cloid len %d' % len(cloid))
    return b'\x01' + cloid


def open_orders(b: Builder, dst, rows):
    """Vec<OpenOrder> (arm 10, ctor 0x2efe900, vec writer 0x2eaeea0, row writer 0x2f143b0, drop 0x2f039b0).
    Each 0x58-B row holds coin String +0, f64 limitPx +0x18, f64 sz +0x20, u64 oid +0x28,
    u64 timestamp +0x30, f64 origSz +0x38, u8 side +0x40 (0='B', 1='A'), bool reduceOnly +0x41
    (omitted when false), Option<[u8;16]> cloid +0x42..+0x53 (omitted when None), 5 B tail pad."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0x58] * len(rows), 0x58)
    buf = mem.read(dst + 8, 8)
    for i, (coin, side, limit_px, sz, oid, ts, orig_sz, reduce_only, cloid) in enumerate(rows):
        need(side in (0, 1) and reduce_only in (0, 1), 'openOrder flags')
        row = buf + 0x58 * i
        b.string(row, coin)
        mem.put_bytes(row + 0x18, struct.pack('<2d2Qd', limit_px, sz, oid, ts, orig_sz))
        mem.put_bytes(row + 0x40, bytes([side, reduce_only]) + _opt_cloid_bytes(cloid) + b'\xa5' * 5)


def frontend_open_orders(b: Builder, dst, rows):
    """Vec<FrontendOpenOrder> (arm 12, ctor 0x2efc340, vec writer 0x2ead460, row writer 0x2f15790,
    drop 0x2f02e20 -> 0x2eea880 -> recursive 0x2ee7a10). Each 0xa8-B row holds coin +0x00,
    triggerCondition +0x18, children Vec<Self> +0x30, orderType +0x48, f64 limitPx +0x60,
    f64 sz +0x68, u64 oid +0x70, u64 timestamp +0x78, f64 triggerPx +0x80, f64 origSz +0x88,
    u8 side +0x90, bool isTrigger +0x91, bool isPositionTpsl +0x92, bool reduceOnly +0x93,
    Option<[u8;16]> cloid +0x94..+0xa5, Option<Tif> tif +0xa5 (0..=4 or 5=null), 2 B tail pad."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0xA8] * len(rows), 0xA8)
    buf = mem.read(dst + 8, 8)
    for i, (coin, side, limit_px, sz, oid, ts, trig_cond, is_trig, trig_px, children,
            is_pos_tpsl, reduce_only, order_type, orig_sz, tif, cloid) in enumerate(rows):
        need(side in (0, 1) and is_trig in (0, 1) and is_pos_tpsl in (0, 1) and reduce_only in (0, 1),
             'frontendOrder flags')
        need(0 <= tif <= 5, 'frontendOrder tif %r' % (tif,))
        row = buf + 0xA8 * i
        b.string(row, coin)
        b.string(row + 0x18, trig_cond)
        frontend_open_orders(b, row + 0x30, children)
        b.string(row + 0x48, order_type)
        mem.put_bytes(row + 0x60, struct.pack('<2d2Q2d', limit_px, sz, oid, ts, trig_px, orig_sz))
        mem.put_bytes(
            row + 0x90,
            bytes([side, is_trig, is_pos_tpsl, reduce_only]) + _opt_cloid_bytes(cloid) + bytes([tif]) + b'\xa5' * 2,
        )


def _opt_addr_bytes(a) -> bytes:
    """Option<[u8; 20]> (21 B): u8 tag +0, 20-byte address +1 (0x2ebbc50 -> 0x2ede1b0)."""
    if a is None:
        return b'\x00' + b'\xa5' * 20
    return b'\x01' + addr(a)


def exchange_status(b: Builder, dst, args):
    """ExchangeStatus (arm 11, ctor 0x2eff8a0, writer 0x2f06da0, drop 0x2f03140, 0x20 B):
    Option<Vec<String>> specialStatuses +0x00 (niche i64::MIN in cap), u64 time +0x18."""
    mem = b.m.memory
    statuses, time_ms = args
    if statuses is None:
        mem.put_bytes(dst, struct.pack('<Q', 1 << 63) + b'\xa5' * 16)
    else:
        b.vec(dst, [b'\xa5' * 24] * len(statuses), 24)
        buf = mem.read(dst + 8, 8)
        for i, text in enumerate(statuses):
            b.string(buf + 24 * i, text)
    mem.write(dst + 0x18, 8, time_ms)


def sub_deployers_map(b: Builder, dst, shape, entries, max_tag=22):
    """L1Map<Variant, BTreeSet<[u8; 20]>> (32 B, reused by arm 35 perpDexs 0x2ebfaf0 -> 0x2eafcb0
    [tags 0..=22] and arm 6 outcomeMeta 0x2ec5180 -> 0x2ead7e0 [tags 0..=4]; value writer 0x2eca450,
    drops 0x2ee16e0 / 0x2f0cd20 -> 0x2f099c0 / 0x2f0c9d0)."""
    mem = b.m.memory
    if shape == TREE:
        need([k for k, _ in entries] == sorted(set(k for k, _ in entries)), 'sorted unique subDeployers')

        def put(k_at, v_at, entry):
            tag, addrs = entry
            need(0 <= tag <= max_tag, 'subDeployer tag %r' % (tag,))
            mem.write(k_at, 1, tag)
            address_set(b, v_at, [addr(x) for x in addrs])

        root, height, n = btree(b, MAP_SUB_DEPLOYERS, entries, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(entries) <= cap and (cap == 0 or head < cap), 'subDeployers ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(32 * cap)
    mem.put_bytes(buf, b'\xa5' * 32 * cap)
    for i, (tag, addrs) in enumerate(entries):
        need(0 <= tag <= max_tag, 'subDeployer tag %r' % (tag,))
        row = buf + 32 * ((head + i) % cap)
        mem.write(row, 1, tag)
        address_set(b, row + 8, [addr(x) for x in addrs])
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(entries)))


def perp_dexs(b: Builder, dst, rows):
    """Vec<Option<PerpDex>> (arm 35, ctor 0x2ef5530, vec writer 0x2eb4e10, row writer 0x2f151b0,
    drop 0x2f02470 -> 0x2ee93d0). Each 0x110-B element uses i64::MIN at +0x00 for None; Some holds:
    name +0x00, fullName +0x18, assetToStreamingOiCap +0x30, subDeployers +0x50,
    assetToFundingMultiplier +0x70, assetToFundingInterestRate +0x90, assetToFundingClamp +0xb0,
    deployer +0xd0, oracleUpdater +0xe4, feeRecipient +0xf9 (2 B tail pad)."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0x110] * len(rows), 0x110)
    buf = mem.read(dst + 8, 8)
    for i, item in enumerate(rows):
        row = buf + 0x110 * i
        if item is None:
            mem.write(row, 8, 1 << 63)
            continue
        (name, full_name, deployer, oracle_updater, fee_recipient,
         oi_cap, sub_dep, fund_mult, fund_rate, fund_clamp) = item
        b.string(row + 0x00, name)
        b.string(row + 0x18, full_name)
        coin_pairs(b, row + 0x30, *oi_cap)
        sub_deployers_map(b, row + 0x50, *sub_dep)
        coin_pairs(b, row + 0x70, *fund_mult)
        coin_pairs(b, row + 0x90, *fund_rate)
        coin_pairs(b, row + 0xB0, *fund_clamp)
        mem.put_bytes(row + 0xD0, addr(deployer))
        mem.put_bytes(row + 0xE4, _opt_addr_bytes(oracle_updater))
        mem.put_bytes(row + 0xF9, _opt_addr_bytes(fee_recipient))


def outcome_meta(b: Builder, dst, args):
    """Arc<OutcomeMeta> (arm 6, ctor 0x2efecb0, writer 0x2f16a00, drop_slow 0x2ee4040 via GOT 0x64e5f88).
    ArcInner<OutcomeMeta> is 0x60 B: strong=1 +0x00, weak=1 +0x08, OutcomeMeta +0x10..+0x60:
    outcomes Vec<0xa0> +0x10, questions Vec<0x70> +0x28, deployers Vec<0x50> +0x40, f64 feeScale +0x58."""
    mem = b.m.memory
    outcomes, questions, deployers, fee_scale = args
    arc = b.heap.take(0x60)
    mem.put_bytes(arc, b'\xa5' * 0x60)
    mem.put_bytes(arc, struct.pack('<2Q', 1, 1))

    # outcomes Vec<OutcomeSpec> (0xa0-B rows, writer 0x2ec5b60 -> 0x2f16b80, drop 0x2ee7540)
    b.vec(arc + 0x10, [b'\xa5' * 0xA0] * len(outcomes), 0xA0)
    obuf = mem.read(arc + 0x18, 8)
    for i, (oid, name, desc, sides, quote, venue, dfee) in enumerate(outcomes):
        sp = obuf + 0xA0 * i
        need(len(sides) == 2, 'outcomeMeta sideSpecs must have 2 sides')
        b.string(sp + 0x00, name)
        b.string(sp + 0x18, desc)
        b.string(sp + 0x30, sides[0])
        b.string(sp + 0x48, sides[1])
        b.string(sp + 0x60, quote)
        if venue is None:
            mem.write(sp + 0x78, 8, 1 << 63)
        else:
            b.string(sp + 0x78, venue)
        mem.put_bytes(sp + 0x90, struct.pack('<Qd', oid, dfee))

    # questions Vec<OutcomeQuestion> (0x70-B rows, writer 0x2ec3740 -> 0x2f164a0, drop 0x2eea9c0)
    b.vec(arc + 0x28, [b'\xa5' * 0x70] * len(questions), 0x70)
    qbuf = mem.read(arc + 0x30, 8)
    for i, (qid, name, desc, fallback, named, settled_named) in enumerate(questions):
        q = qbuf + 0x70 * i
        need(named == sorted(set(named)), 'sorted unique namedOutcomes')
        need(settled_named == sorted(set(settled_named)), 'sorted unique settledNamedOutcomes')
        b.string(q + 0x00, name)
        b.string(q + 0x18, desc)
        mem.put_bytes(q + 0x30, struct.pack('<2Q', qid, fallback))
        root, height, n = btree(b, SET_U64, named, lambda k, _v, e: mem.write(k, 8, e))
        mem.put_bytes(q + 0x40, struct.pack('<3Q', root, height, n))
        root2, height2, n2 = btree(b, SET_U64, settled_named, lambda k, _v, e: mem.write(k, 8, e))
        mem.put_bytes(q + 0x58, struct.pack('<3Q', root2, height2, n2))

    # deployers Vec<OutcomeDeployer> (0x50-B rows, writer 0x2ec9150 -> 0x2f16170, drop 0x2ee8050)
    b.vec(arc + 0x40, [b'\xa5' * 0x50] * len(deployers), 0x50)
    dbuf = mem.read(arc + 0x48, 8)
    for i, (deployer, venue, deactivated, sub_dep) in enumerate(deployers):
        d = dbuf + 0x50 * i
        b.string(d + 0x00, venue)
        sub_deployers_map(b, d + 0x18, *sub_dep, max_tag=4)
        mem.put_bytes(d + 0x38, addr(deployer))
        mem.write(d + 0x4C, 1, int(bool(deactivated)))

    mem.write(arc + 0x58, 8, f64(fee_scale))
    mem.write(dst, 8, arc)


def _opt_star_state_bytes(state) -> bytes:
    """Option<UserStarDexState> (2 B): byte 0 == 2 is None (0x2eb6726/0x2eb60f6 -> null),
    else (isReduceOnly, isBackstopLiquidatorDepositAllowed) bytes."""
    if state is None:
        return b'\x02\xa5'
    ro, bd = state
    need(ro in (0, 1) and bd in (0, 1), 'userStarDexState bools %r' % (state,))
    return bytes([ro, bd])


def user_star_state(b: Builder, dst, args):
    """UserStarState (arm 54, ctor 0x2f00880, writer 0x2f180e0 -> 0x2ec7990 -> 0x2eb5d00 -> 0x2f181c0,
    drop 0x2f02f50 -> 0x2f0b3a0): L1Map<String, Option<UserStarDexState>> (0x20 B)."""
    mem = b.m.memory
    shape, entries = args
    if shape == TREE:
        need([k for k, _ in entries] == sorted(set(k for k, _ in entries)), 'sorted unique star dex keys')

        def put(k_at, v_at, entry):
            dex, state = entry
            b.string(k_at, dex)
            mem.put_bytes(v_at, _opt_star_state_bytes(state))

        root, height, n = btree(b, MAP_STR_OPT_STAR, entries, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(entries) <= cap and (cap == 0 or head < cap), 'userStarState ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(32 * cap)
    mem.put_bytes(buf, b'\xa5' * 32 * cap)
    for i, (dex, state) in enumerate(entries):
        row = buf + 32 * ((head + i) % cap)
        b.string(row, dex)
        mem.put_bytes(row + 0x18, _opt_star_state_bytes(state))
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(entries)))


def leading_vaults(b: Builder, dst, rows):
    """Vec<LeadingVault> (arm 17, ctor 0x2efa530, vec writer 0x2eb4cf0, row writer 0x2ed8b10,
    drop 0x2f02ac0). Each 0x30-B row holds name String +0x00, address [u8; 20] +0x18 (+4 B pad)."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0x30] * len(rows), 0x30)
    buf = mem.read(dst + 8, 8)
    for i, (address, name) in enumerate(rows):
        row = buf + 0x30 * i
        b.string(row + 0x00, name)
        mem.put_bytes(row + 0x18, addr(address))


def extra_agents(b: Builder, dst, rows):
    """Vec<ExtraAgent> (arm 18, ctor 0x2efb080, vec writer 0x2eb9ac0, row writer 0x2ed7770,
    drop 0x2f03930). Each 0x40-B row holds validUntil Option<u64> +0x00 (tag u64 +0, val u64 +8),
    name String +0x10, address [u8; 20] +0x28 (+4 B pad)."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0x40] * len(rows), 0x40)
    buf = mem.read(dst + 8, 8)
    for i, (name, address, valid_until) in enumerate(rows):
        row = buf + 0x40 * i
        if valid_until is None:
            mem.put_bytes(row + 0x00, struct.pack('<2Q', 0, 0xA5A5A5A5A5A5A5A5))
        else:
            mem.put_bytes(row + 0x00, struct.pack('<2Q', 1, valid_until))
        b.string(row + 0x10, name)
        mem.put_bytes(row + 0x28, addr(address))


def _days_from_civil(year: int, month: int, day: int) -> int:
    """Proleptic Gregorian days since 1970-01-01 (works for negative and >9999 years)."""
    y0 = year - (1 if month <= 2 else 0)
    era = y0 // 400
    yoe = y0 - era * 400
    doy = (153 * (month + (9 if month <= 2 else -3)) + 2) // 5 + day - 1
    doe = yoe * 365 + yoe // 4 - yoe // 100 + doy
    return era * 146097 + doe - 719468


def _packed_naive_datetime(dt) -> bytes:
    """chrono 0.4.38 NaiveDateTime (12 B): packed i32 yof + u32 secs + u32 frac.
    Formatted by 0x2eabf70 -> 0x2f06ec0 (0x1628bc0 NaiveDate::fmt, 'T', 0x162a760 NaiveTime::fmt)."""
    year, month, day, hour, minute, second, nano = dt
    is_leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    mdays = (0, 31, 29 if is_leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    need(1 <= month <= 12 and 1 <= day <= mdays[month], 'invalid date %r' % (dt,))
    need(0 <= hour <= 23 and 0 <= minute <= 59 and 0 <= second <= 59, 'invalid time %r' % (dt,))
    need(0 <= nano <= 1_999_999_999, 'invalid nano %r' % (dt,))
    ordinal = sum(mdays[1:month]) + day
    # 1970-01-01 was Thursday (Python weekday 3). Chrono stores preceding weekday (Mon=7, Tue=1..Sun=6).
    jan1_wd = (_days_from_civil(year, 1, 1) + 3) % 7
    flags = (0 if is_leap else 8) | ((jan1_wd - 1) % 7 or 7)
    yof = ((year << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF
    secs = hour * 3600 + minute * 60 + second
    return struct.pack('<3I', yof, secs, nano)


def _margin_table_into(b: Builder, dst, desc: bytes, tiers):
    """MarginTable (0x30 B, writer 0x2f13b90): description String +0x00, marginTiers Vec<16B> +0x18."""
    b.string(dst, desc)
    b.vec(dst + 0x18, [struct.pack('<dB', lb, lev) + b'\xa5' * 7 for lb, lev in tiers], 16)


def _margin_tables_map(b: Builder, dst, shape, rows):
    """L1Map<u32, MarginTable> (32 B, writer 0x2ec6470 -> 0x2eb8dd0, drops 0x2f0d370 / 0x2ee1bb0)."""
    mem = b.m.memory
    if shape == TREE:
        need([k for k, _, _ in rows] == sorted(set(k for k, _, _ in rows)), 'sorted unique marginTable ids')

        def put(k_at, v_at, row):
            tid, desc, tiers = row
            need(0 <= tid <= 0xFFFFFFFF, 'marginTable id u32')
            mem.write(k_at, 4, tid)
            _margin_table_into(b, v_at, desc, tiers)

        root, height, n = btree(b, MAP_U32_MARGIN_TABLE, rows, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(rows) <= cap and (cap == 0 or head < cap), 'marginTables ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(0x38 * cap)
    mem.put_bytes(buf, b'\xa5' * (0x38 * cap))
    for i, (tid, desc, tiers) in enumerate(rows):
        need(0 <= tid <= 0xFFFFFFFF, 'marginTable id u32')
        row_at = buf + 0x38 * ((head + i) % cap)
        mem.write(row_at, 4, tid)
        _margin_table_into(b, row_at + 8, desc, tiers)
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(rows)))


def perp_meta(b: Builder, dst, args):
    """PerpMeta (0x40 B, arm 3 ctor 0x2efda40, writer 0x2f18910, drop 0x2f02b70; reused by arm 4):
    universe Vec<0x40 B> +0x00, marginTables L1Map<u32, MarginTable> +0x18 (omitted when len==0),
    collateralToken u64 +0x38.
    PerpMetaEntry (0x40 B, writer 0x2f186b0): deployerFeeScale Option<f64> +0x00, name String +0x10,
    marginTableId u32 +0x28, lastFeeScaleChangeTime Option<NaiveDateTime> +0x2c (0 = None),
    onlyIsolated bool +0x38, isDelisted bool +0x39, marginMode u8 +0x3a (0=Normal/skip, 1=noCross,
    2=strictIsolated), growthMode u8 +0x3b (0=enabled, 1=Disabled/skip, 2=blocked), maxLeverage u8
    +0x3c, szDecimals u8 +0x3d."""
    mem = b.m.memory
    universe, margin_tables, collateral_token = args
    b.vec(dst, [b'\xa5' * 0x40] * len(universe), 0x40)
    buf = mem.read(dst + 8, 8)
    for i, entry in enumerate(universe):
        (sz_dec, name, max_lev, mt_id, only_iso, delisted,
         margin_mode, growth_mode, last_change, fee_scale) = entry
        need(only_iso in (0, 1) and delisted in (0, 1), 'perpMetaEntry bools')
        need(0 <= margin_mode <= 2 and 0 <= growth_mode <= 2, 'perpMetaEntry modes')
        need(0 <= sz_dec <= 255 and 0 <= max_lev <= 255 and 0 <= mt_id <= 0xFFFFFFFF, 'perpMetaEntry ints')
        row = buf + 0x40 * i
        if fee_scale is None:
            mem.put_bytes(row, struct.pack('<Q', 0) + b'\xa5' * 8)
        else:
            mem.put_bytes(row, struct.pack('<Qd', 1, fee_scale))
        b.string(row + 0x10, name)
        mem.write(row + 0x28, 4, mt_id)
        if last_change is None:
            mem.put_bytes(row + 0x2C, struct.pack('<I', 0) + b'\xa5' * 8)
        else:
            mem.put_bytes(row + 0x2C, _packed_naive_datetime(last_change))
        mem.put_bytes(row + 0x38, bytes([only_iso, delisted, margin_mode, growth_mode, max_lev, sz_dec]) + b'\xa5' * 2)
    _margin_tables_map(b, dst + 0x18, *margin_tables)
    mem.write(dst + 0x38, 8, collateral_token)


def all_perp_metas(b: Builder, dst, metas):
    """Vec<PerpMeta> (arm 4, ctor 0x2efa8e0, vec writer 0x2eb99a0, drop 0x2f03b00 -> 0x2ee7e50)."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0x40] * len(metas), 0x40)
    buf = mem.read(dst + 8, 8)
    for i, meta in enumerate(metas):
        perp_meta(b, buf + 0x40 * i, meta)


def spot_meta(b: Builder, dst, args):
    """SpotMeta (0x30 B, arm 5, ctor 0x2ef5c90, writer 0x2f190f0, drop 0x2f02c50):
    universe Vec<SpotMarket 0x38 B> +0x00, tokens Vec<SpotToken 0xa8 B> +0x18."""
    mem = b.m.memory
    universe, tokens = args
    # SpotMarket (0x38 B, writer 0x2f18fa0): name +0x00, tokens [u64; 2] +0x18, index u64 +0x28, isCanonical +0x30.
    b.vec(dst, [b'\xa5' * 0x38] * len(universe), 0x38)
    ubuf = mem.read(dst + 8, 8)
    for i, (tok_pair, name, idx, is_canon) in enumerate(universe):
        need(len(tok_pair) == 2 and is_canon in (0, 1), 'spotMarket fields')
        row = ubuf + 0x38 * i
        b.string(row + 0x00, name)
        mem.put_bytes(row + 0x18, struct.pack('<3QB', tok_pair[0], tok_pair[1], idx, is_canon) + b'\xa5' * 7)
    # SpotToken (0xa8 B, writer 0x2f18c00): name +0x00, fullName Option<String> +0x18 (niche i64::MIN -> null),
    # deployerLabel Option<String> +0x30 (niche i64::MIN -> skipped), index u64 +0x48, tokenId [u8; 16] +0x50,
    # deployerTradingFeeShare f64 +0x60, debugDetails Option<SpotTokenDebugDetails> +0x68 (niche byte 2 at +0x74 ->
    # skipped; Some: deployTime NaiveDateTime +0x68..+0x74, deployer Option<[u8; 20]> +0x74..+0x89),
    # evmContract Option<EvmContract> +0x8c (tag 0 -> null; tag 1 + [u8; 20] + i8), isCanonical +0xa2,
    # szDecimals +0xa3, weiDecimals +0xa4.
    b.vec(dst + 0x18, [b'\xa5' * 0xA8] * len(tokens), 0xA8)
    tbuf = mem.read(dst + 0x20, 8)
    for i, tok in enumerate(tokens):
        (name, sz_dec, wei_dec, idx, token_id, is_canon,
         evm_contract, full_name, fee_share, deployer_label, debug_details) = tok
        need(len(token_id) == 16 and is_canon in (0, 1), 'spotToken fields')
        need(0 <= sz_dec <= 255 and 0 <= wei_dec <= 255, 'spotToken decimals')
        row = tbuf + 0xA8 * i
        b.string(row + 0x00, name)
        if full_name is None:
            mem.write(row + 0x18, 8, 1 << 63)
        else:
            b.string(row + 0x18, full_name)
        if deployer_label is None:
            mem.write(row + 0x30, 8, 1 << 63)
        else:
            b.string(row + 0x30, deployer_label)
        mem.write(row + 0x48, 8, idx)
        mem.put_bytes(row + 0x50, token_id)
        mem.write(row + 0x60, 8, f64(fee_share))
        if debug_details is None:
            mem.write(row + 0x74, 1, 2)
        else:
            deployer, deploy_time = debug_details
            mem.put_bytes(row + 0x68, _packed_naive_datetime(deploy_time))
            mem.put_bytes(row + 0x74, _opt_addr_bytes(deployer))
        if evm_contract is None:
            mem.write(row + 0x8C, 1, 0)
        else:
            evm_addr, extra_wei = evm_contract
            need(-128 <= extra_wei <= 127, 'evm_extra_wei_decimals i8')
            mem.put_bytes(row + 0x8C, b'\x01' + addr(evm_addr) + struct.pack('<b', extra_wei))
        mem.put_bytes(row + 0xA2, bytes([is_canon, sz_dec, wei_dec]) + b'\xa5' * 3)


def _concise_annotation_into(b: Builder, dst, ann):
    """ConciseAnnotation (0x48 B, writer 0x2f05440, drop 0x2edffd0 / 0x2f08bf0):
    category String +0x00, keywords Vec<String> +0x18 (omitted when empty),
    displayName Option<String> +0x30 (niche i64::MIN -> omitted)."""
    mem = b.m.memory
    category, display_name, keywords = ann
    b.string(dst + 0x00, category)
    if keywords:
        buf = b.heap.take(24 * len(keywords))
        for i, kw in enumerate(keywords):
            b.string(buf + 24 * i, kw)
        mem.put_bytes(dst + 0x18, struct.pack('<3Q', len(keywords), buf, len(keywords)))
    else:
        mem.put_bytes(dst + 0x18, struct.pack('<3Q', 0, 8, 0))
    if display_name is None:
        mem.put_bytes(dst + 0x30, struct.pack('<3Q', 1 << 63, 0, 0))
    else:
        b.string(dst + 0x30, display_name)


def perp_concise_annotations(b: Builder, dst, args):
    """L1Map<String, ConciseAnnotation> (32 B, arm 45 ctor 0x2efd200, writer 0x2eb9be0, drop 0x2f032b0)."""
    mem = b.m.memory
    shape, rows = args
    if shape == TREE:
        need([k for k, _ in rows] == sorted(set(k for k, _ in rows)), 'sorted unique perp coins')

        def put(k_at, v_at, row):
            b.string(k_at, row[0])
            _concise_annotation_into(b, v_at, row[1])

        root, height, n = btree(b, MAP_STR_CONCISE, rows, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(rows) <= cap and (cap == 0 or head < cap), 'perpConciseAnnotations ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(0x60 * cap)
    mem.put_bytes(buf, b'\xa5' * (0x60 * cap))
    for i, (coin, ann) in enumerate(rows):
        row = buf + 0x60 * ((head + i) % cap)
        b.string(row, coin)
        _concise_annotation_into(b, row + 0x18, ann)
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(rows)))


def token_concise_annotations(b: Builder, dst, args):
    """L1Map<u64, ConciseAnnotation> (32 B, arm 47 ctor 0x2eff060, writer 0x2eb8340, drop 0x2f03320)."""
    mem = b.m.memory
    shape, rows = args
    if shape == TREE:
        need([k for k, _ in rows] == sorted(set(k for k, _ in rows)), 'sorted unique token ids')

        def put(k_at, v_at, row):
            mem.write(k_at, 8, row[0])
            _concise_annotation_into(b, v_at, row[1])

        root, height, n = btree(b, MAP_U64_CONCISE, rows, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(rows) <= cap and (cap == 0 or head < cap), 'tokenConciseAnnotations ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(0x50 * cap)
    mem.put_bytes(buf, b'\xa5' * (0x50 * cap))
    for i, (tok, ann) in enumerate(rows):
        row = buf + 0x50 * ((head + i) % cap)
        mem.write(row, 8, tok)
        _concise_annotation_into(b, row + 8, ann)
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(rows)))


def _packed_naive_date(ymd) -> int:
    """chrono 0.4.38 NaiveDate (i32 yof), formatted by 0x1628bc0."""
    year, month, day = ymd
    is_leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    mdays = (0, 31, 29 if is_leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    need(1 <= month <= 12 and 1 <= day <= mdays[month], 'invalid date %r' % (ymd,))
    ordinal = sum(mdays[1:month]) + day
    jan1_wd = (_days_from_civil(year, 1, 1) + 3) % 7
    flags = (0 if is_leap else 8) | ((jan1_wd - 1) % 7 or 7)
    return ((year << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF


def _leverage_into(mem, dst, lev):
    """Leverage (16 B, writer 0x2f061b0): u8 tag +0 (0=cross, 1=isolated), u32 value +4,
    f64 rawUsd +8 (isolated only)."""
    if lev[0] == 0:
        _, val = lev
        need(0 <= val <= 0xFFFFFFFF, 'cross leverage value')
        mem.put_bytes(dst, bytes([0]) + b'\xa5' * 3 + struct.pack('<I', val) + b'\xa5' * 8)
    else:
        tag, val, raw_usd = lev
        need(tag == 1 and 0 <= val <= 0xFFFFFFFF, 'isolated leverage value')
        mem.put_bytes(dst, bytes([1]) + b'\xa5' * 3 + struct.pack('<Id', val, raw_usd))


def _clearinghouse_state_into(b: Builder, dst, ch):
    """ClearinghouseState (0x70 B, arm 8 ctor 0x2efa180, writer 0x2f13fb0, drop 0x2f038b0;
    nested by subAccounts 0x2f135d0 and subAccounts2 0x2f13750):
    assetPositions Vec<0x90 B> +0x00, marginSummary 4 f64 +0x18, crossMarginSummary 4 f64 +0x38,
    crossMaintenanceMarginUsed f64 +0x58, withdrawable f64 +0x60, time u64 +0x68."""
    mem = b.m.memory
    margin4, cross4, cross_mm, withdrawable, positions, time_ms = ch
    mem.put_bytes(dst, b'\xa5' * 0x70)
    b.vec(dst, [b'\xa5' * 0x90] * len(positions), 0x90)
    buf = mem.read(dst + 8, 8)
    for i, pos in enumerate(positions):
        (coin, szi, lev, entry_px, pos_val, upnl, roe, liq_px, margin_used, max_lev, funding3) = pos
        need(0 <= max_lev <= 255, 'position maxLeverage u8')
        row = buf + 0x90 * i
        if entry_px is None:
            mem.put_bytes(row + 0x00, struct.pack('<Q', 0) + b'\xa5' * 8)
        else:
            mem.put_bytes(row + 0x00, struct.pack('<Qd', 1, entry_px))
        if liq_px is None:
            mem.put_bytes(row + 0x10, struct.pack('<Q', 0) + b'\xa5' * 8)
        else:
            mem.put_bytes(row + 0x10, struct.pack('<Qd', 1, liq_px))
        b.string(row + 0x20, coin)
        _leverage_into(mem, row + 0x38, lev)
        mem.put_bytes(row + 0x48, struct.pack('<5d', szi, pos_val, upnl, roe, margin_used))
        mem.put_bytes(row + 0x70, struct.pack('<3d', *funding3))
        mem.put_bytes(row + 0x88, bytes([max_lev]) + b'\xa5' * 7)
    mem.put_bytes(dst + 0x18, struct.pack('<4d', *margin4))
    mem.put_bytes(dst + 0x38, struct.pack('<4d', *cross4))
    mem.put_bytes(dst + 0x58, struct.pack('<ddQ', cross_mm, withdrawable, time_ms))


def _u64_f64_opt_map(b: Builder, dst, opt_map):
    """Option<L1Map<u64, f64>> (32 B, writer 0x2ec72d0 -> 0x2eac9e0, drop 0x2f03f70 / 0x2f0d7c0):
    absent niche (1<<63)+1 in first word; else BTreeMap (1<<63) or VecDeque ring (stride 16 B)."""
    mem = b.m.memory
    if opt_map is None:
        mem.put_bytes(dst, struct.pack('<Q', (1 << 63) + 1) + b'\xa5' * 24)
        return
    shape, pairs = opt_map
    if shape == TREE:
        need([k for k, _ in pairs] == sorted(set(k for k, _ in pairs)), 'sorted unique u64 keys')

        def put(k_at, v_at, pair):
            mem.write(k_at, 8, pair[0])
            mem.write(v_at, 8, f64(pair[1]))

        root, height, n = btree(b, MAP_U64_F64, pairs, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(pairs) <= cap and (cap == 0 or head < cap), 'u64_f64 ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(16 * cap)
    mem.put_bytes(buf, b'\xa5' * (16 * cap))
    for i, (tok, val) in enumerate(pairs):
        row = buf + 16 * ((head + i) % cap)
        mem.put_bytes(row, struct.pack('<Qd', tok, val))
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(pairs)))


def _spot_state_into(b: Builder, dst, sp):
    """SpotClearinghouseState (0xa8 B, arm 9 ctor 0x2efe550, writer 0x2f0eb30, drop 0x2f03f70;
    nested by subAccounts 0x2f135d0 and subAccounts2 0x2f13750):
    portfolioMarginRatio Option<f64> +0x00, balances Vec<0x80 B> +0x10 (0x2ebe740 -> 0x2f0e8c0),
    evmEscrows Vec<0x28 B> +0x28 (0x2ec2310 -> 0x2f0e770), three Option<L1Map<u64, f64>> at
    +0x40/+0x60/+0x80 (0x2ec72d0 -> 0x2eac9e0), portfolioMarginEnabled bool +0xa0."""
    mem = b.m.memory
    pm_enabled, balances, escrows, pm_ratio, borrow_map, supply_map, avail_map = sp
    need(pm_enabled in (0, 1), 'portfolioMarginEnabled bool')
    mem.put_bytes(dst, b'\xa5' * 0xA8)
    if pm_ratio is None:
        mem.put_bytes(dst + 0x00, struct.pack('<Q', 0) + b'\xa5' * 8)
    else:
        mem.put_bytes(dst + 0x00, struct.pack('<Qd', 1, pm_ratio))
    b.vec(dst + 0x10, [b'\xa5' * 0x80] * len(balances), 0x80)
    bbuf = mem.read(dst + 0x18, 8)
    for i, bal in enumerate(balances):
        coin, token, total, hold, entry_ntl, spot_hold, ltv, borrowed, supplied = bal
        row = bbuf + 0x80 * i
        if token is None:
            mem.put_bytes(row + 0x00, struct.pack('<Q', 0) + b'\xa5' * 8)
        else:
            mem.put_bytes(row + 0x00, struct.pack('<2Q', 1, token))
        for k, opt_v in enumerate((spot_hold, ltv, borrowed, supplied)):
            at = row + 0x10 + 0x10 * k
            if opt_v is None:
                mem.put_bytes(at, struct.pack('<Q', 0) + b'\xa5' * 8)
            else:
                mem.put_bytes(at, struct.pack('<Qd', 1, opt_v))
        b.string(row + 0x50, coin)
        mem.put_bytes(row + 0x68, struct.pack('<3d', total, hold, entry_ntl))
    b.vec(dst + 0x28, [b'\xa5' * 0x28] * len(escrows), 0x28)
    ebuf = mem.read(dst + 0x30, 8)
    for i, (coin, token, total) in enumerate(escrows):
        row = ebuf + 0x28 * i
        b.string(row + 0x00, coin)
        mem.put_bytes(row + 0x18, struct.pack('<Qd', token, total))
    _u64_f64_opt_map(b, dst + 0x40, borrow_map)
    _u64_f64_opt_map(b, dst + 0x60, supply_map)
    _u64_f64_opt_map(b, dst + 0x80, avail_map)
    mem.put_bytes(dst + 0xA0, bytes([pm_enabled]) + b'\xa5' * 7)


def active_asset_data(b: Builder, dst, args):
    """ActiveAssetData (0x68 B, arm 13 ctor 0x2eff4f0, writer 0x2f13e00, inline coin drop 0x2f01224):
    coin String +0x00, leverage 16 B +0x18, maxTradeSzs [f64;2] +0x28,
    availableToTrade [f64;2] +0x38, markPx f64 +0x48, user [u8;20] +0x50."""
    mem = b.m.memory
    user, coin, lev, max_szs, avail, mark_px = args
    mem.put_bytes(dst, b'\xa5' * 0x68)
    b.string(dst + 0x00, coin)
    _leverage_into(mem, dst + 0x18, lev)
    mem.put_bytes(dst + 0x28, struct.pack('<2d', *max_szs))
    mem.put_bytes(dst + 0x38, struct.pack('<2d', *avail))
    mem.put_bytes(dst + 0x48, struct.pack('<d', mark_px))
    mem.put_bytes(dst + 0x50, addr(user) + b'\xa5' * 4)


def vault_summaries(b: Builder, dst, rows):
    """Vec<VaultSummary> (arm 15 ctor 0x2ef7330, writer 0x2eb9880 -> 0x2ed7b10, drop 0x2f03ca0).
    Each 0x78-B row: relationship tag u64 +0x00 (0=normal, 1=child, 2=parent), BTreeSet<[u8;20]>
    +0x08 (parent only), name String +0x20, tvl f64 +0x38, createTimeMillis u64 +0x40,
    vaultAddress [u8;20] +0x48, leader [u8;20] +0x5c, isClosed bool +0x70."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0x78] * len(rows), 0x78)
    buf = mem.read(dst + 8, 8)
    for i, (name, vaddr, leader, tvl, is_closed, rel, created) in enumerate(rows):
        need(is_closed in (0, 1), 'vault isClosed bool')
        row = buf + 0x78 * i
        tag = rel[0]
        need(tag in (0, 1, 2), 'vault relationship tag')
        mem.write(row + 0x00, 8, tag)
        if tag == 2:
            address_set(b, row + 0x08, sorted(set(addr(x) for x in rel[1])))
        b.string(row + 0x20, name)
        mem.put_bytes(row + 0x38, struct.pack('<dQ', tvl, created))
        mem.put_bytes(row + 0x48, addr(vaddr))
        mem.put_bytes(row + 0x5C, addr(leader))
        mem.put_bytes(row + 0x70, bytes([is_closed]) + b'\xa5' * 7)


def sub_accounts(b: Builder, dst, args):
    """Option<Vec<SubAccount>> (arm 19 ctor 0x2ef6040, writer 0x2eb4bb0 -> 0x2f135d0, drop 0x2f02540).
    None = 1<<63 in cap word. Each 0x158-B row: spotState 0xa8 B +0x00, name String +0xa8,
    clearinghouseState 0x70 B +0xc0, subAccountUser [u8;20] +0x130, master [u8;20] +0x144."""
    mem = b.m.memory
    if args is None:
        mem.put_bytes(dst, struct.pack('<3Q', 1 << 63, 0, 0))
        return
    b.vec(dst, [b'\xa5' * 0x158] * len(args), 0x158)
    buf = mem.read(dst + 8, 8)
    for i, (name, sub_user, master, ch, sp) in enumerate(args):
        row = buf + 0x158 * i
        _spot_state_into(b, row + 0x00, sp)
        b.string(row + 0xA8, name)
        _clearinghouse_state_into(b, row + 0xC0, ch)
        mem.put_bytes(row + 0x130, addr(sub_user))
        mem.put_bytes(row + 0x144, addr(master))


def sub_accounts2(b: Builder, dst, args):
    """Option<Vec<SubAccount2>> (arm 20 ctor 0x2efac90, writer 0x2eb17e0 -> 0x2f13750, drop 0x2f025a0).
    None = 1<<63 in cap word. Each 0x110-B row: spotState 0xa8 B +0x00, name String +0xa8,
    dexToClearinghouseState L1Map<String, ClearinghouseState> +0xc0 (0x2ec1920 -> 0x2eaefc0),
    subAccountUser [u8;20] +0xe0, master [u8;20] +0xf4, abstraction u8 +0x108 (0=Default skipped)."""
    mem = b.m.memory
    if args is None:
        mem.put_bytes(dst, struct.pack('<3Q', 1 << 63, 0, 0))
        return
    b.vec(dst, [b'\xa5' * 0x110] * len(args), 0x110)
    buf = mem.read(dst + 8, 8)
    for i, (name, sub_user, master, (shape, dex_pairs), sp, abstraction) in enumerate(args):
        need(0 <= abstraction <= 4, 'subAccounts2 abstraction tag')
        row = buf + 0x110 * i
        _spot_state_into(b, row + 0x00, sp)
        b.string(row + 0xA8, name)
        if shape == TREE:
            need([k for k, _ in dex_pairs] == sorted(set(k for k, _ in dex_pairs)), 'sorted unique dex names')

            def put(k_at, v_at, pair):
                b.string(k_at, pair[0])
                _clearinghouse_state_into(b, v_at, pair[1])

            root, height, n = btree(b, MAP_STR_CH, dex_pairs, put)
            mem.put_bytes(row + 0xC0, struct.pack('<4Q', 1 << 63, root, height, n))
        else:
            _, cap, head = shape
            need(len(dex_pairs) <= cap and (cap == 0 or head < cap), 'dexToClearinghouseState ring shape')
            if cap == 0:
                mem.put_bytes(row + 0xC0, struct.pack('<4Q', 0, 8, 0, 0))
            else:
                rbuf = b.heap.take(0x88 * cap)
                mem.put_bytes(rbuf, b'\xa5' * (0x88 * cap))
                for j, (dex, ch) in enumerate(dex_pairs):
                    slot = rbuf + 0x88 * ((head + j) % cap)
                    b.string(slot + 0x00, dex)
                    _clearinghouse_state_into(b, slot + 0x18, ch)
                mem.put_bytes(row + 0xC0, struct.pack('<4Q', cap, rbuf, head, len(dex_pairs)))
        mem.put_bytes(row + 0xE0, addr(sub_user))
        mem.put_bytes(row + 0xF4, addr(master))
        mem.put_bytes(row + 0x108, bytes([abstraction]) + b'\xa5' * 7)


def user_fees(b: Builder, dst, args):
    """UserFees (0x120 B starting AT REPLY+0, arm 21 ctor 0x2ef9110, writer 0x2ed6f70,
    drop 0x2f02a40). First word (trial tag 0/1) is the niche discriminant (< 2 -> index 21 via
    cmovae at 0x2f00c4b). Layout: trial Option<(4 f64, u64)> +0x00, nextTrial Option<u64> +0x30,
    dailyUserVlm Vec<0x20 B> +0x40, vip Vec<0x28 B> +0x58, mm Vec<0x10 B> +0x70,
    stakingDiscountTiers Vec<0x10 B> +0x88, schedule 5 f64 +0xa0, user 6 f64 +0xc8,
    activeStakingDiscount 2 f64 +0xf8, stakingLink u8 tag + [u8;20] +0x108 (3 = None)."""
    mem = b.m.memory
    daily, vip, mm, stake, schedule, user_rates, trial, next_trial, active, link = args
    mem.put_bytes(dst, b'\xa5' * 0x120)
    if trial is None:
        mem.write(dst + 0x00, 8, 0)
    else:
        mem.write(dst + 0x00, 8, 1)
        mem.put_bytes(dst + 0x08, struct.pack('<4dQ', *trial))
    if next_trial is None:
        mem.put_bytes(dst + 0x30, struct.pack('<2Q', 0, 0xA5A5A5A5A5A5A5A5))
    else:
        mem.put_bytes(dst + 0x30, struct.pack('<2Q', 1, next_trial))
    b.vec(dst + 0x40, [struct.pack('<3dI', c, a, e, _packed_naive_date(ymd)) + b'\xa5' * 4
                       for ymd, c, a, e in daily], 0x20)
    b.vec(dst + 0x58, [struct.pack('<5d', *r) for r in vip], 0x28)
    b.vec(dst + 0x70, [struct.pack('<2d', *r) for r in mm], 0x10)
    b.vec(dst + 0x88, [struct.pack('<2d', *r) for r in stake], 0x10)
    mem.put_bytes(dst + 0xA0, struct.pack('<5d', *schedule))
    mem.put_bytes(dst + 0xC8, struct.pack('<6d', *user_rates))
    mem.put_bytes(dst + 0xF8, struct.pack('<2d', *active))
    if link is None:
        mem.write(dst + 0x108, 1, 3)
    else:
        tag, who = link
        need(tag in (0, 1, 2), 'stakingLink tag')
        mem.put_bytes(dst + 0x108, bytes([tag]) + addr(who))


def spot_deploy_state(b: Builder, dst, rows, gas):
    """0x2f05e40 reads the state vector at +56. Each 216-byte row is dropped by 0x2ee8750."""
    mem = b.m.memory
    auction(mem, dst, gas)
    b.vec(dst + 56, [b'\xa5' * 216] * len(rows), 216)
    buf = mem.read(dst + 64, 8)
    for i, (token, name, sz, wei, full, share, spots, maximum, genesis, total,
            users, existing, blacklist) in enumerate(rows):
        row = buf + 216 * i
        mem.put_bytes(row, struct.pack('<Qd', int(maximum is not None), 0.0 if maximum is None else maximum))
        b.string(row + 16, name)
        mem.put_bytes(row + 40, bytes([sz, wei]))
        b.vec(row + 48, [struct.pack('<Q', spot) for spot in spots], 8)
        b.string(row + 72, total)
        b.vec(row + 96, [addr(user) + b'\xa5' * 4 + struct.pack('<d', amount)
                         for user, amount in users], 32)
        b.vec(row + 120, [struct.pack('<Qd', key, amount) for key, amount in existing], 16)
        b.vec(row + 144, [addr(user) for user in blacklist], 20, align=1)
        if full is None:
            mem.write(row + 168, 8, 1 << 63)
        else:
            b.string(row + 168, full)
        mem.put_bytes(row + 192, struct.pack('<Qdd', token, share, genesis))


def interest_history(b: Builder, dst, shape, rows):
    """0x2eb7720 iterates a map of packed calendar days to 32-byte supply records."""
    mem = b.m.memory

    def put(key, value, row):
        ymd, supply, rate, interest, active = row
        day = datetime.date(*ymd)
        jan = day.replace(month=1, day=1)
        # Chrono 0.4.38: year, one-based ordinal, common-year bit and the
        # preceding weekday (Monday = 7, Tuesday = 1, ..., Sunday = 6).
        flags = (0 if calendar.isleap(day.year) else 8) | ((jan.weekday() - 1) % 7 or 7)
        mem.write(key, 4, (day.year << 13) | (((day - jan).days + 1) << 4) | flags)
        mem.put_bytes(value, struct.pack('<dddB', supply, rate, interest, active))

    if shape == TREE:
        days = [row[0] for row in rows]
        need(days == sorted(set(days)), 'sorted unique interest dates')
        root, height, n = btree(b, MAP_DAY_SUPPLY, rows, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
    else:
        _, cap, head = shape
        need(len(rows) <= cap and (0 <= head < cap or head == cap == 0), 'interest ring shape')
        buf = b.heap.take(40 * cap) if cap else 8
        if cap:
            mem.put_bytes(buf, b'\xa5' * (40 * cap))
        for i, row in enumerate(rows):
            at = buf + 40 * ((head + i) % cap)
            put(at, at + 8, row)
        mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(rows)))


def _opt_f64(v) -> bytes:
    """Option<f64> (16 B): byte tag +0 (0x2ec4170 tests only the low byte), f64 +8. The bytes no
    writer may read are 0xa5."""
    return b'\0' + b'\xa5' * 15 if v is None else b'\1' + b'\xa5' * 7 + struct.pack('<d', v)


def _opt_u64(v) -> bytes:
    """Option<u64> (16 B): word tag +0, u64 +8 (0x2ec8740 -> 0x2eac1f0)."""
    return struct.pack('<Q', 0) + b'\xa5' * 8 if v is None else struct.pack('<2Q', 1, v)


def _coin_set(b: Builder, dst, coins):
    """BTreeSet<String> {root, height, length} (writer 0x2ec6df0 -> 0x2eb07a0, drop 0x2f0ac40)."""
    need(coins == sorted(set(coins)), 'sorted unique coins')
    root, height, n = btree(b, SET_STR, coins, lambda k, _v, e: b.string(k, e))
    b.m.memory.put_bytes(dst, struct.pack('<3Q', root, height, n))


def _asset_ctxs(b: Builder, dst, rows):
    """Vec<PerpAssetCtx> (0x2f15fc0 -> 0x2eca1c0, row writer 0x2ed7ce0). Each 0x78-B row: premium
    Option<f64> +0x00, markPx Option<f64> +0x10, midPx Option<f64> +0x20, impactPxs
    Option<[f64; 2]> +0x30 (byte tag, pair at +8; 0x2ec5650 -> 0x2f01e20), funding +0x48,
    openInterest +0x50, prevDayPx +0x58, dayNtlVlm +0x60, oraclePx +0x68, dayBaseVlm +0x70."""
    out = []
    for funding, oi, prev, ntl, premium, oracle, mark, mid, impact, base in rows:
        pair = b'\0' + b'\xa5' * 23 if impact is None else b'\1' + b'\xa5' * 7 + struct.pack('<2d', *impact)
        out.append(_opt_f64(premium) + _opt_f64(mark) + _opt_f64(mid) + pair
                   + struct.pack('<6d', funding, oi, prev, ntl, oracle, base))
    b.vec(dst, out, 0x78)


def _spot_asset_ctxs(b: Builder, dst, rows):
    """Vec<SpotAssetCtx> (0x2f16040 -> 0x2ebb420, row writer 0x2ed7f30). Each 0x58-B row: midPx
    Option<f64> +0x00, coin String +0x10, prevDayPx +0x28, dayNtlVlm +0x30, markPx +0x38,
    circulatingSupply +0x40, totalSupply +0x48, dayBaseVlm +0x50."""
    mem = b.m.memory
    b.vec(dst, [b'\xa5' * 0x58] * len(rows), 0x58)
    buf = mem.read(dst + 8, 8)
    for i, (prev, ntl, mark, mid, circ, coin, total, base) in enumerate(rows):
        row = buf + 0x58 * i
        mem.put_bytes(row, _opt_f64(mid))
        b.string(row + 0x10, coin)
        mem.put_bytes(row + 0x28, struct.pack('<6d', prev, ntl, mark, circ, total, base))


def _twap_state_into(b: Builder, dst, state):
    """TwapState (0x78 B, writer 0x2ed8740): stopPx Option<f64> +0x00, coin String +0x10, trigger
    +0x28 (px f64, above byte at +8 whose value 2 is None; 0x2ec33e0 -> 0x2ed89f0), sz +0x38,
    executedSz +0x40, executedNtl +0x48, minutes u64 +0x50, timestamp u64 +0x58, user +0x60,
    side +0x74, reduceOnly +0x75, randomize +0x76."""
    mem = b.m.memory
    coin, user, side, sz, done_sz, done_ntl, minutes, reduce_only, randomize, ts, trigger, stop = state
    need(side in (0, 1) and reduce_only in (0, 1) and randomize in (0, 1), 'twap flags')
    mem.put_bytes(dst, b'\xa5' * 0x78)
    mem.put_bytes(dst, _opt_f64(stop))
    b.string(dst + 0x10, coin)
    if trigger is None:
        mem.write(dst + 0x30, 1, 2)
    else:
        mem.write(dst + 0x28, 8, f64(trigger[0]))
        mem.write(dst + 0x30, 1, trigger[1])
    mem.put_bytes(dst + 0x38, struct.pack('<3d2Q', sz, done_sz, done_ntl, minutes, ts))
    mem.put_bytes(dst + 0x60, addr(user) + bytes([side, reduce_only, randomize]))


def _twap_states(b: Builder, dst, args):
    """L1Map<u64, TwapState> (32 B, 0x2f15e00 -> 0x2ebe9d0 -> 0x2eb29b0); ring stride 0x80."""
    mem = b.m.memory
    shape, rows = args
    if shape == TREE:
        need([k for k, _ in rows] == sorted(set(k for k, _ in rows)), 'sorted unique twap ids')

        def put(k_at, v_at, row):
            mem.write(k_at, 8, row[0])
            _twap_state_into(b, v_at, row[1])

        root, height, n = btree(b, MAP_U64_TWAP, rows, put)
        mem.put_bytes(dst, struct.pack('<4Q', 1 << 63, root, height, n))
        return
    _, cap, head = shape
    need(len(rows) <= cap and (cap == 0 or head < cap), 'twapStates ring shape')
    if cap == 0:
        mem.put_bytes(dst, struct.pack('<4Q', 0, 8, 0, 0))
        return
    buf = b.heap.take(0x80 * cap)
    mem.put_bytes(buf, b'\xa5' * (0x80 * cap))
    for i, (key, state) in enumerate(rows):
        row = buf + 0x80 * ((head + i) % cap)
        mem.write(row, 8, key)
        _twap_state_into(b, row + 8, state)
    mem.put_bytes(dst, struct.pack('<4Q', cap, buf, head, len(rows)))


def web_data2(b: Builder, dst, args):
    """Box<WebData2> (arm 1, ctor 0x2efce50, writer 0x2f13180, drop 0x2f03390, which frees 0x248 B):
    agentValidUntil Option<u64> +0x000, spotState 0xa8 B +0x010, clearinghouseState 0x70 B +0x0b8,
    leadingVaults Vec +0x128, openOrders Vec<FrontendOpenOrder> +0x140, meta 0x40 B +0x158,
    assetCtxs Vec +0x198, spotAssetCtxs Vec +0x1b0, twapStates L1Map +0x1c8, totalVaultEquity
    +0x1e8, cumLedger +0x1f0, serverTime u64 +0x1f8, perpsAtOpenInterestCap BTreeSet<String>
    +0x200, user +0x218, agentAddress Option<[u8; 20]> +0x22c, isVault +0x241, optOut +0x242."""
    mem = b.m.memory
    (ch, vaults, vault_equity, orders, agent, agent_until, cum_ledger, meta, ctxs, now, is_vault,
     user, twaps, spot, spot_ctxs, opt_out, capped) = args
    need(is_vault in (0, 1) and opt_out in (0, 1), 'webData2 flags')
    at = b.heap.take(0x248)
    mem.put_bytes(at, b'\xa5' * 0x248)
    mem.write(dst, 8, at)
    mem.put_bytes(at, _opt_u64(agent_until))
    _spot_state_into(b, at + 0x10, spot)
    _clearinghouse_state_into(b, at + 0xB8, ch)
    leading_vaults(b, at + 0x128, vaults)
    frontend_open_orders(b, at + 0x140, orders)
    perp_meta(b, at + 0x158, meta)
    _asset_ctxs(b, at + 0x198, ctxs)
    _spot_asset_ctxs(b, at + 0x1B0, spot_ctxs)
    _twap_states(b, at + 0x1C8, twaps)
    mem.put_bytes(at + 0x1E8, struct.pack('<2dQ', vault_equity, cum_ledger, now))
    _coin_set(b, at + 0x200, capped)
    mem.put_bytes(at + 0x218, addr(user))
    mem.put_bytes(at + 0x22C, _opt_addr_bytes(agent))
    mem.put_bytes(at + 0x241, bytes([is_vault, opt_out]))


def web_data3(b: Builder, dst, args):
    """WebData3 (0x68 B inline, arm 2, ctor 0x2ef58e0, writer 0x2f134b0, drop 0x2f02990).
    userState 0x50 B (writer 0x2f12e00): agentValidUntil Option<u64> +0x00, cumLedger +0x10,
    serverTime u64 +0x18, user +0x20, agentAddress Option<[u8; 20]> +0x34, isVault +0x49,
    optOutOfSpotDusting +0x4a, dexAbstractionEnabled Option<bool> +0x4b (2 = None), abstraction
    u8 +0x4c (0 is skipped). perpDexStates Vec +0x50 of 0x38-B rows (writer 0x2f13010, drop
    0x2ee8150): leadingVaults Vec +0x00, totalVaultEquity +0x18, perpsAtOpenInterestCap
    BTreeSet<String> +0x20."""
    mem = b.m.memory
    state, dexs = args
    agent, agent_until, cum_ledger, now, is_vault, user, opt_out, dex_abstraction, abstraction = state
    need(is_vault in (0, 1) and opt_out in (0, 1), 'webData3 flags')
    need(dex_abstraction in (None, 0, 1) and 0 <= abstraction <= 4, 'webData3 abstraction')
    mem.put_bytes(dst, b'\xa5' * 0x68)
    mem.put_bytes(dst, _opt_u64(agent_until) + struct.pack('<dQ', cum_ledger, now) + addr(user)
                  + _opt_addr_bytes(agent)
                  + bytes([is_vault, opt_out, 2 if dex_abstraction is None else dex_abstraction, abstraction]))
    b.vec(dst + 0x50, [b'\xa5' * 0x38] * len(dexs), 0x38)
    buf = mem.read(dst + 0x58, 8)
    for i, (equity, capped, vaults) in enumerate(dexs):
        row = buf + 0x38 * i
        leading_vaults(b, row, vaults)
        mem.write(row + 0x18, 8, f64(equity))
        _coin_set(b, row + 0x20, capped)


def fill(kind, args, b: Builder):
    """Write the reply payload at REPLY+8; return the jump-table index."""
    p = REPLY + 8
    mem = b.m.memory
    if kind == 'maxBuilderFee':
        mem.write(p, 8, args[0])
        return 29
    if kind == 'perpDexStatus':
        mem.write(p, 8, f64(args[0]))
        return 38
    if kind == 'outcomeDeployerLimits':
        mem.put_bytes(p, struct.pack('<2Q', *args))
        return 7
    if kind == 'userRateLimit':
        mem.put_bytes(p, struct.pack('<d3Q', *args))
        return 22
    if kind == 'delegatorSummary':
        mem.put_bytes(p, struct.pack('<3dQ', *args))
        return 28
    if kind == 'marginTable':
        desc, tiers = args
        b.string(p, desc)
        # Tier (16 B): f64 lowerBound +0x00, u8 maxLeverage +0x08 (0x2f13a70 -> u8 writer 0x2ec0710,
        # movzbl at 0x2ec07b9). The 7 padding bytes are filled with 0xa5 so a wider read would show.
        b.vec(p + 0x18, [struct.pack('<dB', lb, lev) + b'\xa5' * 7 for lb, lev in tiers], 16)
        return 34
    if kind == 'spotDeployState':
        spot_deploy_state(b, p, *args)
        return 23
    if kind in ('spotPairDeployAuctionStatus', 'perpDeployAuctionStatus'):
        auction(mem, p, args)
        return 24 if kind.startswith('spot') else 25
    if kind == 'delegations':
        b.vec(p, [amount_row(*r) for r in args], 40)
        return 27
    if kind == 'userToMultiSigSigners':
        # Option tag u64 +0x00 (0 = None, the arm drops the set only when it is nonzero), then
        # Signers (writer 0x2f19210): authorizedUsers set +0x08, threshold u64 +0x20.
        if args is None:
            mem.write(p, 8, 0)
            return 30
        users, threshold = args
        mem.write(p, 8, 1)
        address_set(b, p + 8, sorted(addr(u) for u in users))
        mem.write(p + 0x20, 8, threshold)
        return 30
    if kind == 'votes':
        # Vote row (48 B, row writer 0x2ed83c0): [u8;32] id +0x00 (0x2ebd440), u64 amount +0x20
        # (0x2ebb830), u8 choice +0x28 (0x2ec27c0). Padding after the choice is 0xa5.
        b.vec(p, [bytes.fromhex(i) + struct.pack('<QB', amt, c) + b'\xa5' * 7 for i, c, amt in args], 48)
        return 26
    if kind == 'userVaultEquities':
        b.vec(p, [amount_row(*r) for r in args], 40)
        return 16
    if kind == 'validatorL1Votes':
        # Vec of 0xe0-byte rows (Vec drop 0x2f02100, row drop 0x2ee8d20; row writer 0x2ed6430):
        # voters Option tag u64 +0x00 and BTreeSet<[u8;20]> +0x08 ("votes", 0x2ec7bd0), action
        # +0x20 ("action", 0x2ec30e0 -> 0x2ee2f60), expireTime u64 +0xd0 (0x2ebf720),
        # quorumReached byte +0xd8 (0x2ebc090; the 7 bytes after it are 0xa5).
        if not args:
            mem.put_bytes(p, struct.pack('<3Q', 0, 8, 0))
            return 33
        buf = b.heap.take(0xE0 * len(args))
        mem.put_bytes(buf, b'\xa5' * 0xE0 * len(args))
        for i, (voters, action, expire, quorum) in enumerate(args):
            row = buf + 0xE0 * i
            if voters is None:
                mem.write(row, 8, 0)
            else:
                mem.write(row, 8, 1)
                address_set(b, row + 8, sorted(set(addr(v) for v in voters)))
            vote_action(b, row + 0x20, action)
            mem.write(row + 0xD0, 8, expire)
            mem.write(row + 0xD8, 1, quorum)
        mem.put_bytes(p, struct.pack('<3Q', len(args), buf, len(args)))
        return 33
    if kind == 'perpDexLimits':
        # Option<Limits> (0x38 B, copied by the arm at 0x2f00d72): None is 0x8000000000000001 in the
        # first word (0x2ef648b); coinToOiCap pairs +0x00, totalOiCap f64 +0x20, oiSzCapPerPerp
        # +0x28, maxTransferNtl +0x30 (writer 0x2f15410, each through 0x2ebfd30).
        if args is None:
            mem.write(p, 8, (1 << 63) + 1)
            return 36
        total, per_perp, max_ntl, shape, pairs = args
        coin_pairs(b, p, shape, pairs)
        mem.put_bytes(p + 0x20, struct.pack('<3d', total, per_perp, max_ntl))
        return 36
    if kind == 'fileSnapshot':
        return 0  # unit payload
    if kind == 'userRole':
        # Role (21 B): tag byte +0 (writer 0x2ee27b0, table 0x64230c), address +1 for tags 2 and 4.
        # Other tags leave the address bytes 0xa5.
        tag, who = args
        mem.put_bytes(p, bytes([tag]) + (addr(who) if who else b'\xa5' * 20))
        return 31
    if kind == 'userDexAbstraction':
        mem.write(p, 1, args[0])  # Option<bool>: 0 false, 1 true, 2 None (passed in %sil)
        return 37
    if kind == 'userAbstraction':
        mem.write(p, 1, args[0])  # unit enum, writer 0x2ede720
        return 42
    if kind == 'approvedBuilders':
        b.vec(p, [addr(x) for x in args], 20, align=1)  # Vec<[u8; 20]>, writer 0x2eb1d90
        return 50
    if kind == 'maxMarketOrderNtls':
        # Vec of 16-B rows: u8 +0 (movzbl at 0x2eb1981), f64 +8 (0x2edf980); 7 padding bytes 0xa5.
        b.vec(p, [bytes([lev]) + b'\xa5' * 7 + struct.pack('<d', ntl) for lev, ntl in args], 16)
        return 14
    if kind == 'perpsAtOpenInterestCap':
        need(args == sorted(set(args)), 'sorted unique coins')
        root, height, n = btree(b, SET_STR, args, lambda k, _v, e: b.string(k, e))
        mem.put_bytes(p, struct.pack('<3Q', root, height, n))
        return 32
    if kind == 'perpCategories':
        # Same two shapes as coinToOiCap: i64::MIN then a BTreeMap<String, String>, or a
        # VecDeque<(String, String)> of 48-byte rows (String +0x00, String +0x18).
        shape, pairs = args
        if shape == TREE:
            need([k for k, _ in pairs] == sorted(set(k for k, _ in pairs)), 'sorted unique coins')

            def put(k, v, e):
                b.string(k, e[0])
                b.string(v, e[1])
            root, height, n = btree(b, MAP_STR_STR, pairs, put)
            mem.put_bytes(p, struct.pack('<4Q', 1 << 63, root, height, n))
            return 44
        _, cap, head = shape
        need(len(pairs) <= cap and (cap == 0 or head < cap), 'ring shape')
        if cap == 0:
            mem.put_bytes(p, struct.pack('<4Q', 0, 8, 0, 0))
            return 44
        buf = b.heap.take(48 * cap)
        mem.put_bytes(buf, b'\xa5' * 48 * cap)
        for i, (coin, category) in enumerate(pairs):
            row = buf + 48 * ((head + i) % cap)
            b.string(row, coin)
            b.string(row + 0x18, category)
        mem.put_bytes(p, struct.pack('<4Q', cap, buf, head, len(pairs)))
        return 44
    if kind == 'borrowLendReserveState':
        # Option<Reserve> (0x68 B). Some: four Option<f64> {tag u64, value} at +0x00 utilization,
        # +0x10 oraclePx, +0x20 totalSupplied, +0x30 totalBorrowed (tag 1 = Some), then f64
        # borrowYearlyRate +0x40, supplyYearlyRate +0x48, balance +0x50, ltv +0x58. Outer None is
        # tag 2 in the first word.
        if args is None:
            mem.write(p, 8, 2)
            return 40
        util, oracle, supplied, borrowed, borrow_rate, supply_rate, balance, ltv = args
        for k, v in enumerate((util, oracle, supplied, borrowed)):
            mem.put_bytes(p + 0x10 * k, struct.pack('<Qd', 0, 0.0) if v is None else struct.pack('<Qd', 1, v))
        mem.put_bytes(p + 0x40, struct.pack('<4d', borrow_rate, supply_rate, balance, ltv))
        return 40
    if kind in ('perpAnnotation', 'tokenAnnotation'):
        # Option<Annotation> (0x60 B), writer 0x2f052a0: category String +0x00, description String
        # +0x18, keywords Vec<String> +0x30 (left out when empty), displayName Option<String>
        # +0x48 (None = i64::MIN). Outer None is i64::MIN in the first word (0x2ef822e).
        index = 43 if kind == 'perpAnnotation' else 46
        if args is None:
            mem.write(p, 8, 1 << 63)
            return index
        category, description, keywords, display = args
        b.string(p, category)
        b.string(p + 0x18, description)
        if keywords:
            buf = b.heap.take(24 * len(keywords))
            for i, k in enumerate(keywords):
                b.string(buf + 24 * i, k)
            mem.put_bytes(p + 0x30, struct.pack('<3Q', len(keywords), buf, len(keywords)))
        else:
            mem.put_bytes(p + 0x30, struct.pack('<3Q', 0, 8, 0))
        if display is None:
            mem.put_bytes(p + 0x48, struct.pack('<3Q', 1 << 63, 0, 0))
        else:
            b.string(p + 0x48, display)
        return index
    if kind == 'outcomeTemplates':
        collect_templates(b, p, args)
        return 52
    if kind == 'aqav2InterestHistory':
        if args is None:
            mem.write(p, 8, (1 << 63) + 1)  # absent map at 0x2efbb32
        else:
            interest_history(b, p, *args)
        return 53
    if kind == 'gossipPriorityAuctionStatus':
        gossip_priority_auction_status(b, p, args)
        return 51
    if kind == 'settledOutcome':
        settled_outcome(b, p, args)
        return 48
    if kind == 'settledQuestion':
        settled_question(b, p, args)
        return 49
    if kind == 'borrowLendUserState':
        borrow_lend_user_state(b, p, args)
        return 39
    if kind == 'allBorrowLendReserveStates':
        all_borrow_lend_reserve_states(b, p, args)
        return 41
    if kind == 'openOrders':
        open_orders(b, p, args)
        return 10
    if kind == 'frontendOpenOrders':
        frontend_open_orders(b, p, args)
        return 12
    if kind == 'exchangeStatus':
        exchange_status(b, p, args)
        return 11
    if kind == 'perpDexs':
        perp_dexs(b, p, args)
        return 35
    if kind == 'outcomeMeta':
        outcome_meta(b, p, args)
        return 6
    if kind == 'userStarState':
        user_star_state(b, p, args)
        return 54
    if kind == 'leadingVaults':
        leading_vaults(b, p, args)
        return 17
    if kind == 'extraAgents':
        extra_agents(b, p, args)
        return 18
    if kind == 'meta':
        perp_meta(b, p, args)
        return 3
    if kind == 'allPerpMetas':
        all_perp_metas(b, p, args)
        return 4
    if kind == 'spotMeta':
        spot_meta(b, p, args)
        return 5
    if kind == 'perpConciseAnnotations':
        perp_concise_annotations(b, p, args)
        return 45
    if kind == 'tokenConciseAnnotations':
        token_concise_annotations(b, p, args)
        return 47
    if kind == 'clearinghouseState':
        _clearinghouse_state_into(b, p, args)
        return 8
    if kind == 'spotClearinghouseState':
        _spot_state_into(b, p, args)
        return 9
    if kind == 'activeAssetData':
        active_asset_data(b, p, args)
        return 13
    if kind == 'vaultSummaries':
        vault_summaries(b, p, args)
        return 15
    if kind == 'subAccounts':
        sub_accounts(b, p, args)
        return 19
    if kind == 'subAccounts2':
        sub_accounts2(b, p, args)
        return 20
    if kind == 'userFees':
        user_fees(b, REPLY, args)
        return 21
    if kind == 'webData2':
        web_data2(b, p, args)
        return 1
    if kind == 'webData3':
        web_data3(b, p, args)
        return 2
    raise Fail('unknown kind ' + kind)


# ---------------------------------------------------------------- cases

A = '5ac99df645f3414876c816caa18b2d234024b487'
B = '000a1b2cff000a1b2cff000a1b2cff000a1b2cff'
C = 'ffffffffffffffffffffffffffffffffffffffff'
I1 = '0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20'
I2 = '00' * 31 + '01'
I3 = 'ff' * 32
ESC = b'q"b\\s/ \x08\x0c\n\r\t\x01\x1f\x7f \xc3\xa9\xe2\x82\xac'

AMOUNTS = [0.0, -0.0, 123456.78, 1.23456789016, -0.00000000006, -0.00000000004, 999.99999999999,
           1.0 / 2048.0, 1e21, 2.0 ** 70, float('inf'), float('-inf'), float('nan')]

GAS = (1710000000, 111600, 500.0, 250.0, None)
# token, spec name/decimals, full name, fee share, spots, max supply, genesis,
# total wei text, user balances, existing-token balances, blacklisted users.
DEPLOY_EMPTY = (42, b'TEST', 2, 8, b'Test Token', 0.5, [], 1e6, 1e4, b'100000000000000', [], [], [])
DEPLOY_FULL = (7, b'ABC', 1, 6, None, 0.125, [9, 2], None, 0.0, b'123456789012345678901234',
               [(B, 10.5), (A, 0.000001)], [(18, 3.25), (3, 4.0)], [B, C])
DEPLOY_WIDE = (2**32 + 42, ESC, 0, 8, ESC, 0.0, [2**32 + 5], 0.0, 1.23456789016, b'0',
               [(C, 0.0)], [(2**32 + 7, 0.125)], [A])

INTEREST_DAYS = [
    ((1969, 12, 31), 1.0, 0.0, -0.0, 0),
    ((1970, 1, 1), 2.0, 0.125, 0.25, 1),
    ((2000, 2, 29), 3.0, 0.000001, 1.23456789016, 0),
    ((2024, 2, 29), 4.0, 0.25, 1.0, 1),
]

RES_FIXTURE = (0.65, 1.0, 2000000.0, 1300000.0, 0.08, 0.05, 1000000.0, 0.8)
RES_ZERO = (None, None, None, None, 0.0, 0.0, 0.0, 0.0)
RES_EDGE = (0.5, 1.23456789016, 1e21, -0.0, 0.05, 0.0123456789, 2.0 ** 70, 0.8)
RES_SPECIAL = (None, float('nan'), None, float('inf'), -6e-11, 5e-11, 999.99999999999, 1.0)
CLOID_SEQ = bytes(range(16))
CLOID_HEX = bytes.fromhex('deadbeefcafebabe0123456789abcdef')
CLOID_ZERO = b'\x00' * 16
ORDER_ESCAPED = b'q"b\\s/ \x08\x0c\n\r\t\x01\x1f\x7f \xc3\xa9\xe2\x82\xac'
ADDR_ZERO = '00' * 20
ADDRS_12 = ['%040x' % (i + 1) for i in range(12)]
EMPTY_MAP = (RING(0, 0), [])

CH_EMPTY = ((0.0, 0.0, 0.0, 0.0), (0.0, 0.0, 0.0, 0.0), 0.0, 0.0, [], 0)
POS_CROSS = (b'BTC', 1.25, (0, 20), 90000.5, 112500.625, 1250.25, 0.2222222222, 72000.0, 5625.03125,
             50, (-12.5, 3.25, -0.125))
POS_ISO = (b'ETH', -10.5, (1, 10, -25000.5), None, 31500.0, -420.75, -0.1335714286, None, 3150.0,
           25, (0.0, -0.0, 0.00048828125))
CH_POPULATED = (
    (42500.75, 144000.625, -101499.875, 8775.03125),
    (11000.25, 112500.625, -101500.375, 5625.03125),
    2812.515625,
    5375.21875,
    [POS_CROSS, POS_ISO],
    1710000000123,
)
SPOT_EMPTY = (0, [], [], None, None, None, None)
SPOT_POPULATED = (
    1,
    [
        (b'USDC', 0, 10000.5, 250.25, 0.0, 100.0, 0.8, 0.0, 9750.25),
        (b'HYPE', 150, 500.0, 0.0, 12500.75, None, None, None, None),
    ],
    [(b'USDC', 0, 42.5)],
    0.45,
    (TREE, [(0, 0.5), (150, 0.25)]),
    (TREE, [(0, 0.75)]),
    (TREE, [(0, 8500.0), (150, 125.5)]),
)
FEES_SCHED = (0.00045, 0.00015, 0.0007, 0.0004, 0.04)
FEES_USER = (0.00045, 0.00015, 0.0007, 0.0004, 0.0, 0.0)

META_EMPTY = ([], (RING(0, 0), []), 0)
META_ONE = ([(5, b'BTC', 40, 56, 0, 0, 0, 1, None, None),
             (4, b'xyz:ETH', 25, 55, 1, 1, 2, 0, (2025, 6, 15, 12, 30, 45, 123000000), 0.5)],
            (RING(2, 1), [(56, b'tiered 40x', [(0.0, 40), (150000000.0, 20)]), (55, b'', [])]), 0)
FE_CHILD = (b'BTC', 1, 95000.0, 0.5, 78, 1710000000001, b'Price above 95000', 1, 95000.0, [], 1, 1,
            b'Take Profit Market', 0.5, 5, None)
FE_PARENT = (b'BTC', 0, 90000.5, 1.25, 77, 1710000000000, b'N/A', 0, 0.0, [FE_CHILD], 0, 0,
             b'Limit', 2.5, 2, CLOID_HEX)
CTX_FULL = (0.0000125, 12345.5, 89000.25, 1234567.875, 0.00031, 90010.0, 90000.5, 90001.0,
            (89999.5, 90002.5), 13.75)
CTX_BARE = (-0.0, 0.0, 1.0, 0.0, None, 1.0, None, None, None, 0.0)
SPOT_CTX_FULL = (24.5, 1000000.25, 25.125, 25.0625, 333000000.5, b'@107', 999999999.75, 40000.125)
SPOT_CTX_BARE = (1.0, 0.0, 1.0, None, 0.0, ESC, 0.0, -0.0)
TWAP_FULL = (b'HYPE', A, 0, 100.0, 12.5, 312.5, 30, 1, 0, 1710000000000, (25.5, 1), 20.25)
TWAP_BELOW = (ESC, B, 1, 1.23456789016, 0.0, -0.0, (1 << 64) - 1, 0, 1, 0, (0.0, 0), None)
TWAP_BARE = (b'', C, 1, 0.0, 0.0, 0.0, 0, 0, 0, (1 << 64) - 1, None, 0.0)
WD2_EMPTY = (CH_EMPTY, [], 0.0, [], None, None, 0.0, META_EMPTY, [], 0, 0, ADDR_ZERO,
             (RING(0, 0), []), SPOT_EMPTY, [], 0, [])
SPOT_BALANCES_ONLY = (0, [(b'USDC', 0, 50.0, 0.0, 0.0, None, None, None, None)], [], None, None, None, None)
SPOT_ESCROWS_ONLY = (0, [], [(b'HYPE', 150, 0.5)], None, None, None, None)
# Everything but balances and escrows is set; 0x2f133a7..0x2f133b1 still omits the object.
SPOT_HIDDEN = (1, [], [], 0.45, (TREE, [(0, 0.5)]), (RING(1, 0), [(1, 0.25)]), (RING(0, 0), []))


def wd2(**kw):
    names = ('ch', 'vaults', 'equity', 'orders', 'agent', 'until', 'ledger', 'meta', 'ctxs', 'now',
             'is_vault', 'user', 'twaps', 'spot', 'spot_ctxs', 'opt_out', 'capped')
    need(set(kw) <= set(names), 'webData2 case fields')
    return tuple(kw.get(n, v) for n, v in zip(names, WD2_EMPTY))


CASES = (
    [('maxBuilderFee', [v]) for v in (0, 1, 12345, 2 ** 64 - 1)]
    + [('perpDexStatus', [v]) for v in AMOUNTS]
    + [('outcomeDeployerLimits', list(v)) for v in ((0, 0), (4, 12), (2 ** 64 - 1, 1))]
    + [('userRateLimit', list(v)) for v in ((0.0, 0, 10000, 0), (250000.5, 42, 260000, 100),
                                            (-0.0, 2 ** 64 - 1, 1, 7))]
    + [('delegatorSummary', list(v)) for v in ((0.0, 0.0, 0.0, 0),
                                               (12060.16529862, -0.0, 100.0, 2 ** 64 - 1),
                                               (1.23456789016, 1.23456789014, 0.00048828125, 3))]
    + [('marginTable', v) for v in ((b'', []), (b'tiered 50x', [(0.0, 50)]),
                                    (b'tiered 3', [(0.0, 40), (10000000.0, 20), (70000000.5, 10)]),
                                    (b'x', [(0.0, 255), (5e-11, 0)]),
                                    (ESC, [(1e-11, 1)]))]
    + [('spotPairDeployAuctionStatus', v) for v in (None, (1710000000, 111600, 500.0, None, None),
                                                   (1710000000, 111600, 500.0, 250.0, 100.5))]
    + [('perpDeployAuctionStatus', v) for v in (None, (0, 0, 0.0, None, 0.0))]
    + [('delegations', v) for v in ([], [(10000.5, 1700000000000, A)],
                                    [(0.0, 0, B), (-0.0, 2 ** 64 - 1, C)])]
    + [('userToMultiSigSigners', v) for v in (None, ([], 0), ([A], 1), ([B, A, C], 2),
                                              (['%02x' % i * 20 for i in range(11, 0, -1)], 2 ** 64 - 1))]
    + [('votes', v) for v in ([], [(I1, 0, 12345)], [(I2, 1, 0), (I3, 2, 2 ** 64 - 1)])]
    + [('userVaultEquities', v) for v in ([], [(1.5, 0, A)], [(123456.78, 1710000000000, B), (1e-11, 1, C)])]
    + [('perpDexLimits', v) for v in (
        None,
        (0.0, 0.0, 0.0, RING(0, 0), []),
        (0.0, -0.0, 1e21, TREE, []),
        (1000000000.0, 50000000.5, 1.23456789016, RING(4, 3),
         [(b'xyz:BTC', 1e8), (b'ETH', 2.0 ** 70), (b'q"\\\x08\xc3\xa9', -6e-11)]),
        (25000000.0, 1e-11, float('inf'), TREE, [(b'ABC', 1.5), (b'abc', 0.0), (b'b', float('nan'))]),
        (5e-11, 999.99999999999, 2.0 ** -11, TREE,
         [(b'C%02d' % i, float(i) * 1000.25) for i in range(13)]),
        (1.0, 2.0, 3.0, TREE, [(b'K%02d' % i, float(i)) for i in range(24)]),
    )]
    + [('userToMultiSigSigners', (['%02x' % i * 20 for i in range(40, 0, -3)], 3))]
    + [('validatorL1Votes', v) for v in (
        [],
        [(None, (0, b'1.5'), 1700000000000, 0)],
        [([A], (1, B, 1), 5, 1), ([C, B], (1, A, 0), 0, 0)],
        [([A, B], (2, b'HYPE', C), 6, 0), ([], (3, ESC, 0), 7, 1), (None, (4, b'xyz:BTC', 1), 8, 0)],
        [([C], (6, 150, A, B, C, A), 2 ** 64 - 1, 1), ([], (0, b''), 1, 1)],
        [(['%02x' % i * 20 for i in range(1, 15)], (6, 2 ** 64 - 1, C, C, B, B), 1710500000000, 1)],
    )]
    + [('fileSnapshot', [])]
    + [('userRole', v) for v in ((0, None), (1, None), (2, A), (3, None), (4, C))]
    + [('userDexAbstraction', [v]) for v in (0, 1, 2)]
    + [('userAbstraction', [v]) for v in (0, 1, 2, 3, 4)]
    + [('approvedBuilders', v) for v in ([], [A], [C, A, B])]
    + [('maxMarketOrderNtls', v) for v in (
        [], [(25, 3e7), (20, 5e6), (10, 2e6), (1, 5e5)],
        [(255, -0.0), (0, 1.23456789016), (7, float('nan')), (50, 2.0 ** 70)])]
    + [('perpsAtOpenInterestCap', v) for v in (
        [], [b'HYPE'], [b'BTC', b'ETH', ESC, b'xyz:BTC'], [b'C%02d' % i for i in range(13)],
        [b'K%02d' % i for i in range(24)])]
    + [('perpCategories', v) for v in (
        (TREE, []), (RING(0, 0), []), (TREE, [(b'BTC', b'crypto')]),
        (TREE, [(b'AAPL', b''), (b'ETH', ESC), (b'xyz:GOLD', b'commodities')]),
        (TREE, [(b'C%02d' % i, b'cat%d' % (i % 3)) for i in range(13)]),
        (RING(3, 2), [(b'zz', b'b'), (b'AA', b'a'), (b'mm', b'')]))]
    + [('borrowLendReserveState', v) for v in (
        None, (None, None, None, None, 0.0, 0.0, 0.0, 0.0),
        (0.5, 1.23456789016, 1e21, -0.0, 0.05, 0.0123456789, 2.0 ** 70, 0.8),
        (None, float('nan'), None, float('inf'), -6e-11, 5e-11, 999.99999999999, 1.0))]
    + [(kind, v) for kind in ('perpAnnotation', 'tokenAnnotation') for v in (
        None, (b'', b'', [], None), (b'Layer 1', b'desc', [], b''),
        (ESC, b'Bitcoin "digital gold"', [b'k1', ESC], b'BTC'),
        (b'x', b'y', [b'kw%02d' % i for i in range(12)], None))]
    + [('outcomeTemplates', rows) for rows in (
        [],
        [(b'1', (1,), b'Price Above', b'Binary price threshold', RING(0, 0), [])],
        [(b'price', (0, b'Yes', b'No'), b'Price Above', b'Binary price threshold',
          RING(1, 0), [(b'price', 6)])],
        [(b'child', (2, ESC), b'', ESC, TREE, [])],
        [(ESC, (0, ESC, b''), b'Market', b'', RING(8, 6),
          [(b'z', 0), (b'a', 1), (ESC, 2), (b'b', 3), (b'coin', 4), (b'n', 5), (b'px', 6)])],
        [(b'parent', (1,), b'Question', b'Choose', TREE, [(b'day', 1), (b'when', 0)]),
         (b'child', (2, b'parent'), b'First', b'One', RING(3, 2), [(b'title', 3), (b'coin', 4)]),
         (b'single', (0, b'Up', b'Down'), b'Second', b'Two', TREE,
          [(b'k%02d' % i, i % 7) for i in range(13)])],
    )]
    + [('spotDeployState', state) for state in (
        ([], None), ([], GAS), ([DEPLOY_EMPTY], GAS), ([DEPLOY_FULL], None),
        ([DEPLOY_WIDE], GAS), ([DEPLOY_FULL, DEPLOY_EMPTY], (1, 2, 3.0, None, 4.0)),
    )]
    + [('aqav2InterestHistory', history) for history in (
        None, (RING(0, 0), []), (TREE, []),
        (RING(1, 0), [((2024, 3, 9), 5000000.0, 0.045, 616.43, 1)]),
        (RING(5, 3), INTEREST_DAYS), (TREE, INTEREST_DAYS),
        (TREE, [((2024, 2, i), float(i), 0.25, i / 4, i % 2) for i in range(17, 30)]),
        (RING(2, 0), [((9999, 12, 31), 1.0, 0.5, 0.25, 1), ((1, 1, 1), 2.0, 0.25, 0.5, 0)]),
    )]
    + [('gossipPriorityAuctionStatus', status) for status in (
        None,
        ([], []),
        ([None], []),
        ([(10, 20, 30, 40), None], [GAS]),
        ([(127, 0, 0, 1)], []),
        ([None, None, (0, 0, 0, 0), (1, 9, 10, 99), (100, 127, 192, 255),
          (255, 255, 255, 255), (9, 10, 100, 0)], []),
        ([], [(1, 2, 3.0, None, 4.0)]),
        ([(192, 168, 0, 1), None, (10, 0, 99, 255)],
         [(0, 0, 0.0, None, None),
          (2 ** 64 - 1, 1, -0.0, 2.0 ** 70, 1.23456789016),
          (42, 3600, float('nan'), float('inf'), float('-inf'))]),
    )]
    + [('settledOutcome', item) for item in (
        None,
        ((10, b'ETH>5k', b'ETH above 5000', (b'YES', b'NO'), b'USDC', b'hl', 0.5),
         1.0, b'settled yes', (0, 7, b'Q7', b'Q7 desc')),
        ((11, b'Standalone', b'No question', (b'Up', b'Down'), b'USDC', None, 0.0),
         -0.0, b'standalone', None),
        ((2 ** 32 + 9, b'Wide', b'Wide id', (b'A', b'B'), b'USDC', b'', -0.0),
         0.5, b'settled q', (1, 2 ** 64 - 1, b'Qmax', b'max id')),
        ((0, ESC, b'', (ESC, b''), ESC, ESC, 1e-12),
         0.0, ESC, (0, 0, ESC, b'')),
        ((2 ** 64 - 1, b'High', b'f64 precision', (b'L', b'R'), b'USDH', None, 1.23456789016),
         2.0 ** 70, b'', (1, 0, b'', ESC)),
        ((1, b'Special', b'nan/inf', (b'Yes', b'No'), b'USDC', b'v', float('nan')),
         float('inf'), b'inf', None),
        ((2, b'NegInf', b'rounding', (b'0', b'1'), b'USDC', None, -6e-11),
         float('-inf'), b'-inf', (0, 2 ** 32 + 1, b'Q', b'd')),
    )]
    + [('settledQuestion', item) for item in (
        None,
        (0, b'', b'', 0, []),
        (7, b'Q7', b'Q7 desc', 10, [10]),
        (2 ** 64 - 1, b'Qmax', b'wide', 2 ** 32 + 5, [2, 2 ** 32 + 5, 2 ** 64 - 1]),
        (42, ESC, ESC, 99, [0, 1, 2, 3, 4, 5, 100, 1000, 2 ** 32, 2 ** 48, 2 ** 64 - 1]),
        (100, b'Tree14', b'height-1 two leaves', 1, list(range(1, 15))),
        (200, b'Tree24', b'height-1 three leaves', 2 ** 64 - 1,
         [i * 1000000007 for i in range(24)]),
    )]
    + [('borrowLendUserState', item) for item in (
        (RING(0, 0), [], 4, None),
        (TREE, [], 3, 4.99),
        (RING(1, 0), [(0, (100.0, 101.2), (500.0, 505.5))], 3, 4.99),
        (TREE, [(0, None, (500.0, 505.5)), (1, (25.5, 26.0), None), (2, None, None)], 2, 1.25),
        (RING(4, 3), [
            (2 ** 64 - 1, (1.23456789016, -0.0), None),
            (7, None, (2.0 ** 70, 1e21)),
            (2 ** 32 + 9, (-6e-11, 5e-11), (0.0, 999.99999999999)),
        ], 1, -0.0),
        (TREE, [(10, (float('nan'), float('inf')), (float('-inf'), 1.0 / 2048.0))], 0, float('inf')),
        (TREE, [
            (i * 100,
             (float(i), float(i) + 0.5) if i % 2 == 0 else None,
             (float(i) * 10.0, float(i) * 10.25) if i % 3 != 0 else None)
            for i in range(1, 15)
        ], 3, float('nan')),
        (TREE, [
            (i * 1000000007,
             (float(i), float(i) * 1.1) if i % 3 == 0 else None,
             None if i % 4 == 0 else (float(i) * 2.0, float(i) * 2.5))
            for i in range(24)
        ], 4, 2.0 ** 70),
    )]
    + [('allBorrowLendReserveStates', item) for item in (
        (RING(0, 0), []),
        (TREE, []),
        (TREE, [(0, RES_FIXTURE)]),
        (TREE, [(0, None), (2 ** 32 + 7, RES_ZERO), (2 ** 64 - 1, None)]),
        (RING(4, 3), [(2 ** 64 - 1, RES_EDGE), (2, None), (2 ** 32 + 5, RES_SPECIAL)]),
        (TREE, [
            (i * 10,
             None if i % 3 == 0 else (0.1 * i, float(i), float(i) * 100.0, float(i) * 10.0,
                                      0.05, 0.02, float(i) * 50.0, 0.75))
            for i in range(1, 15)
        ]),
        (TREE, [
            (i * 1000000007,
             None if i % 4 == 0 else (None, float(i), None, -0.0, 0.0, 0.0, float(i), 0.5))
            for i in range(24)
        ]),
    )]
    + [('openOrders', item) for item in (
        [],
        [(b'BTC', 0, 90000.0, 0.25, 99, 1700000000000, 0.5, 0, None)],
        [(b'ETH', 1, 3500.5, 1.25, 2 ** 64 - 1, 2 ** 64 - 1, 2.0, 1, None)],
        [(b'SOL', 1, 150.0, 10.0, 7, 1700000000001, 10.0, 0, CLOID_SEQ)],
        [(ORDER_ESCAPED, 1, 42.25, 3.5, 1234567890123, 1700000000002, 5.0, 1, CLOID_HEX)],
        [
            (b'BTC', 0, -0.0, 1.23456789016, 1, 2, 2.0 ** 70, 0, None),
            (b'HYPE', 1, 1e21, -6e-11, 2 ** 32 + 9, 3, 5e-11, 1, CLOID_SEQ),
            (b'PURR', 0, float('nan'), float('inf'), 4, 5, float('-inf'), 1, None),
        ],
        [
            (b'', 0, 0.0, 1.0 / 2048.0, 0, 0, 999.99999999999, 1, CLOID_ZERO),
            (b'USDC', 1, 1.0, 100.0, 2, 3, 100.0, 0, None),
        ],
    )]
    + [('frontendOpenOrders', item) for item in (
        [],
        [(b'BTC', 0, 90000.0, 0.25, 99, 1700000000000, b'N/A', 0, 0.0, [], 0, 0, b'Limit', 0.5, 2, None)],
        [(b'ETH', 1, 84500.0, 1.5, 101, 1700000000100, b'Price below 85000', 1, 85000.0, [],
          1, 1, b'Stop Market', 2.0, 5, CLOID_HEX)],
        [
            (b'A', 0, 1.0, 2.0, 10, 1000, b'N/A', 0, 0.0, [], 0, 0, b'Limit', 2.0, 0, None),
            (b'B', 1, 2.0, 3.0, 11, 1001, b'N/A', 0, 0.0, [], 0, 1, b'Limit', 3.0, 1, CLOID_SEQ),
            (b'C', 0, 3.0, 4.0, 12, 1002, b'N/A', 0, 0.0, [], 0, 0, b'Limit', 4.0, 2, None),
            (b'D', 1, 4.0, 5.0, 13, 1003, b'N/A', 0, 0.0, [], 1, 0, b'Market', 5.0, 3, CLOID_ZERO),
            (b'E', 0, 5.0, 6.0, 14, 1004, b'N/A', 0, 0.0, [], 0, 1, b'Market', 6.0, 4, None),
        ],
        [
            (ORDER_ESCAPED, 1, 10.5, 2.0, 2 ** 64 - 1, 2 ** 64 - 1, ORDER_ESCAPED, 1, 11.0, [],
             1, 1, ORDER_ESCAPED, 4.0, 5, CLOID_ZERO),
            (b'', 0, 0.0, 0.0, 0, 0, b'', 0, 0.0, [], 0, 0, b'', 0.0, 2, None),
        ],
        [
            (b'EDGE1', 0, -0.0, 1.23456789016, 20, 2000, b'N/A', 0, 2.0 ** 70, [],
             0, 0, b'Limit', 1e21, 0, CLOID_SEQ),
            (b'EDGE2', 1, -6e-11, 5e-11, 21, 2001, b'N/A', 1, float('nan'), [],
             1, 1, b'Take Profit Limit', float('inf'), 5, None),
            (b'EDGE3', 0, float('-inf'), 1.0 / 2048.0, 22, 2002, b'N/A', 0, 999.99999999999, [],
             0, 0, b'Limit', -0.0, 4, CLOID_HEX),
        ],
        [(b'BTC', 0, 90000.0, 1.0, 500, 1700000000500, b'N/A', 0, 0.0, [
            (b'BTC', 1, 95000.0, 1.0, 501, 1700000000501, b'Price above 95000', 1, 95000.0, [],
             0, 1, b'Take Profit Market', 1.0, 5, CLOID_SEQ),
            (b'BTC', 1, 85000.0, 1.0, 502, 1700000000502, b'Price below 85000', 1, 85000.0, [],
             0, 1, b'Stop Market', 1.0, 1, None),
        ], 0, 0, b'Limit', 1.0, 2, CLOID_HEX)],
        [(b'ETH', 1, 3000.0, 2.0, 600, 1700000000600, b'N/A', 0, 0.0, [
            (b'ETH', 0, 2800.0, 2.0, 601, 1700000000601, b'Price below 2800', 1, 2800.0, [
                (b'ETH', 1, 2900.0, 2.0, 602, 1700000000602, b'Price above 2900', 1, 2900.0, [],
                 1, 1, b'Take Profit Limit', 2.0, 3, CLOID_ZERO),
            ], 0, 1, b'Stop Limit', 2.0, 2, None),
        ], 0, 0, b'Limit', 2.0, 0, None)],
    )]
    + [('exchangeStatus', item) for item in (
        (None, 1700000000000),
        ([], 0),
        ([b'maintenance'], 1700000000123),
        ([b'halted', b'reduceOnly', b''], 2 ** 64 - 1),
        ([ORDER_ESCAPED, b'ok'], 42),
    )]
    + [('perpDexs', item) for item in (
        [],
        [None],
        [
            None,
            (b'xyz', b'XYZ Exchange', A, None, None, EMPTY_MAP, EMPTY_MAP, EMPTY_MAP, EMPTY_MAP, EMPTY_MAP),
        ],
        [
            (
                b'abc', b'ABC Perps', A, B, ADDR_ZERO,
                (RING(4, 3), [(b'abc:BTC', -0.0), (b'abc:ETH', 1.23456789016), (b'abc:SOL', 2.0 ** 70)]),
                (RING(4, 2), [(0, [B, A]), (8, [C])]),
                (RING(3, 1), [(b'abc:BTC', 1.5), (b'abc:ETH', float('nan'))]),
                (RING(3, 2), [(b'abc:BTC', float('inf')), (b'abc:SOL', float('-inf'))]),
                (RING(2, 1), [(b'abc:BTC', 0.00048828125)]),
            ),
            None,
        ],
        [
            (
                b'star', b'Star SubDeployers', B, C, A,
                EMPTY_MAP,
                (TREE, [
                    (0, []),
                    (1, [ADDR_ZERO]),
                    (2, [B, A]),
                    (3, [A, C]),
                    (4, [B]),
                    (5, [ADDR_ZERO, B, A, C]),
                    (6, [C]),
                    (7, [A]),
                ]),
                EMPTY_MAP, EMPTY_MAP, EMPTY_MAP,
            ),
        ],
        [
            (
                b'full', b'All Plain SubDeployers', C, None, B,
                EMPTY_MAP,
                (TREE, [
                    (8, ADDRS_12),
                    (9, [B]),
                    (10, []),
                    (11, [A]),
                    (12, [C]),
                    (13, [ADDR_ZERO, B]),
                    (14, [A, C]),
                    (15, [B]),
                    (16, [A]),
                    (17, [C]),
                    (18, [ADDR_ZERO]),
                    (19, [B, C]),
                    (20, [A]),
                    (21, [B]),
                    (22, [ADDR_ZERO, A, C]),
                ]),
                EMPTY_MAP, EMPTY_MAP, EMPTY_MAP,
            ),
        ],
        [
            (
                b'trees', b'Tree Maps Dex', A, A, C,
                (TREE, [(('c%02d' % i).encode(), float(i) + 0.25) for i in range(12)]),
                (TREE, [(0, [A]), (22, [B, C])]),
                (TREE, [(b'a', 1.0), (b'b', 2.5)]),
                (TREE, [(b'a', -6e-11), (b'b', 5e-11)]),
                (TREE, [(b'a', 999.99999999999), (b'b', 1e21)]),
            ),
        ],
        [
            (
                ORDER_ESCAPED, ORDER_ESCAPED, ADDR_ZERO, B, None,
                (RING(2, 0), [(b'', 0.0), (ORDER_ESCAPED, 1.0)]),
                EMPTY_MAP,
                (RING(1, 0), [(ORDER_ESCAPED, 0.5)]),
                (RING(1, 0), [(ORDER_ESCAPED, 0.01)]),
                (RING(1, 0), [(ORDER_ESCAPED, 0.02)]),
            ),
        ],
        [
            None,
            (b'd1', b'Dex One', A, B, None,
             (RING(1, 0), [(b'd1:X', 10.0)]), (RING(1, 0), [(9, [A])]),
             EMPTY_MAP, EMPTY_MAP, EMPTY_MAP),
            None,
            (b'd2', b'Dex Two', C, None, A,
             EMPTY_MAP, (RING(1, 0), [(7, [C])]),
             EMPTY_MAP, EMPTY_MAP, (RING(1, 0), [(b'd2:Y', 0.1)])),
        ],
    )]
    + [('outcomeMeta', x) for x in (
        ([], [], [], 0.0),
        (
            [(10, b'ETH>5k', b'ETH above 5000', (b'Yes', b'No'), b'USDC', b'hl', 0.5)],
            [(7, b'Q7', b'Q7 desc', 10, [10], [10])],
            [(A, b'hl', 0, (RING(1, 0), [(3, [B])]))],
            1.0,
        ),
        (
            [
                (1, b'NegZeroFee', b'desc', (b'Up', b'Down'), b'USDC', None, -0.0),
                ((1 << 32) + 10, b'WideId', b'zero fee omitted', (b'A', b'B'), b'USDE', b'', 0.0),
            ],
            [(100, b'Q100', b'', 1, [1, (1 << 32) + 10], [])],
            [(C, b'v1', 1, (RING(4, 2), [(4, [B, A]), (1, [ADDR_ZERO])]))],
            -0.0,
        ),
        (
            [],
            [(
                (1 << 32) + 7, b'TreeQuestion', b'12-entry BTreeSets', (1 << 64) - 1,
                [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, (1 << 64) - 1],
                [10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, (1 << 32) + 99],
            )],
            [(
                A, b'all-variants', 0,
                (TREE, [
                    (0, ADDRS_12),
                    (1, []),
                    (2, [ADDR_ZERO, B]),
                    (3, [A, C]),
                    (4, [B, A, C]),
                ]),
            )],
            0.0,
        ),
        (
            [(42, ORDER_ESCAPED, ORDER_ESCAPED, (ORDER_ESCAPED, b''), ORDER_ESCAPED, ORDER_ESCAPED, 1.23456789016)],
            [(43, ORDER_ESCAPED, ORDER_ESCAPED, 42, [42], [])],
            [(ADDR_ZERO, ORDER_ESCAPED, 1, (RING(1, 0), [(0, [ADDR_ZERO])]))],
            1e-12,
        ),
        (
            [
                (5, b'NanFee', b'n', (b'Y', b'N'), b'USDC', None, float('nan')),
                (6, b'InfFee', b'i', (b'Y', b'N'), b'USDC', b'v', float('inf')),
            ],
            [
                (1, b'Empty1', b'', 5, [], []),
                (2, b'Empty2', b'', 6, [5, 6], [6]),
            ],
            [
                (B, b'd-off', 0, (TREE, [])),
                (C, b'd-on', 1, EMPTY_MAP),
            ],
            float('-inf'),
        ),
    )]
    + [('userStarState', x) for x in (
        (RING(0, 0), []),
        (RING(2, 0), [(b'', (1, 0)), (b'xyz', None)]),
        (RING(5, 3), [(b'a', (0, 0)), (b'b', (0, 1)), (b'c', (1, 0)), (b'd', (1, 1)), (b'e', None)]),
        (TREE, [
            (('d%02d' % i).encode(), None if i % 3 == 0 else (i & 1, (i >> 1) & 1))
            for i in range(12)
        ]),
        (TREE, [(b'', None), (ORDER_ESCAPED, (1, 1))]),
    )]
    + [('leadingVaults', x) for x in (
        [],
        [(A, b'Main Vault'), (ADDR_ZERO, b'Zero Vault'), (C, b'')],
        [(B, ORDER_ESCAPED)],
    )]
    + [('extraAgents', x) for x in (
        [],
        [(b'bot', A, 1700000000000), (b'', ADDR_ZERO, None)],
        [(b'epoch', B, 0), (b'max', C, (1 << 64) - 1)],
        [(ORDER_ESCAPED, B, 42), (b'none-agent', A, None)],
    )]
    + [('meta', x) for x in (
        ([], EMPTY_MAP, 0),
        ([], (TREE, []), (1 << 64) - 1),
        (
            [
                (5, b'BTC', 50, 7, 0, 0, 0, 1, None, None),
                (0, b'ALT', 255, (1 << 32) - 1, 0, 0, 0, 1, None, None),
            ],
            (RING(3, 2), [
                ((1 << 32) - 1, b'max table', [(0.0, 255), (100000.5, 10)]),
                (7, b'tiered 50x', [(0.0, 50)]),
            ]),
            0,
        ),
        (
            [
                (4, b'ETH', 40, 1, 1, 0, 1, 0, (2025, 3, 15, 12, 34, 56, 0), 0.5),
                (2, b'SOL', 20, 2, 0, 1, 2, 2, (2024, 2, 29, 0, 0, 0, 123_000_000), -0.0),
                (3, b'DOGE', 10, 3, 1, 1, 0, 1, (2026, 12, 31, 23, 59, 59, 1_500_000_000), 1.23456789016),
            ],
            (TREE, [(1, b'', []), (2, b'two', [(0.0, 20), (5e-11, 5)])]),
            150,
        ),
        (
            [
                (1, ESC, 5, 0, 0, 0, 1, 2, (0, 1, 1, 0, 0, 0, 456_000), float('nan')),
                (2, b'NEG_YR', 10, 1, 0, 0, 2, 0, (-1, 12, 31, 23, 59, 59, 789), float('inf')),
                (3, b'HI_YR', 15, 2, 0, 0, 0, 1, (10000, 6, 15, 8, 9, 10, 1_000_000_000), float('-inf')),
            ],
            (RING(2, 1), [(0, ESC, [(1.0 / 2048.0, 1)])]),
            (1 << 32) + 7,
        ),
        (
            [(4, b'TREE_ASSET', 25, 13, 0, 0, 1, 0, None, 0.25)],
            (TREE, [(i, b'mt%02d' % i, [(0.0, i * 2), (float(i) * 1000.0, i)]) for i in range(1, 14)]),
            0,
        ),
        (
            [(0, b'', 0, 0, 1, 0, 0, 1, (1970, 1, 1, 0, 0, 0, 0), 0.0)],
            (TREE, [(0, b'', []), (42, b'mid', [(0.0, 42)]), ((1 << 32) - 1, b'top', [])]),
            (1 << 32) + 9,
        ),
    )]
    + [('allPerpMetas', x) for x in (
        [],
        [([(5, b'BTC', 50, 7, 0, 0, 0, 1, None, None)], (RING(1, 0), [(7, b't7', [(0.0, 50)])]), 0)],
        [
            ([(5, b'BTC', 50, 1, 0, 0, 0, 1, None, None)], EMPTY_MAP, 0),
            (
                [(3, b'xyz:NVDA', 10, 2, 1, 0, 2, 0, (2025, 6, 1, 14, 30, 0, 250_000_000), 0.75)],
                (RING(3, 2), [(2, b'iso', [(0.0, 10)]), (99, ESC, [(100.0, 5)])]),
                (1 << 32) + 5,
            ),
            (
                [],
                (TREE, [(1, b'one', [(0.0, 25)]), (10, b'ten', [])]),
                (1 << 64) - 1,
            ),
        ],
    )]
    + [('spotMeta', x) for x in (
        ([], []),
        (
            [((1, 0), b'PURR/USDC', 0, 1), ((2, 0), b'@1', 1, 0)],
            [
                (b'USDC', 8, 8, 0, CLOID_ZERO, 1, None, None, 0.0, None, None),
                (b'PURR', 0, 5, 1, CLOID_SEQ, 1, None, b'Purr', 0.5, None, None),
            ],
        ),
        (
            [((10, 0), b'@10', 10, 0)],
            [
                (b'T1', 2, 6, 10, CLOID_HEX, 1, (A, 12), b'Token One', 0.25, b'',
                 (None, (2025, 1, 2, 3, 4, 5, 0))),
                (b'T2', 4, 8, 11, CLOID_SEQ, 0, (B, -6), None, 1.0, b'team',
                 (B, (2024, 2, 29, 23, 59, 59, 1_000_000_000))),
                (b'MIN', 0, 0, 12, CLOID_ZERO, 0, (ADDR_ZERO, -128), b'', 0.0, None, None),
                (b'MAX', 255, 255, 13, CLOID_HEX, 1, (C, 127), b'Max', 0.125, b'lbl',
                 (C, (2026, 7, 8, 9, 10, 11, 500_000_000))),
            ],
        ),
        (
            [],
            [
                (b'US', 1, 6, 1, CLOID_SEQ, 1, None, None, 0.0, None, (A, (2025, 5, 6, 7, 8, 9, 123_456_000))),
                (b'NS', 2, 6, 2, CLOID_HEX, 0, None, None, 0.0, None, (None, (2025, 5, 6, 7, 8, 9, 1))),
                (b'NEG', 3, 6, 3, CLOID_ZERO, 1, None, None, 0.0, None, (ADDR_ZERO, (-1, 1, 1, 0, 0, 0, 0))),
                (b'HI', 4, 6, 4, CLOID_SEQ, 1, None, None, 0.0, None, (B, (10000, 12, 31, 23, 59, 59, 1_000_000_001))),
            ],
        ),
        (
            [(((1 << 64) - 1, (1 << 32) + 7), ESC, (1 << 64) - 1, 1)],
            [
                (ESC, 0, 18, (1 << 64) - 1, CLOID_HEX, 0, (B, 0), ESC, 0.0, ESC, None),
            ],
        ),
        (
            [],
            [
                (b'F1', 1, 8, 0, CLOID_ZERO, 1, None, None, -0.0, None, None),
                (b'F2', 2, 8, 1, CLOID_SEQ, 0, None, None, 1.23456789016, None, None),
                (b'F3', 3, 8, 2, CLOID_HEX, 1, None, None, 2.0 ** 70, None, None),
                (b'F4', 4, 8, 3, CLOID_ZERO, 0, None, None, float('nan'), None, None),
                (b'F5', 5, 8, 4, CLOID_SEQ, 1, None, None, float('inf'), None, None),
                (b'F6', 6, 8, 5, CLOID_HEX, 0, None, None, float('-inf'), None, None),
            ],
        ),
    )]
    + [('perpConciseAnnotations', x) for x in (
        (RING(0, 0), []),
        (TREE, []),
        (TREE, [(b'BTC', (b'crypto', None, []))]),
        (RING(5, 3), [
            (b'zz', (b'meme', None, [])),
            (b'AA', (b'l1', b'', [])),
            (b'BTC', (b'crypto', b'Bitcoin', [b'btc', b'l1'])),
            (b'ETH', (b'crypto', None, [b'eth'])),
        ]),
        (TREE, [(ESC, (ESC, ESC, [b'k1', ESC])), (b'z', (b'', b'', [b'']))]),
        (TREE, [
            (b'C%02d' % i, (
                b'cat%d' % (i % 3),
                None if i % 2 == 0 else b'Name %d' % i,
                [] if i % 3 == 0 else [b'kw%d' % i, b'tag%d' % (i % 4)],
            ))
            for i in range(13)
        ]),
    )]
    + [('tokenConciseAnnotations', x) for x in (
        (RING(0, 0), []),
        (TREE, []),
        (TREE, [
            (0, (b'Stablecoin', b'USDC', [b'usd', b'stable'])),
            (1, (b'', None, [])),
            (2, (b'x', b'', [])),
            (3, (b'AI', None, [b'k1'])),
        ]),
        (RING(4, 3), [
            ((1 << 64) - 1, (b'max', b'Max Token', [b'u64'])),
            (0, (b'zero', None, [])),
            ((1 << 32) + 7, (b'wide', b'', [b'w1', b'w2'])),
        ]),
        (TREE, [((1 << 32) + 99, (ESC, ESC, [ESC, b'ok']))]),
        (TREE, [
            (i * 1000000007 if i < 13 else (1 << 64) - 1, (
                b'cat%d' % (i % 4),
                None if i % 2 == 0 else b'Tok %d' % i,
                [] if i % 3 == 0 else [b't%d' % i],
            ))
            for i in range(14)
        ]),
    )]
    + [('clearinghouseState', x) for x in (
        CH_EMPTY,
        CH_POPULATED,
        # Flat positions (szi == 0.0 and -0.0) are written verbatim by #115 0x2ec8ab0.
        ((100.0, 50.0, 50.0, 10.0), (100.0, 50.0, 50.0, 10.0), 5.0, 90.0, [
            (b'SOL', 0.0, (0, 5), 150.0, 0.0, 0.0, 0.0, None, 0.0, 20, (0.0, 0.0, 0.0)),
            (b'HYPE', -0.0, (1, 3, -10.0), None, 0.0, 0.0, 0.0, 1.0, 0.0, 10, (-0.0, 0.0, 0.0)),
            POS_CROSS,
        ], 1710000000500),
        ((0.0, 0.0, 0.0, 0.0), (0.0, 0.0, 0.0, 0.0), 0.0, 0.0, [
            (ESC, 0.5, (0, (1 << 32) - 1), 100.0, 50.0, 1.0, 0.02, 50.0, 5.0, 255, (1.0, 2.0, 3.0)),
            (b'', -0.5, (1, 0, 0.0), None, 50.0, -1.0, -0.02, None, 5.0, 0, (-1.0, -2.0, -3.0)),
        ], (1 << 64) - 1),
        ((-0.0, 1.23456789016, -6e-11, 5e-11), (2.0 ** 70, 1e21, 999.99999999999, 1.0 / 2048.0),
         float('inf'), float('-inf'), [
            (b'EDGE', float('nan'), (1, 2, float('inf')), float('-inf'), 2.0 ** 70, float('nan'),
             1.23456789016, -0.0, -6e-11, 1, (float('nan'), float('inf'), float('-inf'))),
        ], 42),
    )]
    + [('spotClearinghouseState', x) for x in (
        SPOT_EMPTY,
        (1, [
            (b'USDC', None, 100.0, 10.0, 0.0, None, None, None, None),
            (b'PURR', 0, 250.5, 0.0, 50.25, 1.5, None, None, None),
            (b'HYPE', (1 << 64) - 1, 1000.0, 25.0, 5000.0, None, 0.75, 12.5, 987.5),
            (b'ALL', 7, 1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0),
        ], [], 0.625, None, None, None),
        (0, [(ESC, 1, 1.0, 0.5, 0.25, None, None, None, None)], [
            (b'USDC', 0, 500.0),
            (ESC, (1 << 64) - 1, 12.345),
        ], None, (RING(0, 0), []), (TREE, []), None),
        (1, [(b'USDC', 0, 1000.0, 0.0, 0.0, None, None, None, None)], [], 0.5,
         (RING(4, 3), [((1 << 64) - 1, 0.9), (2, 0.1), ((1 << 32) + 5, 0.5)]),
         (RING(3, 2), [(99, 0.8), (1, 0.2)]),
         (RING(2, 1), [(500, 123.45), (0, 678.9)])),
        (1, [], [], 0.33,
         (TREE, [(i * 1000000007 if i < 12 else (1 << 64) - 1, float(i) * 0.05) for i in range(13)]),
         (TREE, [(i * 10, float(i) * 0.1) for i in range(12)]),
         (TREE, [(i, float(i) * 100.25) for i in range(13)])),
        (1, [
            (b'F', 0, -0.0, 1.23456789016, 2.0 ** 70, float('nan'), float('inf'), float('-inf'), -6e-11),
        ], [(b'E', 1, float('nan')), (b'E2', 2, 2.0 ** 70)], float('inf'),
         (TREE, [(0, -0.0), (1, float('nan')), (2, float('-inf'))]),
         None,
         (TREE, [(0, 2.0 ** 70), (1, 5e-11)])),
    )]
    + [('activeAssetData', x) for x in (
        (A, b'BTC', (0, 1), (0.0, 0.0), (0.0, 0.0), 0.0),
        (B, b'ETH', (1, 20, -1250.5), (12.5, 8.25), (5000.0, 4200.75), 3456.78),
        (ADDR_ZERO, ESC, (0, (1 << 32) - 1), (100.0, 200.0), (1.0, 2.0), 99999.99),
        (C, b'', (1, 0, -0.0), (0.0, 1.0 / 2048.0), (999.99999999999, -6e-11), 5e-11),
        (A, b'EDGE', (1, 50, 2.0 ** 70), (1.23456789016, float('nan')),
         (float('inf'), float('-inf')), -0.0),
    )]
    + [('vaultSummaries', x) for x in (
        [],
        [(b'HLP', B, ADDR_ZERO, -0.0, 1, (0,), (1 << 64) - 1)],
        [
            (b'Child Vault', A, B, 1234.5, 0, (1,), 1700000000123),
            (b'Empty Parent', B, C, 0.0, 1, (2, []), 0),
            (b'Parent 4', C, A, 999999.75, 0, (2, [ADDR_ZERO, B, A, C]), 42),
        ],
        [(ESC, A, B, 42.5, 0, (2, ADDRS_12), 1710000000000)],
        [
            (b'F1', A, B, 1.23456789016, 0, (0,), 1),
            (b'F2', B, C, 2.0 ** 70, 1, (1,), 2),
            (b'F3', C, A, float('nan'), 0, (0,), 3),
            (b'F4', ADDR_ZERO, C, float('inf'), 1, (0,), 4),
            (b'F5', A, ADDR_ZERO, float('-inf'), 0, (0,), 5),
        ],
    )]
    + [('subAccounts', x) for x in (
        None,
        [],
        [(b'fresh', A, B, CH_EMPTY, SPOT_EMPTY)],
        [
            (b'alpha', A, C, CH_POPULATED, SPOT_POPULATED),
            (b'beta', B, C, CH_EMPTY, (0, [(b'USDC', 0, 50.0, 0.0, 0.0, None, None, None, None)],
                                       [], None, None, None, None)),
        ],
        [(ESC, ADDR_ZERO, C,
          ((-0.0, 2.0 ** 70, float('nan'), float('inf')),
           (float('-inf'), 1.23456789016, -6e-11, 5e-11), 0.0, 1.0, [], (1 << 64) - 1),
          (0, [(ESC, None, -0.0, 0.0, 2.0 ** 70, None, None, None, None)],
           [(ESC, 0, 1.0)], None, None, None, None))],
    )]
    + [('subAccounts2', x) for x in (
        None,
        [],
        [(b'nodex', A, B, (RING(0, 0), []), SPOT_EMPTY, 0)],
        [
            (b's0', A, C, (RING(4, 3), [(b'xyz', CH_POPULATED), (b'', CH_EMPTY), (b'abc', CH_EMPTY)]),
             SPOT_POPULATED, 0),
            (b's1', B, C, (TREE, []), SPOT_EMPTY, 1),
            (b's2', C, A, (RING(2, 1), [(b'dex2', CH_EMPTY)]), SPOT_EMPTY, 2),
            (b's3', ADDR_ZERO, B, (TREE, [(b'', CH_EMPTY)]), SPOT_EMPTY, 3),
            (b's4', A, ADDR_ZERO, (RING(0, 0), []), SPOT_EMPTY, 4),
        ],
        [(ESC, B, C, (TREE, [(b'', CH_EMPTY), (ESC, CH_POPULATED)]), SPOT_POPULATED, 2)],
        [(b'tree12', A, B,
          (TREE, [(b'd%02d' % i, CH_POPULATED if i in (0, 6, 11) else CH_EMPTY) for i in range(12)]),
          SPOT_EMPTY, 4)],
    )]
    + [('userFees', x) for x in (
        ([], [], [], [], FEES_SCHED, FEES_USER, None, None, (0.0, 0.0), None),
        ([((2000, 2, 29), 125000.5, 45000.25, 9876543.125),
          ((2024, 2, 29), 0.0, 100.0, 5000.0)],
         [(0.0, 0.00045, 0.00015, 0.0007, 0.0004), (5000000.0, 0.0004, 0.00012, 0.0006, 0.0003)],
         [(0.005, -0.00001), (0.015, -0.00002)],
         [(1.0, 0.05), (10.0, 0.1)],
         FEES_SCHED, (0.0004, 0.00012, 0.0006, 0.0003, 0.04, 250.5),
         None, 1750000000000, (10.0, 0.1), (0, A)),
        ([((2025, 6, 15), 10.5, 20.25, 100.0)],
         [], [], [(100.0, 0.2)],
         FEES_SCHED, FEES_USER,
         (0.0003, 0.0001, 0.0005, 0.0002, 1740000000000), (1 << 64) - 1, (100.0, 0.2), (1, B)),
        ([((-1, 12, 31), 1.0, 2.0, 3.0),
          ((1970, 1, 1), 0.0, 0.0, 0.0),
          ((10000, 1, 1), 4.0, 5.0, 6.0)],
         [], [], [],
         FEES_SCHED, FEES_USER,
         (0.0, 0.0, 0.0, 0.0, 0), 0, (0.0, 0.0), (2, C)),
        ([((2026, 1, 1), -0.0, 1.23456789016, 2.0 ** 70)],
         [(float('nan'), float('inf'), float('-inf'), -6e-11, 5e-11)],
         [(999.99999999999, 1.0 / 2048.0)],
         [(-0.0, 2.0 ** 70)],
         (-0.0, 1.23456789016, 2.0 ** 70, float('nan'), float('inf')),
         (float('-inf'), -6e-11, 5e-11, 999.99999999999, 1.0 / 2048.0, -0.0),
         (float('nan'), float('inf'), float('-inf'), -0.0, 123456),
         None, (float('nan'), float('-inf')), (0, ADDR_ZERO)),
    )]
    + [('webData2', x) for x in (
        WD2_EMPTY,
        (CH_POPULATED, [(A, b'HLP'), (B, ESC)], 1234.5, [FE_PARENT], C, 1750000000000, -12.25, META_ONE,
         [CTX_FULL, CTX_BARE], 1710000000123, 1, B,
         (RING(4, 3), [(9, TWAP_FULL), (2, TWAP_BELOW), ((1 << 64) - 1, TWAP_BARE)]),
         SPOT_POPULATED, [SPOT_CTX_FULL, SPOT_CTX_BARE], 1, [b'BTC', b'xyz:ETH']),
        wd2(spot=SPOT_HIDDEN, agent=A),
        wd2(spot=SPOT_BALANCES_ONLY, until=0),
        wd2(spot=SPOT_ESCROWS_ONLY, spot_ctxs=[SPOT_CTX_BARE]),
        wd2(twaps=(TREE, [(3, TWAP_BARE), (4, TWAP_FULL)]), opt_out=1),
        wd2(twaps=(TREE, [(i * 7, (TWAP_FULL, TWAP_BELOW, TWAP_BARE)[i % 3]) for i in range(13)]),
            capped=[b'C%02d' % i for i in range(13)], user=C),
        wd2(equity=float('nan'), ledger=float('-inf'), now=(1 << 64) - 1, until=(1 << 64) - 1,
            ctxs=[(float('nan'), float('inf'), float('-inf'), 2.0 ** 70, -0.0, -6e-11, 5e-11, 0.0,
                   (float('nan'), -0.0), 1.23456789016),
                  (1e21, 1.0 / 2048.0, 999.99999999999, 0.0, None, 0.0, 1.0, None, (0.0, 1.0), 0.0),
                  (0.0, 0.0, 0.0, 0.0, 1.0, 0.0, None, 2.0, None, 0.0)]),
    )]
    + [('webData3', x) for x in (
        ((None, None, 0.0, 0, 0, ADDR_ZERO, 0, None, 0), []),
        ((C, 1750000000000, -12.25, 1710000000123, 1, B, 1, 1, 3),
         [(1234.5, [b'BTC', b'ETH'], [(A, b'HLP'), (B, ESC)]), (0.0, [], []),
          (-0.0, [b'xyz:TSLA'], []), (1.23456789016, [], [(C, b'')])]),
        ((A, None, float('nan'), (1 << 64) - 1, 0, C, 0, 0, 1), [(float('inf'), [ESC], [])]),
        ((None, 0, 2.0 ** 70, 1, 1, A, 0, None, 2),
         [(5e-11, [b'C%02d' % i for i in range(13)], [])]),
        ((B, (1 << 64) - 1, -6e-11, 2, 0, B, 1, 1, 4), [(float('-inf'), [], [(A, b'v')])]),
        ((None, None, 1.0, 3, 0, A, 0, 0, 0), [(1.0, [], [])] * 2),
    )]
)


def encode_input(kind, args) -> str:
    """Compact, unambiguous text of a case: f64 as 16 hex digits, bytes as hex."""
    def one(v):
        if v is None:
            return '-'
        if isinstance(v, float):
            return 'f' + '%016x' % f64(v)
        if isinstance(v, int):
            return str(v)
        if isinstance(v, bytes):
            return 'h' + v.hex()
        if isinstance(v, str):
            return 'a' + v
        if isinstance(v, (list, tuple)):
            return '[' + ','.join(one(x) for x in v) + ']'
        raise Fail('encode %r' % (v,))
    return one(args)


def run_case(img, kind, args, patches=None):
    m, heap = machine(img, patches)
    b = Builder(m, heap)
    m.memory.put_bytes(REPLY, b'\0' * 0x130)
    index = fill(kind, args, b)
    if kind != 'userFees':
        m.memory.write(REPLY, 8, index + 2)  # discriminant: table index + 2 (0x2f00c42)
    payload_blocks = dict(heap.live)
    rax = m.run(SELECTOR, {X.RDI: OUT, X.RSI: REPLY})
    need(rax == OUT, 'selector returned %#x' % rax)
    if kind == 'aqav2InterestHistory' and args is not None and args[1]:
        need({0x2EB7720, 0x2EAC0B0, 0x2F018C0, 0x1628BC0, 0x2F14150} <= m.seen,
             'interest map, date formatter or supply writer not reached')
    if kind == 'gossipPriorityAuctionStatus':
        need(0x2F027B0 in m.seen, 'gossipPriorityAuctionStatus drop not reached')
        if args is not None:
            need({0x2EAC810, 0x2EBA7A0} <= m.seen,
                 'gossipPriorityAuctionStatus tuple writers not reached')
            if any(slot is not None for slot in args[0]):
                need({0x2EDE2C0, 0x2EDE5F0} <= m.seen, 'IPv4 formatter not reached')
            if args[1]:
                need(0x2F05CC0 in m.seen, 'DeployAuctionStatus writer not reached')
    if kind == 'settledOutcome':
        need(0x2F02240 in m.seen, 'settledOutcome drop not reached')
        if args is not None:
            need({0x2F16720, 0x2EBDAD0, 0x2F16D90, 0x2EBE140, 0x2F01C60,
                  0x2F16640, 0x2EC25A0, 0x2EBFD30, 0x2EDF980} <= m.seen,
                 'settledOutcome writer chain not reached')
            if args[0][5] is not None:
                need(0x2EBB1B0 in m.seen, 'settledOutcome venue writer not reached')
            if args[3] is not None:
                need({0x2EC9FE0, 0x2F16FA0, 0x2EC66B0, 0x2F162C0} <= m.seen,
                     'settledOutcome question ref writer not reached')
    if kind == 'settledQuestion':
        need(0x2F02350 in m.seen, 'settledQuestion drop not reached')
        if args is not None:
            need({0x2F16880, 0x2EBB830, 0x2EBC990, 0x2EC5F70, 0x2F0CFC0} <= m.seen,
                 'settledQuestion writer or BTreeSet drop not reached')
    if kind == 'borrowLendUserState':
        need({0x2F02B40, 0x2F0FD90, 0x2EBF8B0, 0x2EAE410, 0x2EBED90, 0x2EC4170} <= m.seen,
             'borrowLendUserState writer or drop not reached')
        shape, rows, health, _ = args
        if shape == TREE and rows:
            need(0x2F0E190 in m.seen, 'borrowLendUserState BTreeMap drop not reached')
        if rows:
            need({0x2F0F940, 0x2EBEF70, 0x2EE1EE0} <= m.seen,
                 'borrowLendUserState token row writer not reached')
            if any(br is not None or sp is not None for _, br, sp in rows):
                need({0x2F0FC70, 0x2EBFD30, 0x2EDF980} <= m.seen,
                     'borrowLendUserState amount writer not reached')
        if health < 4:
            need(0x2EDEEF0 in m.seen, 'borrowLendUserState health enum writer not reached')
    if kind == 'allBorrowLendReserveStates':
        need({0x2F02740, 0x2EB1F00} <= m.seen,
             'allBorrowLendReserveStates writer or drop not reached')
        shape, rows = args
        if shape == TREE and rows:
            need(0x2F0D460 in m.seen, 'allBorrowLendReserveStates BTreeMap drop not reached')
        if rows:
            need(0x2EE1EE0 in m.seen, 'allBorrowLendReserveStates u64 key writer not reached')
            if any(res is not None for _, res in rows):
                need(0x2F0FA60 in m.seen, 'allBorrowLendReserveStates reserve writer not reached')
    if kind == 'openOrders':
        need({0x2EAEEA0, 0x2F039B0} <= m.seen, 'openOrders vec writer or drop not reached')
        if args:
            need({0x2F143B0, 0x2EC25A0, 0x2EBE5C0, 0x2EDFCF0, 0x2EBFD30, 0x2EDF980,
                  0x2F160C0, 0x2EBB830, 0x2EBF720} <= m.seen,
                 'openOrders row writer chain not reached')
            if any(r[7] for r in args):
                need(0x2EBC090 in m.seen, 'openOrders reduceOnly writer not reached')
            if any(r[8] is not None for r in args):
                need({0x2F15F00, 0x2EC83C0, 0x2EDE1B0, 0x2EABB50} <= m.seen,
                     'openOrders cloid writer not reached')
    if kind == 'frontendOpenOrders':
        need({0x2EAD460, 0x2F02E20, 0x2EEA880} <= m.seen,
             'frontendOpenOrders vec writer or drop not reached')
        if args:
            need({0x2F15790, 0x2EE7A10, 0x2EC25A0, 0x2EBE5C0, 0x2EDFCF0, 0x2EBFD30,
                  0x2EDF980, 0x2F160C0, 0x2EBB830, 0x2EBF720, 0x2EBC990, 0x2EBC090,
                  0x2EBDC50, 0x2F15F40, 0x2EC7570, 0x2F15F00, 0x2EC83C0} <= m.seen,
                 'frontendOpenOrders row writer or elem drop chain not reached')

            def _walk_fe(rs):
                for r in rs:
                    yield r
                    yield from _walk_fe(r[9])

            all_fe = list(_walk_fe(args))
            if any(r[14] < 5 for r in all_fe):
                need(0x2EDF080 in m.seen, 'frontendOpenOrders tif enum writer not reached')
            if any(r[15] is not None for r in all_fe):
                need({0x2EDE1B0, 0x2EABB50} <= m.seen,
                     'frontendOpenOrders cloid hex encoder not reached')
    if kind == 'exchangeStatus':
        need({0x2F06DA0, 0x2F03140, 0x2EBFEB0, 0x2EBF720} <= m.seen,
             'exchangeStatus writer or drop not reached')
        if args[0] is not None:
            need(0x2ECA910 in m.seen, 'exchangeStatus Vec<String> writer not reached')
    if kind == 'perpDexs':
        need({0x2EB4E10, 0x2F02470} <= m.seen, 'perpDexs vec writer or drop not reached')
        if args:
            need(0x2EE93D0 in m.seen, 'perpDexs elem drop not reached')
        some_rows = [r for r in args if r is not None]
        if some_rows:
            need({0x2F151B0, 0x2EBC990, 0x2EC45D0, 0x2EBBC50, 0x2EBBE50, 0x2F16080,
                  0x2EBFAF0, 0x2EAFCB0, 0x2EDE1B0, 0x2EABB50} <= m.seen,
                 'perpDexs row writer chain not reached')
            if any(r[6][1] for r in some_rows):
                need({0x2EDF260, 0x2ECA450} <= m.seen, 'perpDexs subDeployers key/val writer not reached')
                if any(tag < 8 for r in some_rows for tag, _ in r[6][1]):
                    need(0x2ECAB30 in m.seen, 'perpDexs hip3Star variant writer not reached')
                if any(r[6][0] == TREE and r[6][1] for r in some_rows):
                    need({0x2F0CD20, 0x2F099C0, 0x2F0C9D0} <= m.seen,
                         'perpDexs subDeployers BTreeMap drop not reached')
                if any(r[6][0] != TREE and r[6][1] for r in some_rows):
                    need({0x2EE16E0, 0x2F0C9D0} <= m.seen,
                         'perpDexs subDeployers ring drop not reached')
            if any(r[k][0] == TREE and r[k][1] for r in some_rows for k in (5, 7, 8, 9)):
                need(0x2F0A890 in m.seen, 'perpDexs assetTo* BTreeMap drop not reached')
    if kind == 'outcomeMeta':
        need({0x2F16A00, 0x2EC5B60, 0x2EC3740, 0x2EC9150, 0x2EE4040, 0x2EEA9C0} <= m.seen,
             'outcomeMeta writer or Arc drop_slow not reached')
        outcomes, questions, deployers, _ = args
        if outcomes:
            need({0x2F16B80, 0x2EE7540, 0x2EBE140, 0x2F01C60, 0x2F16640, 0x2EC25A0} <= m.seen,
                 'outcomeMeta outcome row writer or drop not reached')
        if questions:
            need({0x2F164A0, 0x2F19950, 0x2EC5F70, 0x2F0CFC0} <= m.seen,
                 'outcomeMeta question row writer or BTreeSet drop not reached')
        if deployers:
            need({0x2F16170, 0x2EE8050, 0x2EC45D0, 0x2EC5180, 0x2EAD7E0} <= m.seen,
                 'outcomeMeta deployer row writer or drop not reached')
            if any(d[2] for d in deployers):
                need(0x2EBC090 in m.seen, 'outcomeMeta deactivated writer not reached')
            if any(d[3][1] for d in deployers):
                need({0x2EDED10, 0x2ECA450} <= m.seen,
                     'outcomeMeta subDeployers variant/addr-set writer not reached')
                if any(d[3][0] == TREE and d[3][1] for d in deployers):
                    need({0x2F0CD20, 0x2F099C0, 0x2F0C9D0} <= m.seen,
                         'outcomeMeta subDeployers BTreeMap drop not reached')
                if any(d[3][0] != TREE and d[3][1] for d in deployers):
                    need({0x2EE16E0, 0x2F0C9D0} <= m.seen,
                         'outcomeMeta subDeployers ring drop not reached')
    if kind == 'userStarState':
        need({0x2F180E0, 0x2EC7990, 0x2EB5D00, 0x2F02F50} <= m.seen,
             'userStarState writer or drop not reached')
        shape, entries = args
        if shape == TREE and entries:
            need(0x2F0B3A0 in m.seen, 'userStarState BTreeMap drop iter not reached')
        if any(st is not None for _, st in entries):
            need(0x2F181C0 in m.seen, 'userStarState dex-state object writer not reached')
    if kind == 'leadingVaults':
        need({0x2EB4CF0, 0x2F02AC0} <= m.seen, 'leadingVaults vec writer or drop not reached')
        if args:
            need({0x2ED8B10, 0x2EC45D0, 0x2EBC990} <= m.seen, 'leadingVaults row writer not reached')
    if kind == 'extraAgents':
        need({0x2EB9AC0, 0x2F03930} <= m.seen, 'extraAgents vec writer or drop not reached')
        if args:
            need({0x2ED7770, 0x2EBC990, 0x2EC45D0, 0x2EC8740} <= m.seen,
                 'extraAgents row writer not reached')
            if any(vu is not None for _, _, vu in args):
                need(0x2EAC1F0 in m.seen, 'extraAgents u64 writer not reached')
    if kind == 'meta':
        need({0x2F18910, 0x2EC9BD0, 0x2F02B70, 0x2EBB830} <= m.seen,
             'meta writer or drop not reached')
        universe, (mt_shape, mt_rows), _ = args
        if universe:
            need({0x2F186B0, 0x2EC7750, 0x2EC25A0, 0x2EC0710, 0x2EC2190, 0x2EDE440} <= m.seen,
                 'meta entry writer chain not reached')
            if any(e[4] or e[5] for e in universe):
                need(0x2EBC090 in m.seen, 'meta bool flag writer not reached')
            if any(e[6] != 0 for e in universe):
                need({0x2F19810, 0x2EC8930, 0x2EDFBB0} <= m.seen, 'meta marginMode writer not reached')
            if any(e[7] != 1 for e in universe):
                need({0x2F19850, 0x2EC3BE0, 0x2EDFA70} <= m.seen, 'meta growthMode writer not reached')
            if any(e[8] is not None for e in universe):
                need({0x2F19890, 0x2EC99E0, 0x2EABF70, 0x2F06EC0, 0x1628BC0, 0x162A760} <= m.seen,
                     'meta lastFeeScaleChangeTime formatter chain not reached')
            if any(e[9] is not None for e in universe):
                need({0x2F19910, 0x2EC4170} <= m.seen, 'meta deployerFeeScale writer not reached')
        if mt_rows:
            need({0x2EC6470, 0x2EB8DD0, 0x2EDE440, 0x2F13B90} <= m.seen,
                 'meta marginTables writer not reached')
            if mt_shape == TREE:
                need({0x2F0D370, 0x2F0A4D0} <= m.seen, 'meta marginTables BTreeMap drop not reached')
            else:
                need(0x2EE1BB0 in m.seen, 'meta marginTables ring drop not reached')
    if kind == 'allPerpMetas':
        need({0x2EB99A0, 0x2F03B00} <= m.seen, 'allPerpMetas vec writer or drop not reached')
        if args:
            need({0x2F18910, 0x2EE7E50} <= m.seen, 'allPerpMetas elem writer or drop not reached')
    if kind == 'spotMeta':
        need({0x2F190F0, 0x2EC8EC0, 0x2EC4B50, 0x2F02C50} <= m.seen,
             'spotMeta writer or drop not reached')
        universe, tokens = args
        if universe:
            need({0x2F18FA0, 0x2EC3260, 0x2F01D50, 0x2EC25A0, 0x2EBF720, 0x2EBC090} <= m.seen,
                 'spotMeta market writer not reached')
        if tokens:
            need({0x2F18C00, 0x2EC7750, 0x2EBF720, 0x2F198D0, 0x2EC5830, 0x2EDE1B0,
                  0x2EBC090, 0x2F199D0, 0x2EC6C10, 0x2EBB1B0, 0x2EBFD30} <= m.seen,
                 'spotMeta token writer chain not reached')
            if any(t[6] is not None for t in tokens):
                need({0x2EE3E00, 0x2EC45D0, 0x2EC4900} <= m.seen, 'spotMeta evmContract writer not reached')
            if any(t[10] is not None for t in tokens):
                need({0x2F19990, 0x2EBAFD0, 0x2F18E80, 0x2EBBC50, 0x2EBACB0,
                      0x2EABF70, 0x2F06EC0, 0x1628BC0, 0x162A760} <= m.seen,
                     'spotMeta debugDetails writer chain not reached')
    if kind == 'perpConciseAnnotations':
        need({0x2EB9BE0, 0x2F032B0} <= m.seen, 'perpConciseAnnotations writer or drop not reached')
        shape, rows = args
        if rows:
            need({0x2F05440, 0x2EBC990} <= m.seen, 'perpConciseAnnotations entry writer not reached')
            if any(ann[1] is not None for _, ann in rows):
                need(0x2EBB1B0 in m.seen, 'perpConciseAnnotations displayName writer not reached')
            if any(ann[2] for _, ann in rows):
                need(0x2EC2F40 in m.seen, 'perpConciseAnnotations keywords writer not reached')
            if shape == TREE:
                need({0x2F0DF30, 0x2F09250, 0x2F08BF0} <= m.seen,
                     'perpConciseAnnotations BTreeMap drop not reached')
            else:
                need({0x2EE1CC0, 0x2EDFFD0} <= m.seen, 'perpConciseAnnotations ring drop not reached')
    if kind == 'tokenConciseAnnotations':
        need({0x2EB8340, 0x2F03320} <= m.seen, 'tokenConciseAnnotations writer or drop not reached')
        shape, rows = args
        if rows:
            need({0x2EE1EE0, 0x2F05440, 0x2EBC990} <= m.seen,
                 'tokenConciseAnnotations entry writer not reached')
            if any(ann[1] is not None for _, ann in rows):
                need(0x2EBB1B0 in m.seen, 'tokenConciseAnnotations displayName writer not reached')
            if any(ann[2] for _, ann in rows):
                need(0x2EC2F40 in m.seen, 'tokenConciseAnnotations keywords writer not reached')
            if shape == TREE:
                need({0x2F0DE70, 0x2F09D70, 0x2F08BF0} <= m.seen,
                     'tokenConciseAnnotations BTreeMap drop not reached')
            else:
                need({0x2EE1B00, 0x2EDFFD0} <= m.seen, 'tokenConciseAnnotations ring drop not reached')
    if kind == 'clearinghouseState':
        need({0x2F13FB0, 0x2EC59E0, 0x2F13CB0, 0x2F15E40, 0x2EC8AB0, 0x2F038B0} <= m.seen,
             'clearinghouseState writer or drop not reached')
        if args[4]:
            need({0x2EE20A0, 0x2EBD0A0, 0x2EC9E60, 0x2F06B30, 0x2EC2AC0, 0x2F061B0,
                  0x2F071E0, 0x2F070E0, 0x2F182E0} <= m.seen,
                 'clearinghouseState position writer chain not reached')
    if kind == 'spotClearinghouseState':
        need({0x2F0EB30, 0x2EBE740, 0x2F03F70} <= m.seen,
             'spotClearinghouseState writer or drop not reached')
        pm_en, bals, escrows, pm_ratio, b_map, s_map, a_map = args
        if pm_en:
            need(0x2EBC090 in m.seen, 'spotClearinghouseState portfolioMarginEnabled writer not reached')
        if bals:
            need(0x2F0E8C0 in m.seen, 'spotClearinghouseState balance writer not reached')
            if any(bal[1] is not None for bal in bals):
                need(0x2EC0090 in m.seen, 'spotClearinghouseState balance token writer not reached')
        if escrows:
            need({0x2EC2310, 0x2F0E770} <= m.seen, 'spotClearinghouseState evmEscrows writer not reached')
        if pm_ratio is not None:
            need(0x2EC4170 in m.seen, 'spotClearinghouseState portfolioMarginRatio writer not reached')
        present_maps = [mp for mp in (b_map, s_map, a_map) if mp is not None]
        if present_maps:
            need({0x2EC72D0, 0x2EAC9E0} <= m.seen, 'spotClearinghouseState L1Map writer not reached')
            if any(mp[0] == TREE and mp[1] for mp in present_maps):
                need(0x2F0D7C0 in m.seen, 'spotClearinghouseState BTreeMap drop not reached')
    if kind == 'activeAssetData':
        need({0x2F13E00, 0x2EC2AC0, 0x2F061B0, 0x2EBDEE0, 0x2EC45D0} <= m.seen,
             'activeAssetData writer chain not reached')
    if kind == 'vaultSummaries':
        need({0x2EB9880, 0x2F03CA0} <= m.seen, 'vaultSummaries vec writer or drop not reached')
        if args:
            need({0x2ED7B10, 0x2ED9040, 0x2EC0590, 0x2ED8C30} <= m.seen,
                 'vaultSummaries row writer chain not reached')
            if any(r[5][0] == 2 for r in args):
                need({0x2EC9560, 0x2ED8660, 0x2EC1B70, 0x2F0C9D0} <= m.seen,
                     'vaultSummaries parent relationship writer or drop not reached')
    if kind == 'subAccounts':
        need(0x2F02540 in m.seen, 'subAccounts drop not reached')
        if args is not None:
            need(0x2EB4BB0 in m.seen, 'subAccounts vec writer not reached')
            if args:
                need({0x2F135D0, 0x2EC96E0, 0x2F13FB0, 0x2F16000, 0x2EBD2C0, 0x2F0EB30,
                      0x2EEAA80, 0x2EE9C30} <= m.seen,
                     'subAccounts row writer or elem drop not reached')
    if kind == 'subAccounts2':
        need(0x2F025A0 in m.seen, 'subAccounts2 drop not reached')
        if args is not None:
            need(0x2EB17E0 in m.seen, 'subAccounts2 vec writer not reached')
            if args:
                need({0x2F13750, 0x2EC1920, 0x2EAEFC0, 0x2F16000, 0x2EBD2C0, 0x2F0EB30} <= m.seen,
                     'subAccounts2 row writer chain not reached')
                if any(r[3][0] == TREE and r[3][1] for r in args):
                    need({0x2F0E030, 0x2F09600} <= m.seen,
                         'subAccounts2 dexToClearinghouseState BTreeMap drop not reached')
                if any(r[3][0] != TREE and r[3][1] for r in args):
                    need(0x2EE1800 in m.seen,
                         'subAccounts2 dexToClearinghouseState ring drop not reached')
                if any(r[5] != 0 for r in args):
                    need({0x2EC3D60, 0x2EDE720} <= m.seen, 'subAccounts2 abstraction writer not reached')
    if kind == 'userFees':
        need({0x2ED6F70, 0x2EC3EE0, 0x2EBAE50, 0x2ED7210, 0x2ED8EC0, 0x2EBE2C0, 0x2ED6CD0,
              0x2EC0BE0, 0x2EBB9C0, 0x2ED9000, 0x2EC0950, 0x2ED9080, 0x2EC6F70,
              0x2EC8740, 0x2ED8F40, 0x2EBD5F0, 0x2ED8F00, 0x2EC2C40, 0x2ED6910, 0x2F02A40} <= m.seen,
             'userFees writer chain or drop not reached')
        daily, vip, mm, _stake, _sched, _user, trial, next_trial, _active, link = args
        if daily:
            need({0x2ED7620, 0x2EC03F0, 0x2EAC0B0, 0x2F018C0, 0x1628BC0} <= m.seen,
                 'userFees dailyUserVlm writer or date formatter not reached')
        if vip:
            need(0x2ED6B50 in m.seen, 'userFees vip tier writer not reached')
        if mm:
            need(0x2ED6A30 in m.seen, 'userFees mm tier writer not reached')
        if trial is not None:
            need(0x2ED6DF0 in m.seen, 'userFees trial writer not reached')
        if next_trial is not None:
            need(0x2EAC1F0 in m.seen, 'userFees nextTrial u64 writer not reached')
        if link is not None:
            need(0x2ED73C0 in m.seen, 'userFees stakingLink writer not reached')
    if kind == 'webData2':
        need({0x2F13180, 0x2EC96E0, 0x2F13FB0, 0x2EC1690, 0x2EBDC50, 0x2F15F80, 0x2EBBC50, 0x2F15D40,
              0x2EC8740, 0x2F15D80, 0x2F18910, 0x2F15FC0, 0x2ECA1C0, 0x2F15E00, 0x2EBE9D0, 0x2EB29B0,
              0x2F03390, 0x2EEA880, 0x2F02B70, 0x2F03F70} <= m.seen,
             'webData2 writer chain or drop not reached')
        orders, ctxs, (shape, twaps), spot, spot_ctxs, capped = (args[i] for i in (3, 8, 12, 13, 14, 16))
        need((0x2F16000 in m.seen) == bool(spot[1] or spot[2]), 'webData2 spotState presence')
        need((0x2F16040 in m.seen) == bool(spot_ctxs), 'webData2 spotAssetCtxs presence')
        need((0x2F15DC0 in m.seen) == bool(capped), 'webData2 perpsAtOpenInterestCap presence')
        if orders:
            need(0x2F15790 in m.seen, 'webData2 openOrders row writer not reached')
        if ctxs:
            need({0x2ED7CE0, 0x2ED90C0, 0x2EC5650, 0x2EC4170} <= m.seen, 'webData2 asset context not reached')
            if any(c[8] is not None for c in ctxs):
                need(0x2F01E20 in m.seen, 'webData2 impactPxs pair writer not reached')
        if spot_ctxs:
            need({0x2EBB420, 0x2ED7F30, 0x2ED8FC0} <= m.seen, 'webData2 spot asset context not reached')
        if twaps:
            need({0x2ED8740, 0x2ED8F80, 0x2EC33E0} <= m.seen, 'webData2 TWAP writer not reached')
            if any(t[10] is not None for _, t in twaps):
                need(0x2ED89F0 in m.seen, 'webData2 TWAP trigger writer not reached')
            if shape == TREE:
                need(0x2F08EA0 in m.seen, 'webData2 twapStates BTreeMap drop not reached')
        if capped:
            need({0x2EC6DF0, 0x2EB07A0, 0x2F0AC40} <= m.seen, 'webData2 cap set writer or drop not reached')
    if kind == 'webData3':
        need({0x2F134B0, 0x2EC85C0, 0x2F12E00, 0x2EBBC50, 0x2EC8740, 0x2EC0FF0, 0x2F02990} <= m.seen,
             'webData3 writer chain or drop not reached')
        state, dexs = args
        need((0x2F15E80 in m.seen) == (state[7] is not None), 'webData3 dexAbstractionEnabled presence')
        need(({0x2F15EC0, 0x2EDE720} <= m.seen) == bool(state[8]), 'webData3 abstraction presence')
        need((0x2EC6DF0 in m.seen) == any(d[1] for d in dexs), 'webData3 cap set presence')
        need((0x2EC1690 in m.seen) == any(d[2] for d in dexs), 'webData3 leadingVaults presence')
        if dexs:
            need({0x2F13010, 0x2EE8150} <= m.seen, 'webData3 DEX row writer or drop not reached')
    need(all(a not in heap.live for a in payload_blocks), 'payload blocks still live: %s' % heap.live)
    rd = lambda o: m.memory.read(OUT + o, 8)  # noqa: E731
    status = m.memory.read(OUT + STATUS, 2)
    need(rd(HDR_ENTRIES_LEN) == 1, 'header entries %d' % rd(HDR_ENTRIES_LEN))
    bucket = rd(HDR_ENTRIES_PTR)
    hv = m.memory.bytes_at(m.memory.read(bucket + BUCKET_VALUE_PTR, 8), m.memory.read(bucket + BUCKET_VALUE_LEN, 8))
    key = (m.memory.read(bucket + BUCKET_KEY_TAG, 8), m.memory.read(bucket + BUCKET_KEY_STD, 1))
    body_ptr, body_len = rd(BODY_PTR), rd(BODY_LEN)
    body = m.memory.bytes_at(body_ptr, body_len)
    shared = rd(BODY_DATA)
    buf, cap, refs = (m.memory.read(shared + o, 8) for o in (0, 8, 16))
    need(buf == body_ptr and refs == 1, 'Bytes shared header')
    expected_live = {body_ptr: cap, shared: 24, rd(HDR_ENTRIES_PTR): rd(HDR_ENTRIES_CAP) * 0x68,
                     rd(HDR_INDICES_PTR): rd(HDR_INDICES_LEN) * 4}
    need(heap.live == expected_live,
         'live blocks after the reply: %s' % {hex(a): s for a, s in heap.live.items()})
    return index, status, key, hv.decode(), body


def generate(img, patches=None):
    rows = []
    for kind, args in CASES:
        try:
            index, status, key, ctype, body = run_case(img, kind, args, patches)
            out = (str(index), str(status), '%d/%d' % key, ctype, body.decode('utf-8'))
        except (Fail, X.Halt, X.EvidenceError, X.Panicked, UnicodeDecodeError) as e:
            out = ('-', '-', '-', '-', 'FAIL: %s' % e)
        rows.append((kind, encode_input(kind, args)) + out)
    return rows


def tsv(rows):
    head = 'kind\tinput\tarm\tstatus\tkey\tcontent_type\tbody\n'
    return head + ''.join('\t'.join(r) + '\n' for r in rows)


def static_checks(img):
    """Arm table and constructor calls that the cases rely on."""
    # Arm 52: collector, iterator, constructor, array, template, role, keyword map, hint and Vec drop.
    for start, end in ((0x2EE5920, 0x2EE5BBE), (0x2EE44B0, 0x2EE499A),
                       (0x2EF49F0, 0x2EF4D9B), (0x2EB5000, 0x2EB5133),
                       (0x2EE2640, 0x2EE27AA), (0x2EE21C0, 0x2EE2639),
                       (0x2EB6A40, 0x2EB7600), (0x2EE2CE0, 0x2EE2F5D),
                       (0x2F03A30, 0x2F03AF2)):
        need(img.exact_fde(start) == (start, end), 'outcomeTemplates FDE at %#x' % start)
    for start, end in ((0x2EF89B0, 0x2EF8D5B), (0x2F05E40, 0x2F05F59),
                       (0x2EC1280, 0x2EC150E), (0x2F05F60, 0x2F061A8),
                       (0x2F02E80, 0x2F02F43), (0x2EE8750, 0x2EE8812)):
        need(img.exact_fde(start) == (start, end), 'spotDeployState FDE at %#x' % start)
    for start, end in ((0x2EFBAD0, 0x2EFBF86), (0x2EB7720, 0x2EB81FE),
                       (0x2EAC0B0, 0x2EAC1E2), (0x2F018C0, 0x2F018CF),
                       (0x1628BC0, 0x1628DCF), (0x2F14150, 0x2F1429F)):
        need(img.exact_fde(start) == (start, end), 'aqav2InterestHistory FDE at %#x' % start)
    for start, end in ((0x2F003B0, 0x2F0087B), (0x2EAC810, 0x2EAC9E0),
                       (0x2EDE2C0, 0x2EDE43E), (0x2EDE5F0, 0x2EDE712),
                       (0x2EBA7A0, 0x2EBA8BD), (0x2F05CC0, 0x2F05E3D),
                       (0x2F027B0, 0x2F027F3)):
        need(img.exact_fde(start) == (start, end), 'gossipPriorityAuctionStatus FDE at %#x' % start)
    for start, end in ((0x2EF4DA0, 0x2EF517A), (0x2F02240, 0x2F02343),
                       (0x2F16720, 0x2F16872), (0x2EBDAD0, 0x2EBDC50),
                       (0x2F16D90, 0x2F16F92), (0x2EBE140, 0x2EBE2C0),
                       (0x2F01C60, 0x2F01D4E), (0x2F16640, 0x2F16716),
                       (0x2EC25A0, 0x2EC27B4), (0x2EBB1B0, 0x2EBB411),
                       (0x2EBFD30, 0x2EBFEB0), (0x2EDF980, 0x2EDFA63),
                       (0x2EBC990, 0x2EBCBB3), (0x2EC9FE0, 0x2ECA1BA),
                       (0x2F16FA0, 0x2F170E6), (0x2EC66B0, 0x2EC6830),
                       (0x2F162C0, 0x2F16494)):
        need(img.exact_fde(start) == (start, end), 'settledOutcome FDE at %#x' % start)
    for start, end in ((0x2EF7DF0, 0x2EF81D2), (0x2F02350, 0x2F02391),
                       (0x2F0CFC0, 0x2F0D29A), (0x2F16880, 0x2F169FD),
                       (0x2EBB830, 0x2EBB9B3), (0x2EE1EE0, 0x2EE2092),
                       (0x2EC5F70, 0x2EC646D)):
        need(img.exact_fde(start) == (start, end), 'settledQuestion FDE at %#x' % start)
    for start, end in ((0x2EF5180, 0x2EF552B), (0x2F02B40, 0x2F02B68),
                       (0x2F0E190, 0x2F0E4E1), (0x2F0FD90, 0x2F0FED3),
                       (0x2EBF8B0, 0x2EBFAE9), (0x2EAE410, 0x2EAEE9A),
                       (0x2F0F940, 0x2F0FA5C), (0x2EBEF70, 0x2EBF14E),
                       (0x2F0FC70, 0x2F0FD8C), (0x2EBED90, 0x2EBEF6A),
                       (0x2EDEEF0, 0x2EDF07F), (0x2EC4170, 0x2EC434E)):
        need(img.exact_fde(start) == (start, end), 'borrowLendUserState FDE at %#x' % start)
    for start, end in ((0x2EF94C0, 0x2EF993C), (0x2F02740, 0x2F02767),
                       (0x2F0D460, 0x2F0D7B1), (0x2EB1F00, 0x2EB29A8),
                       (0x2F0FA60, 0x2F0FC67)):
        need(img.exact_fde(start) == (start, end), 'allBorrowLendReserveStates FDE at %#x' % start)
    for start, end in ((0x2EFE900, 0x2EFECAB), (0x2F039B0, 0x2F03A28),
                       (0x2EAEEA0, 0x2EAEFBD), (0x2F143B0, 0x2F145B1),
                       (0x2EBE5C0, 0x2EBE740), (0x2EDFCF0, 0x2EDFDC9),
                       (0x2F160C0, 0x2F160F7), (0x2F15F00, 0x2F15F37),
                       (0x2EC83C0, 0x2EC85C0), (0x2EDE1B0, 0x2EDE2B4),
                       (0x2EABB50, 0x2EABCDE)):
        need(img.exact_fde(start) == (start, end), 'openOrders FDE at %#x' % start)
    for start, end in ((0x2EFC340, 0x2EFC6EB), (0x2F02E20, 0x2F02E7C),
                       (0x2EEA880, 0x2EEA8F7), (0x2EE7A10, 0x2EE7B39),
                       (0x2EAD460, 0x2EAD593), (0x2F15790, 0x2F15ADA),
                       (0x2EBDC50, 0x2EBDEDE), (0x2F15F40, 0x2F15F77),
                       (0x2EC7570, 0x2EC774A), (0x2EDF080, 0x2EDF256)):
        need(img.exact_fde(start) == (start, end), 'frontendOpenOrders FDE at %#x' % start)
    for start, end in ((0x2EFF8A0, 0x2EFFC4B), (0x2F06DA0, 0x2F06EBC),
                       (0x2F03140, 0x2F031B9), (0x2EBFEB0, 0x2EC008F),
                       (0x2ECA910, 0x2ECAB29)):
        need(img.exact_fde(start) == (start, end), 'exchangeStatus FDE at %#x' % start)
    for start, end in ((0x2EF5530, 0x2EF58DB), (0x2F02470, 0x2F02532),
                       (0x2EE93D0, 0x2EE9C26), (0x2EB4E10, 0x2EB4FFA),
                       (0x2F151B0, 0x2F1540B), (0x2EC45D0, 0x2EC4772),
                       (0x2EBBC50, 0x2EBBE4E), (0x2EBBE50, 0x2EBC087),
                       (0x2F16080, 0x2F160B7), (0x2EBFAF0, 0x2EBFD27),
                       (0x2EAFCB0, 0x2EB079D), (0x2EDF260, 0x2EDF977),
                       (0x2ECAB30, 0x2ECABC6), (0x2ECA450, 0x2ECA90F),
                       (0x2F0CD20, 0x2F0CDEE), (0x2F0C9D0, 0x2F0CD1D),
                       (0x2F099C0, 0x2F09D6A), (0x2F08B80, 0x2F08BE2),
                       (0x2EE16E0, 0x2EE17F6), (0x2F0A890, 0x2F0AC3A)):
        need(img.exact_fde(start) == (start, end), 'perpDexs FDE at %#x' % start)
    for start, end in ((0x2EFECB0, 0x2EFF05F), (0x2EE4040, 0x2EE4219),
                       (0x2EE7540, 0x2EE75CC), (0x2EEA9C0, 0x2EEAA74),
                       (0x2EE8050, 0x2EE80D8), (0x2F16A00, 0x2F16B7A),
                       (0x2EC5B60, 0x2EC5DEE), (0x2F16B80, 0x2F16D82),
                       (0x2EC3740, 0x2EC39C8), (0x2F164A0, 0x2F16638),
                       (0x2F19950, 0x2F19987), (0x2EC9150, 0x2EC93D8),
                       (0x2F16170, 0x2F162BD), (0x2EC5180, 0x2EC53B7),
                       (0x2EAD7E0, 0x2EAE2CD), (0x2EDED10, 0x2EDEEF0)):
        need(img.exact_fde(start) == (start, end), 'outcomeMeta FDE at %#x' % start)
    for start, end in ((0x2F00880, 0x2F00C2B), (0x2F02F50, 0x2F03134),
                       (0x2F0B3A0, 0x2F0B74A), (0x2F180E0, 0x2F181B6),
                       (0x2EC7990, 0x2EC7BC7), (0x2EB5D00, 0x2EB68F6),
                       (0x2F181C0, 0x2F182DB)):
        need(img.exact_fde(start) == (start, end), 'userStarState FDE at %#x' % start)
    for start, end in ((0x2EFA530, 0x2EFA8DB), (0x2F02AC0, 0x2F02B3C),
                       (0x2EB4CF0, 0x2EB4E0D), (0x2ED8B10, 0x2ED8C29)):
        need(img.exact_fde(start) == (start, end), 'leadingVaults FDE at %#x' % start)
    for start, end in ((0x2EFB080, 0x2EFB42B), (0x2F03930, 0x2F039A8),
                       (0x2EB9AC0, 0x2EB9BDD), (0x2ED7770, 0x2ED78B3),
                       (0x2EC8740, 0x2EC8923), (0x2EAC1F0, 0x2EAC3A2)):
        need(img.exact_fde(start) == (start, end), 'extraAgents FDE at %#x' % start)
    for start, end in ((0x2EFDA40, 0x2EFDDEB), (0x2F02B70, 0x2F02C47),
                       (0x2F18910, 0x2F18A5D), (0x2EC9BD0, 0x2EC9E58),
                       (0x2F186B0, 0x2F1890C), (0x2EC6470, 0x2EC66A9),
                       (0x2EB8DD0, 0x2EB9873), (0x2F0D370, 0x2F0D45F),
                       (0x2F0A4D0, 0x2F0A88E), (0x2EE1BB0, 0x2EE1CB7),
                       (0x2F13B90, 0x2F13CAC), (0x2EDE440, 0x2EDE5EB),
                       (0x2EC2190, 0x2EC2310), (0x2F19910, 0x2F19947),
                       (0x2F19890, 0x2F198C7), (0x2EC99E0, 0x2EC9BCE),
                       (0x2EABF70, 0x2EAC0A2), (0x2F06EC0, 0x2F06F11),
                       (0x162A760, 0x162A996), (0x2F19810, 0x2F19847),
                       (0x2EC8930, 0x2EC8AB0), (0x2EDFBB0, 0x2EDFCE7),
                       (0x2F19850, 0x2F19887), (0x2EC3BE0, 0x2EC3D60),
                       (0x2EDFA70, 0x2EDFBA2), (0x2EC0710, 0x2EC0941),
                       (0x2EC7750, 0x2EC7986)):
        need(img.exact_fde(start) == (start, end), 'meta FDE at %#x' % start)
    for start, end in ((0x2EFA8E0, 0x2EFAC8B), (0x2F03B00, 0x2F03BAC),
                       (0x2EE7E50, 0x2EE7F27), (0x2EB99A0, 0x2EB9ABD)):
        need(img.exact_fde(start) == (start, end), 'allPerpMetas FDE at %#x' % start)
    for start, end in ((0x2EF5C90, 0x2EF603B), (0x2F02C50, 0x2F02D63),
                       (0x2F190F0, 0x2F1920C), (0x2EC8EC0, 0x2EC9148),
                       (0x2F18FA0, 0x2F190EF), (0x2EC3260, 0x2EC33E0),
                       (0x2F01D50, 0x2F01E1D), (0x2EC4B50, 0x2EC4DDE),
                       (0x2F18C00, 0x2F18E75), (0x2F198D0, 0x2F19907),
                       (0x2EC5830, 0x2EC59D4), (0x2F19990, 0x2F199C7),
                       (0x2EBAFD0, 0x2EBB1AB), (0x2F18E80, 0x2F18F99),
                       (0x2EBACB0, 0x2EBAE45), (0x2F199D0, 0x2F19A07),
                       (0x2EC6C10, 0x2EC6DED), (0x2EE3E00, 0x2EE3F1C),
                       (0x2EC4900, 0x2EC4B4B)):
        need(img.exact_fde(start) == (start, end), 'spotMeta FDE at %#x' % start)
    for start, end in ((0x2EFD200, 0x2EFD688), (0x2F032B0, 0x2F0331E),
                       (0x2EB9BE0, 0x2EBA792), (0x2F05440, 0x2F055A8),
                       (0x2EC2F40, 0x2EC30D7), (0x2F0DF30, 0x2F0E02A),
                       (0x2F09250, 0x2F095FA), (0x2EE1CC0, 0x2EE1DB9),
                       (0x2EDFFD0, 0x2EE007D), (0x2F08BF0, 0x2F08CA0)):
        need(img.exact_fde(start) == (start, end), 'perpConciseAnnotations FDE at %#x' % start)
    for start, end in ((0x2EFF060, 0x2EFF4E8), (0x2F03320, 0x2F0338E),
                       (0x2EB8340, 0x2EB8DC5), (0x2F0DE70, 0x2F0DF23),
                       (0x2F09D70, 0x2F0A11A), (0x2EE1B00, 0x2EE1BB0)):
        need(img.exact_fde(start) == (start, end), 'tokenConciseAnnotations FDE at %#x' % start)
    for start, end in ((0x2EFA180, 0x2EFA52B), (0x2F038B0, 0x2F0392F),
                       (0x2F13FB0, 0x2F14148), (0x2EC59E0, 0x2EC5B60),
                       (0x2F13CB0, 0x2F13DFF), (0x2F15E40, 0x2F15E77),
                       (0x2EC8AB0, 0x2EC8D3E), (0x2EE20A0, 0x2EE21BC),
                       (0x2EBD0A0, 0x2EBD2B4), (0x2EC9E60, 0x2EC9FE0),
                       (0x2F06B30, 0x2F06D96), (0x2EC2AC0, 0x2EC2C40),
                       (0x2F061B0, 0x2F063ED), (0x2EC39D0, 0x2EC3BDC),
                       (0x2F071E0, 0x2F07217), (0x2F070E0, 0x2F07117),
                       (0x2F182E0, 0x2F18426)):
        need(img.exact_fde(start) == (start, end), 'clearinghouseState FDE at %#x' % start)
    for start, end in ((0x2EFE550, 0x2EFE8FB), (0x2F03F70, 0x2F04118),
                       (0x2F02700, 0x2F02739), (0x2F0D7C0, 0x2F0DB0D),
                       (0x2F0EB30, 0x2F0ED5C), (0x2EBE740, 0x2EBE9C8),
                       (0x2F0E8C0, 0x2F0EB2B), (0x2EC0090, 0x2EC0266),
                       (0x2EC2310, 0x2EC2598), (0x2F0E770, 0x2F0E8B6),
                       (0x2EC72D0, 0x2EC756E), (0x2EAC9E0, 0x2EAD451)):
        need(img.exact_fde(start) == (start, end), 'spotClearinghouseState FDE at %#x' % start)
    for start, end in ((0x2EFF4F0, 0x2EFF89B), (0x2F13E00, 0x2F13FAB),
                       (0x2EBDEE0, 0x2EBE13C)):
        need(img.exact_fde(start) == (start, end), 'activeAssetData FDE at %#x' % start)
    for start, end in ((0x2EF7330, 0x2EF76DB), (0x2F03CA0, 0x2F03D7B),
                       (0x2EE8420, 0x2EE844D), (0x2EB9880, 0x2EB999D),
                       (0x2ED7B10, 0x2ED7CD6), (0x2ED9040, 0x2ED9077),
                       (0x2EC0590, 0x2EC0710), (0x2ED8C30, 0x2ED8E75),
                       (0x2EC9560, 0x2EC96E0), (0x2ED8660, 0x2ED8736),
                       (0x2EC1B70, 0x2EC2189)):
        need(img.exact_fde(start) == (start, end), 'vaultSummaries FDE at %#x' % start)
    for start, end in ((0x2EF6040, 0x2EF6422), (0x2F02540, 0x2F0259E),
                       (0x2EEAA80, 0x2EEABC7), (0x2EE82B0, 0x2EE8351),
                       (0x2EE9C30, 0x2EE9DD8), (0x2EE7500, 0x2EE7539),
                       (0x2EB4BB0, 0x2EB4CE3), (0x2F135D0, 0x2F13743),
                       (0x2EC96E0, 0x2EC9860), (0x2F16000, 0x2F16037),
                       (0x2EBD2C0, 0x2EBD440)):
        need(img.exact_fde(start) == (start, end), 'subAccounts FDE at %#x' % start)
    for start, end in ((0x2EFAC90, 0x2EFB072), (0x2F025A0, 0x2F0266E),
                       (0x2F0E030, 0x2F0E183), (0x2F09600, 0x2F099BE),
                       (0x2EE1800, 0x2EE19DE), (0x2EB17E0, 0x2EB1913),
                       (0x2F13750, 0x2F138E1), (0x2EC1920, 0x2EC1B6E),
                       (0x2EAEFC0, 0x2EAFB8E), (0x2EC3D60, 0x2EC3EE0),
                       (0x2EDE720, 0x2EDE8F8)):
        need(img.exact_fde(start) == (start, end), 'subAccounts2 FDE at %#x' % start)
    for start, end in ((0x2EF9110, 0x2EF94BB), (0x2F02A40, 0x2F02AB5),
                       (0x2ED6F70, 0x2ED7202), (0x2EC3EE0, 0x2EC4168),
                       (0x2ED7620, 0x2ED776F), (0x2EC03F0, 0x2EC0585),
                       (0x2EBAE50, 0x2EBAFD0),
                       (0x2ED7210, 0x2ED73BF), (0x2ED8EC0, 0x2ED8EF7),
                       (0x2EBE2C0, 0x2EBE440), (0x2ED6CD0, 0x2ED6DEC),
                       (0x2EC0BE0, 0x2EC0E68), (0x2ED6B50, 0x2ED6CCD),
                       (0x2EBB9C0, 0x2EBBC48), (0x2ED6A30, 0x2ED6B4C),
                       (0x2ED9000, 0x2ED9037), (0x2EC0950, 0x2EC0BD8),
                       (0x2ED6910, 0x2ED6A2C), (0x2ED9080, 0x2ED90B7),
                       (0x2EC6F70, 0x2EC714E), (0x2ED6DF0, 0x2ED6F6D),
                       (0x2ED8F40, 0x2ED8F77), (0x2EBD5F0, 0x2EBD7CA),
                       (0x2ED73C0, 0x2ED7612), (0x2ED8F00, 0x2ED8F37),
                       (0x2EC2C40, 0x2EC2DC0)):
        need(img.exact_fde(start) == (start, end), 'userFees FDE at %#x' % start)
    for start, end in ((0x2EFCE50, 0x2EFD1FB), (0x2F13180, 0x2F134A9), (0x2F03390, 0x2F038A3),
                       (0x2F15D40, 0x2F15D77), (0x2F15D80, 0x2F15DB7), (0x2F15DC0, 0x2F15DF7),
                       (0x2F15E00, 0x2F15E37), (0x2F15F80, 0x2F15FB7), (0x2F15FC0, 0x2F15FF7),
                       (0x2F16040, 0x2F16077), (0x2EBBC50, 0x2EBBE4E), (0x2EC8740, 0x2EC8923),
                       (0x2EBDC50, 0x2EBDEDE), (0x2EC1690, 0x2EC1918), (0x2ECA1C0, 0x2ECA448),
                       (0x2ED7CE0, 0x2ED7F30), (0x2ED90C0, 0x2ED90F7), (0x2EC5650, 0x2EC582E),
                       (0x2F01E20, 0x2F01F0E), (0x2EBB420, 0x2EBB6A8), (0x2ED7F30, 0x2ED8120),
                       (0x2ED8FC0, 0x2ED8FF7), (0x2EBE9D0, 0x2EBEC07), (0x2EB29B0, 0x2EB346D),
                       (0x2ED8740, 0x2ED89E5), (0x2ED8F80, 0x2ED8FB7), (0x2EC33E0, 0x2EC35BB),
                       (0x2ED89F0, 0x2ED8B0C), (0x2F08EA0, 0x2F0924A), (0x2EC6DF0, 0x2EC6F70),
                       (0x2EB07A0, 0x2EB0C38), (0x2F0AC40, 0x2F0AFEA)):
        need(img.exact_fde(start) == (start, end), 'webData2 FDE at %#x' % start)
    for start, end in ((0x2EF58E0, 0x2EF5C8B), (0x2F134B0, 0x2F135CC), (0x2F02990, 0x2F02A3D),
                       (0x2EC85C0, 0x2EC8740), (0x2F12E00, 0x2F13003), (0x2F15E80, 0x2F15EB7),
                       (0x2EC6830, 0x2EC6A8F), (0x2F15EC0, 0x2F15EF7), (0x2EC0FF0, 0x2EC1278),
                       (0x2F13010, 0x2F13175), (0x2EE8150, 0x2EE82A9)):
        need(img.exact_fde(start) == (start, end), 'webData3 FDE at %#x' % start)
    need(img.relative().get(0x64E1158) == 0x1628BC0, 'NaiveDate formatter slot')
    need(img.relative().get(0x64E1160) == 0x162A760, 'NaiveTime formatter slot')
    need(img.relative().get(0x64E4D08) == 0x2EABB50, 'cloid hex encoder slot')
    need(img.relative().get(0x64E5F88) == 0x2EE4040, 'Arc<OutcomeMeta>::drop_slow slot')
    off = img.offset(TABLE)
    from x86_115 import decode
    read = lambda va, n: bytes(img.blob[img.offset(va):img.offset(va) + n])  # noqa: E731
    for index, (name, ctor) in ARMS.items():
        arm = (TABLE + struct.unpack_from('<i', img.blob, off + 4 * index)[0]) & X.MASK[8]
        va, calls = arm, []
        for _ in range(20):
            row = decode(read, va)
            if row.op == 'call':
                calls.append(row.target)
                break
            va = row.next
        need(calls == [ctor], 'arm %d (%s) at %#x calls %s' % (index, name, arm, [hex(c) for c in calls]))
    need(img.relative().get(ESCAPE_SLOT) is not None, 'escape slot')
    return len(ARMS)


CONTROLS = [
    # (label, kind of mutation, address, new byte)
    ('selector discriminant bias subq $2 -> $3', 'code', 0x2F00C45, 0x03),
    ('margin table key length 0xb -> 0xa', 'code', 0x2F13BD4, 0x0A),
    ('f64 text trims "1" instead of "0"', 'code', 0x44A6225, 0x31),
    ('serde_json ESCAPE[0x08] b -> u', 'escape', 0x08, ord('u')),
    ('coinToOiCap key length 0xb -> 0xa', 'code', 0x2F154D2, 0x0A),
    ('coin tree value slot 0x110 -> 0x118', 'code', 0x2EB3C60, 0x18),
    ('quorumReached key length 0xd -> 0xc', 'code', 0x2ED64FB, 0x0C),
    ('action key letter Q -> X (0x6423e2)', 'data', 0x6423E2, ord('X')),
    ('role "data" key d -> x (0x45a158)', 'data', 0x45A158, ord('x')),
    ('abstraction text portfolioMargin p -> q', 'data', 0x6420CB, ord('q')),
    ('ntl row f64 slot +8 -> +0 (0x2eb1a17)', 'code', 0x2EB1A1A, 0x00),
    ('shared key keywords k -> x (0x459368)', 'data', 0x459368, ord('x')),
    ('reserve key totalBorrowed t -> x (0x643e37)', 'data', 0x643E37, ord('x')),
    ('template id key length 2 -> 1', 'code', 0x2EE2684, 1),
    ('questionOutcome parent key p -> x', 'data', 0x642396, ord('x')),
    ('template shortString length 11 -> 10', 'code', 0x2EE2DA6, 10),
    ('spots key length 5 -> 4', 'code', 0x2F07130, 4),
    ('userGenesisBalances key length 19 -> 18', 'code', 0x2F07170, 18),
    ('existingTokenGenesisBalances length 28 -> 27', 'code', 0x2F07230, 27),
    ('blacklistUsers key length 14 -> 13', 'code', 0x2F071B0, 13),
    ('spots vector offset 0x30 -> 0x78', 'code', 0x2F06050, 0x78),
    ('calendar date separator - -> /', 'code', 0x1628D0A, ord('/')),
    ('interest rate offset +8 -> +16', 'code', 0x2F141B7, 0x10),
    ('gossipPriority null len 4 -> 3', 'code', 0x2F0040F, 3),
    ('gossipPriority slot null n -> x', 'code', 0x2EAC87D, ord('x')),
    ('ipv4 dot separator . -> :', 'code', 0x2EDE2D2, ord(':')),
    ('ipv4 octet single-digit bound 9 -> 8', 'code', 0x2EDE654, 8),
    ('gossipPriority auctions stride 0x38 -> 0', 'code', 0x2EBA7F6, 0x00),
    ('settledOutcome null literal n -> x', 'code', 0x2EF4DF8, ord('x')),
    ('settledOutcome settleFraction len 14 -> 13', 'code', 0x2F16798, 13),
    ('settledOutcome question skip tag 2 -> 3', 'code', 0x2F167D3, 3),
    ('settledOutcome sideSpecs[1] step 0x18 -> 0', 'code', 0x2F01C9F, 0x00),
    ('settledOutcome active key a -> x', 'data', 0x644474, ord('x')),
    ('settledOutcome settled key s -> x', 'data', 0x64447A, ord('x')),
    ('settledQuestion null literal n -> x', 'code', 0x2EF7E49, ord('x')),
    ('settledQuestion fallbackOutcome len 15->14', 'code', 0x2F1694D, 14),
    ('settledQuestion namedOutcomes len 13 -> 12', 'code', 0x2F16973, 12),
    ('settledQuestion btree edge off 0x70 -> 0x68', 'code', 0x2EC61A4, 0x68),
    ('borrowLendUserState tokenToState len 12->11', 'code', 0x2F0FDD8, 11),
    ('borrowLendUserState health null n -> x', 'code', 0x2EBEE59, ord('x')),
    ('borrowLendUserState partialLiq p -> x', 'data', 0x642170, ord('x')),
    ('borrowLendUserState amount null n -> x', 'code', 0x2EBF04F, ord('x')),
    ('borrowLendUserState supply off 0x18 -> 0', 'code', 0x2F0F99F, 0x00),
    ('borrowLendUserState value off 0x08 -> 0', 'code', 0x2F0FCCF, 0x00),
    ('borrowLendUserState btree edge 0x280->0x278', 'code', 0x2EAEB38, 0x78),
    ('allBorrowLendReserveStates null n -> x', 'code', 0x2EB259F, ord('x')),
    ('allBorrowLendReserveStates ring stride 0x68->0', 'code', 0x2EB263F, 0x00),
    ('allBorrowLendReserveStates btree 0x490->0x488', 'code', 0x2EB2738, 0x88),
    ('openOrders origSz len 6 -> 5', 'code', 0x2F144E5, 5),
    ('openOrders reduceOnly off 0x41 -> 0x40', 'code', 0x2F144FA, 0x40),
    ('openOrders cloid tag off 0x42 -> 0x41', 'code', 0x2F143C0, 0x41),
    ('order side A -> X (0x6422f7)', 'data', 0x6422F7, ord('X')),
    ('order cloid len 16 -> 15', 'code', 0x2EC848D, 15),
    ('frontendOpenOrders trigCond len 16 -> 15', 'code', 0x2F158D7, 15),
    ('frontendOpenOrders children step 0xa8->0', 'code', 0x2EBDD44, 0x00),
    ('frontendOpenOrders tif null n -> x', 'code', 0x2EC7639, ord('x')),
    ('frontendOpenOrders LiqMarket L -> X', 'data', 0x6421A7, ord('X')),
    ('frontendOpenOrders cloid null n -> x', 'code', 0x2EC84C1, ord('x')),
    ('exchangeStatus specialStatuses len 15->14', 'code', 0x2F06DE4, 14),
    ('exchangeStatus specialStatuses null n->x', 'code', 0x2EBFF7B, ord('x')),
    ('exchangeStatus vec elem ptr +0x20->+0x08', 'code', 0x2ECA9D4, 0x08),
    ('perpDexs outer null n -> x', 'code', 0x2EB4E66, ord('x')),
    ('perpDexs oracleUpdater len 13 -> 12', 'code', 0x2F15287, 12),
    ('perpDexs opt addr null n -> x', 'code', 0x2EBBD4F, ord('x')),
    ('perpDexs assetToFundingClamp len 19 -> 18', 'code', 0x2F15381, 18),
    ('perpDexs subDeployers hip3Star h -> x', 'data', 0x458D88, ord('x')),
    ('perpDexs subDeployers setFundingClamps s->x', 'data', 0x453C30, ord('x')),
    ('perpDexs subDeployers btree edge 0x120->118', 'code', 0x2EAFE43, 0x18),
    ('outcomeMeta outcomes key len 8 -> 7', 'code', 0x2F16A66, 7),
    ('outcomeMeta feeScale key len 8 -> 7', 'code', 0x2F16AEC, 7),
    ('outcomeMeta namedOutcomes len 13 -> 12', 'code', 0x2F19960, 12),
    ('outcomeMeta settledNamedOutcomes len 20->19', 'code', 0x2F165AE, 19),
    ('outcomeMeta deactivated key len 11 -> 10', 'code', 0x2F16213, 10),
    ('outcomeMeta settleOutcome s -> x (0x642155)', 'data', 0x642155, ord('x')),
    ('userStarState dexToState len 10 -> 9', 'code', 0x2F1811D, 9),
    ('userStarState null literal n -> x', 'code', 0x2EB643F, ord('x')),
    ('userStarState btree edge 0x130 -> 0x128', 'code', 0x2EB5E93, 0x28),
    ('leadingVaults address key len 7 -> 6', 'code', 0x2ED8B58, 6),
    ('extraAgents validUntil key len 10 -> 9', 'code', 0x2ED7804, 9),
    ('extraAgents validUntil null n -> x', 'code', 0x2EC8818, ord('x')),
    ('meta universe key len 8 -> 7', 'code', 0x2F18957, 7),
    ('meta marginTables key len 12 -> 11', 'code', 0x2F1898E, 11),
    ('meta collateralToken key len 15 -> 14', 'code', 0x2F189B1, 14),
    ('meta marginMode noCross n -> x', 'data', 0x6422E1, ord('x')),
    ('meta marginMode strictIsolated s -> x', 'data', 0x6422E8, ord('x')),
    ('meta growthMode enabled e -> x', 'data', 0x6422CD, ord('x')),
    ('meta growthMode blocked b -> x', 'data', 0x6422D4, ord('x')),
    ('meta growthMode skip tag 1 -> 0', 'code', 0x2F18840, 0),
    ('meta deployerFeeScale key len 16 -> 15', 'code', 0x2F19920, 15),
    ('datetime T separator T -> _', 'code', 0x2F06EE5, ord('_')),
    ('meta marginTables btree edge 0x250->0x248', 'code', 0x2EB94E8, 0x48),
    ('allPerpMetas stride 0x40 -> 0', 'code', 0x2EB99F6, 0x00),
    ('spotMeta market tokens key len 6 -> 5', 'code', 0x2F18FE8, 5),
    ('spotMeta evm_extra_wei_decimals 22 -> 21', 'code', 0x2EE3E6D, 21),
    ('spotMeta deployerTradingFeeShare 23 -> 22', 'code', 0x2F18DA0, 22),
    ('spotMeta debugDetails niche 2 -> 3', 'code', 0x2F18DE0, 3),
    ('spotMeta deployTime key len 10 -> 9', 'code', 0x2F18EEA, 9),
    ('conciseAnnotation displayName len 11->10', 'code', 0x2F054D0, 10),
    ('perpConcise btree edge 0x438 -> 0x430', 'code', 0x2EBA345, 0x30),
    ('tokenConcise btree edge 0x388 -> 0x380', 'code', 0x2EB8A65, 0x80),
    ('clearinghouse marginSummary len 13 -> 12', 'code', 0x2F13FF8, 12),
    ('clearinghouse crossMaintMargin len 26->25', 'code', 0x2F14054, 25),
    ('clearinghouse position szi len 3 -> 2', 'code', 0x2F06BA6, 2),
    ('clearinghouse cumFunding sinceChange 11->10', 'code', 0x2F18377, 10),
    ('spotState portfolioMarginEnabled len 22->21', 'code', 0x2F0EB9D, 21),
    ('spotState balance spotHold len 8 -> 7', 'code', 0x2F0EA05, 7),
    ('spotState evmEscrow token len 5 -> 4', 'code', 0x2F0E7E1, 4),
    ('spotState availAfterMaint len 32 -> 31', 'code', 0x2F0ECBE, 31),
    ('spotState u64_f64 btree edge 0xc8 -> 0xc0', 'code', 0x2EAD0F5, 0xC0),
    ('activeAssetData maxTradeSzs len 11 -> 10', 'code', 0x2F13ED1, 10),
    ('activeAssetData availableToTrade 16 -> 15', 'code', 0x2F13EFB, 15),
    ('leverage isolated rawUsd len 6 -> 5', 'code', 0x2F06265, 5),
    ('vaultSummaries vaultAddress len 12 -> 11', 'code', 0x2ED7B86, 11),
    ('vaultSummaries createTimeMillis 16 -> 15', 'code', 0x2ED7C4C, 15),
    ('vaultSummaries parent data len 4 -> 3', 'code', 0x2ED8D7C, 3),
    ('vaultSummaries childAddresses len 14 -> 13', 'code', 0x2ED869D, 13),
    ('subAccounts null literal n -> x', 'code', 0x2EF6099, ord('x')),
    ('subAccounts subAccountUser len 14 -> 13', 'code', 0x2F1364C, 13),
    ('subAccounts clearinghouseState 18 -> 17', 'code', 0x2F136AA, 17),
    ('subAccounts2 null literal n -> x', 'code', 0x2EFACE9, ord('x')),
    ('subAccounts2 dexToClearinghouse 23 -> 22', 'code', 0x2F1382A, 22),
    ('subAccounts2 abstraction skip 0 -> 1', 'code', 0x2F13853, 1),
    ('subAccounts2 dex btree edge 0x5f0 -> 0x5e8', 'code', 0x2EAF5A8, 0xE8),
    ('selector userFees niche 0x15 -> 0x14', 'code', 0x2F00C47, 0x14),
    ('userFees dailyUserVlm len 12 -> 11', 'code', 0x2ED6FB8, 11),
    ('userFees nextTrialAvailTs len 27 -> 26', 'code', 0x2ED714C, 26),
    ('userFees trial perpCrossBaseRate 17 -> 16', 'code', 0x2ED6E34, 16),
    ('userFees stakingUser/tradingUser 11 -> 10', 'code', 0x2ED750A, 10),
    ('webData2 agentAddress off 0x22c -> 0x218', 'code', 0x2F1327E, 0x18),
    ('webData2 spotState escrow len 0x48 -> 0x30', 'code', 0x2F133AF, 0x30),
    ('webData2 isVault off 0x241 -> 0x242', 'code', 0x2F13340, 0x42),
    ('webData2 trigger None byte 2 -> 3', 'code', 0x2EC3489, 0x03),
    ('webData2 TWAP tree value slot 0x60 -> 0x58', 'code', 0x2EB2D13, 0x58),
    ('webData2 TWAP reduceOnly off 0x75 -> 0x76', 'code', 0x2ED88BC, 0x76),
    ('webData2 perp markPx off 0x10 -> 0x20', 'code', 0x2ED7E2D, 0x20),
    ('webData2 impactPxs off 0x30 -> 0x20', 'code', 0x2ED7E7E, 0x20),
    ('webData2 circulatingSupply off 0x40 -> 0x48', 'code', 0x2ED8021, 0x48),
    ('webData3 dexAbstraction None byte 2 -> 0', 'code', 0x2F12F5D, 0x00),
    ('webData3 abstraction off 0x4c -> 0x4a', 'code', 0x2F12F74, 0x4A),
    ('webData3 totalVaultEquity off 0x18 -> 0x30', 'code', 0x2F13056, 0x30),
    ('webData3 cap-set test off 0x30 -> 0x10', 'code', 0x2F13027, 0x10),
    ('webData optOutOfSpotDusting o -> x', 'data', 0x64412B, ord('x')),
]


CONTROL_ORIGINAL = {0x2F00C45: 0x02, 0x2F13BD4: 0x0B, 0x44A6225: 0x30, 0x2F154D2: 0x0B, 0x2EB3C60: 0x10,
                    0x2ED64FB: 0x0D, 0x6423E2: ord('Q'), 0x45A158: ord('d'), 0x6420CB: ord('p'),
                    0x2EB1A1A: 0x08, 0x459368: ord('k'), 0x643E37: ord('t'),
                    0x2EE2684: 2, 0x642396: ord('p'), 0x2EE2DA6: 11,
                    0x2F07130: 5, 0x2F07170: 19, 0x2F07230: 28, 0x2F071B0: 14,
                    0x2F06050: 0x30, 0x1628D0A: ord('-'), 0x2F141B7: 0x08,
                    0x2F0040F: 4, 0x2EAC87D: ord('n'), 0x2EDE2D2: ord('.'),
                    0x2EDE654: 9, 0x2EBA7F6: 0x38,
                    0x2EF4DF8: ord('n'), 0x2F16798: 14, 0x2F167D3: 2, 0x2F01C9F: 0x18,
                    0x644474: ord('a'), 0x64447A: ord('s'),
                    0x2EF7E49: ord('n'), 0x2F1694D: 15, 0x2F16973: 13, 0x2EC61A4: 0x70,
                    0x2F0FDD8: 12, 0x2EBEE59: ord('n'), 0x642170: ord('p'), 0x2EBF04F: ord('n'),
                    0x2F0F99F: 0x18, 0x2F0FCCF: 0x08, 0x2EAEB38: 0x80,
                    0x2EB259F: ord('n'), 0x2EB263F: 0x68, 0x2EB2738: 0x90,
                    0x2F144E5: 6, 0x2F144FA: 0x41, 0x2F143C0: 0x42, 0x6422F7: ord('A'),
                    0x2EC848D: 16, 0x2F158D7: 16, 0x2EBDD44: 0xA8, 0x2EC7639: ord('n'),
                    0x6421A7: ord('L'), 0x2EC84C1: ord('n'),
                    0x2F06DE4: 15, 0x2EBFF7B: ord('n'), 0x2ECA9D4: 0x20,
                    0x2EB4E66: ord('n'), 0x2F15287: 13, 0x2EBBD4F: ord('n'),
                    0x2F15381: 19, 0x458D88: ord('h'), 0x453C30: ord('s'),
                    0x2EAFE43: 0x20,
                    0x2F16A66: 8, 0x2F16AEC: 8, 0x2F19960: 13, 0x2F165AE: 20,
                    0x2F16213: 11, 0x642155: ord('s'),
                    0x2F1811D: 10, 0x2EB643F: ord('n'), 0x2EB5E93: 0x30,
                    0x2ED8B58: 7, 0x2ED7804: 10, 0x2EC8818: ord('n'),
                    0x2F18957: 8, 0x2F1898E: 12, 0x2F189B1: 15,
                    0x6422E1: ord('n'), 0x6422E8: ord('s'),
                    0x6422CD: ord('e'), 0x6422D4: ord('b'),
                    0x2F18840: 1, 0x2F19920: 16, 0x2F06EE5: ord('T'),
                    0x2EB94E8: 0x50, 0x2EB99F6: 0x40,
                    0x2F18FE8: 6, 0x2EE3E6D: 22, 0x2F18DA0: 23,
                    0x2F18DE0: 2, 0x2F18EEA: 10,
                    0x2F054D0: 11, 0x2EBA345: 0x38, 0x2EB8A65: 0x88,
                    0x2F13FF8: 13, 0x2F14054: 26, 0x2F06BA6: 3, 0x2F18377: 11,
                    0x2F0EB9D: 22, 0x2F0EA05: 8, 0x2F0E7E1: 5, 0x2F0ECBE: 32,
                    0x2EAD0F5: 0xC8,
                    0x2F13ED1: 11, 0x2F13EFB: 16, 0x2F06265: 6,
                    0x2ED7B86: 12, 0x2ED7C4C: 16, 0x2ED8D7C: 4, 0x2ED869D: 14,
                    0x2EF6099: ord('n'), 0x2F1364C: 14, 0x2F136AA: 18,
                    0x2EFACE9: ord('n'), 0x2F1382A: 23, 0x2F13853: 0, 0x2EAF5A8: 0xF0,
                    0x2F00C47: 0x15, 0x2ED6FB8: 12, 0x2ED714C: 27, 0x2ED6E34: 17, 0x2ED750A: 11,
                    0x2F1327E: 0x2C, 0x2F133AF: 0x48, 0x2F13340: 0x41, 0x2EC3489: 0x02,
                    0x2EB2D13: 0x60, 0x2ED88BC: 0x75, 0x2ED7E2D: 0x10, 0x2ED7E7E: 0x30,
                    0x2ED8021: 0x40, 0x2F12F5D: 0x02, 0x2F12F74: 0x4C, 0x2F13056: 0x18,
                    0x2F13027: 0x30, 0x64412B: ord('o')}


def mutated_image(img, kind, at, value):
    if kind == 'code':
        need(img.blob[img.offset(at)] == CONTROL_ORIGINAL[at], 'control byte at %#x' % at)
        return img, {at: value}
    blob = bytearray(img.blob)
    if kind == 'data':
        need(blob[img.offset(at)] == CONTROL_ORIGINAL[at], 'control byte at %#x' % at)
        blob[img.offset(at)] = value
        return X.Image(bytes(blob)), None
    table = img.relative()[ESCAPE_SLOT]
    blob[img.offset(table) + at] = value
    return X.Image(bytes(blob)), None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--check', action='store_true')
    a = ap.parse_args()
    img = X.load_image()
    arms = static_checks(img)
    rows = generate(img)
    text = tsv(rows)
    fails = [r for r in rows if r[-1].startswith('FAIL')]
    if a.write:
        OUT_TSV.write_text(text)
    if OUT_TSV.read_text() != text:
        raise SystemExit('replies.tsv differs from the interpreted #115 replies')
    print('OK: %d replies over %d selector arms interpreted from #115 (%d failed); replies.tsv sha256 %s'
          % (len(rows), arms, len(fails), hashlib.sha256(text.encode()).hexdigest()))
    if fails:
        for r in fails:
            print('  ', r[0], r[1], r[-1])
        raise SystemExit(1)
    if a.check:
        rejected = 0
        for label, kind, at, value in CONTROLS:
            mimg, patches = mutated_image(img, kind, at, value)
            changed = sum(1 for x, y in zip(generate(mimg, patches), rows) if x != y)
            print('  control %-42s changes %2d/%d replies' % (label, changed, len(rows)))
            rejected += changed > 0
        if rejected != len(CONTROLS):
            raise SystemExit('a mutation control left every reply unchanged')
        print('OK: %d/%d mutation controls rejected' % (rejected, len(CONTROLS)))


if __name__ == '__main__':
    main()
