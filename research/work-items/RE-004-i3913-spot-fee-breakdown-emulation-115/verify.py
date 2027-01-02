#!/usr/bin/env python3
"""RE-004 #3913: Offline #115 emulation of detailed spot fee breakdown 0x3c16680
(3,344 B) and its two callers 0x3c11de0 and 0x3c00900 via tools/x86_115.py.

Never executes the captured ELF binary; interprets pinned #115 bytes offline only.
Runs all 18 exact .eh_frame FDEs natively (zero mocked domain lookups):
  - 0x3c16680 (spot fee breakdown)
  - 0x3c11de0 (spot fill fee dispatch caller)
  - 0x3c00900 (spot fee group preview caller)
  - 0x3c17390 (active referral discount)
  - 0x3c154d0 (builder incremental staking discount)
  - 0x3c15810 (referrer reward fraction)
  - 0x4561f70 (VecDeque ring iterator helper)
  - 0x37c6220 (BTreeMap step iterator)
  - 0x4716f00 (tracker user IndexMap::get)
  - 0x4717440 (20-byte UserAddress SipHash)
  - 0x3ee6280 (tracker user RawTable probe)
  - 0x3d4e450 (spot pricing mode selector)
  - 0x3c07600 (classified base token check)
  - 0x47172c0 (u64 key SipHash)
  - 0x3ed2180 (token_to_group RawTable probe)
  - 0x3ed2280 (groups RawTable probe)
  - 0x4556d70 (VecDeque binary search for fifth_tokens)
  - 0x45927a0 (SipHash compress)

Usage:
  python3 -Bu research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/verify.py --check
  python3 -Bu research/work-items/RE-004-i3913-spot-fee-breakdown-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import math
import pathlib
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
U64_MAX = (1 << 64) - 1
I64_MIN_U64 = 1 << 63
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)

# Function entry points.
FN_BREAKDOWN = 0x3C16680
FN_CALLER_GROUP = 0x3C00900
FN_CALLER_FILL = 0x3C11DE0
FN_ACTIVE_DISCOUNT = 0x3C17390
FN_BUILDER_DISCOUNT = 0x3C154D0
FN_REFERRER_FRAC = 0x3C15810
FN_RING_ITER = 0x4561F70
FN_BTREE_STEP = 0x37C6220
FN_USER_LOOKUP = 0x4716F00
FN_HASH_ADDR = 0x4717440
FN_PROBE_USER = 0x3EE6280
FN_PRICING_MODE = 0x3D4E450
FN_CLASSIFY_TOKEN = 0x3C07600
FN_HASH_U64 = 0x47172C0
FN_PROBE_TOK_GRP = 0x3ED2180
FN_PROBE_GROUPS = 0x3ED2280
FN_DEQUE_BSEARCH = 0x4556D70
FN_SIPHASH_ROUND = 0x45927A0

EXACT_FDES = {
    FN_BREAKDOWN: (0x3C16680, 0x3C17390, "spot_fee_breakdown"),
    FN_CALLER_GROUP: (0x3C00900, 0x3C00BCE, "caller_group_preview"),
    FN_CALLER_FILL: (0x3C11DE0, 0x3C12005, "caller_fill_fee"),
    FN_ACTIVE_DISCOUNT: (0x3C17390, 0x3C17590, "active_referral_discount"),
    FN_BUILDER_DISCOUNT: (0x3C154D0, 0x3C15802, "builder_incremental_discount"),
    FN_REFERRER_FRAC: (0x3C15810, 0x3C15B93, "referrer_reward_fraction"),
    FN_RING_ITER: (0x4561F70, 0x4561FD6, "deque_ring_iter"),
    FN_BTREE_STEP: (0x37C6220, 0x37C6448, "btree_iter_step"),
    FN_USER_LOOKUP: (0x4716F00, 0x4716FD3, "tracker_user_lookup"),
    FN_HASH_ADDR: (0x4717440, 0x47175AB, "siphash_address"),
    FN_PROBE_USER: (0x3EE6280, 0x3EE63BC, "probe_user_rawtable"),
    FN_PRICING_MODE: (0x3D4E450, 0x3D4E558, "spot_pricing_mode"),
    FN_CLASSIFY_TOKEN: (0x3C07600, 0x3C077A0, "classify_base_token"),
    FN_HASH_U64: (0x47172C0, 0x4717433, "siphash_u64"),
    FN_PROBE_TOK_GRP: (0x3ED2180, 0x3ED2274, "probe_token_to_group"),
    FN_PROBE_GROUPS: (0x3ED2280, 0x3ED2374, "probe_groups"),
    FN_DEQUE_BSEARCH: (0x4556D70, 0x4556E91, "deque_binary_search"),
    FN_SIPHASH_ROUND: (0x45927A0, 0x4592977, "siphash_compress"),
}

# Pinned RELATIVE GOT slots.
RELATIVE_SLOTS = {
    0x64E6DA8: FN_ACTIVE_DISCOUNT,
    0x64E9638: FN_BUILDER_DISCOUNT,
    0x64E9640: FN_REFERRER_FRAC,
    0x64E4EC8: FN_CLASSIFY_TOKEN,
    0x64E4EA8: 0x4524E40,  # overflow report
    0x64DF480: 0x6355830,  # __rust_alloc
    0x64DF498: 0x141E264,  # handle_alloc_error / capacity_overflow
    0x64DF4A0: 0x635DE30,  # __rust_dealloc
    0x64DF6A0: 0x1680C30,  # Result::unwrap_failed
    0x64DF620: 0x1680CBF,  # panic_bounds_check
    0x64DF830: 0x1680C10,  # Option::unwrap_failed
}

SLOT_MEMCPY = 0x64DF508
SLOT_REPORT = 0x64E4EA8
SLOT_ALLOC = 0x64DF480
SLOT_ALLOC_ERR = 0x64DF498
SLOT_DEALLOC = 0x64DF4A0
SLOT_UNWRAP_RES = 0x64DF6A0
SLOT_BOUNDS = 0x64DF620
SLOT_UNWRAP_OPT = 0x64DF830

LOC_VOL_SUM = 0x646E990
LOC_DEBIT_ADD = 0x64765D0
LOC_SPLIT_SUB = 0x64935F8
LOC_NEG_NOTIONAL = 0x6476588
LOC_SPOT_OOB_1 = 0x6479C38
LOC_SPOT_OOB_2 = 0x6476678

PINNED_LOCATIONS = {
    LOC_VOL_SUM: ("l1/src/qtys/impl_ntl.rs", 682, 1),
    LOC_DEBIT_ADD: ("l1/src/qtys/mod.rs", 833, 1),
    LOC_SPLIT_SUB: ("l1/src/qtys/impl_ntl.rs", 70, 1),
    LOC_NEG_NOTIONAL: ("l1/src/qtys/mod.rs", 847, 1),
    LOC_SPOT_OOB_1: ("l1/src/spot_meta.rs", 590, 25),
    LOC_SPOT_OOB_2: ("l1/src/spot_meta.rs", 590, 25),
}

LOC_SITE_NAMES = {
    LOC_VOL_SUM: "VolumeSum",
    LOC_DEBIT_ADD: "DebitBuilderAdd",
    LOC_SPLIT_SUB: "SplitResidualSub",
}

PINNED_RODATA_F64 = {
    0x4592B0: 1.0,
    0x4593D0: 5.0,
    0x459510: 100_000.0,
    0x459808: -9223372036854775808.0,
    0x459360: 9223372036854775808.0,
    0x458E50: 9223372036854774784.0,
}

# Sentinel addresses for synthetic GOT hooks (outside file-backed sections).
MARK_MEMCPY = x.MARK_BASE + 0x10
MARK_REPORT = x.MARK_BASE + 0x20
MARK_ALLOC = x.MARK_BASE + 0x30
MARK_ALLOC_ERR = x.MARK_BASE + 0x40
MARK_DEALLOC = x.MARK_BASE + 0x50
MARK_UNWRAP_RES = x.MARK_BASE + 0x60
MARK_BOUNDS = x.MARK_BASE + 0x70
MARK_UNWRAP_OPT = x.MARK_BASE + 0x80

# Exact GNU-objdump-verified 1-byte surgical ELF mutants:
# (patch_va, old_byte, new_byte, insn_va, expected_insn_hex, description)
ELF_MUTANTS = [
    (0x3C16704, 0xFF, 0xFE, 0x3C16703, "3dffff0000", "special [0xff;20] mask cmp 0xffff -> 0xfffe"),
    (0x3C16764, 0x20, 0x18, 0x3C16760, "f30f7e5820", "active spot add offset +0x20 -> +0x18"),
    (0x3C16792, 0x68, 0x60, 0x3C1678E, "f20f107068", "trial previous add offset +0x68 -> +0x60"),
    (0x3C16807, 0x5F, 0x5D, 0x3C16805, "f20f5fe1", "Scaled rate floor maxsd -> minsd"),
    (0x3C1682A, 0x5F, 0x5D, 0x3C16828, "f20f5f0d802a84fc", "Scaled multiplier floor maxsd(m,1.0) -> minsd"),
    (0x3C1685F, 0x5E, 0x59, 0x3C1685D, "f20f5e256b2b84fc", "Fifth rate divsd /5.0 -> mulsd *5.0"),
    (0x3C16A8C, 0x5C, 0x58, 0x3C16A8A, "f20f5cf4", "trial surcharge subsd -> addsd"),
    (0x3C16B87, 0x5E, 0x59, 0x3C16B85, "f20f5e0d832984fc", "builder fee divsd /100000.0 -> mulsd *100000.0"),
    (0x3C17336, 0x43, 0x42, 0x3C17334, "490f43cd", "debit+builder saturation cmovae -> cmovb"),
    (0x3C17124, 0x5E, 0x59, 0x3C17122, "f20f5eec", "settle split ratio divsd -> mulsd"),
    (0x3C172F7, 0x40, 0x41, 0x3C172F5, "4c0f40f0", "settle split signed sub saturation cmovo -> cmovno"),
    (0x3C16FC7, 0x7E, 0x7C, 0x3C16FC7, "7e23", "builder reward > 0 check jle -> jl"),
    (0x3C17567, 0xF8, 0xF7, 0x3C17564, "4981fdf8029500", "0x3c17390 referral discount cutoff 0x9502f8 -> 0x9502f7"),
    (0x3C15A18, 0xDC, 0xDB, 0x3C15A15, "4981ffdc0ee902", "0x3c15810 referrer reward cutoff 0x2e90edc -> 0x2e90edb"),
    (0x3C00AD6, 0x02, 0x03, 0x3C00AD3, "4180fe02", "caller 0x3c00900 halted status == 2 -> == 3"),
    (0x3C11FBB, 0x49, 0x48, 0x3C11FB7, "40886c2449", "caller 0x3c11de0 pricing store +0x49 -> +0x48"),
]

# Isolated Rust surgical mutants applied to a temporary copy of src/node115-fees/src/spot_fee_breakdown.rs.
RUST_MUTANTS = [
    ("special_users_skip",
     "if SPECIAL_USERS.contains(&req.user) {",
     "if false && SPECIAL_USERS.contains(&req.user) {"),
    ("fifth_divisor_four",
     "pub const SPOT_FIFTH_DIVISOR: f64 = 5.0;",
     "pub const SPOT_FIFTH_DIVISOR: f64 = 4.0;"),
    ("scaled_rate_no_floor",
     "let r = native_max(rate, 0.0) * req.scale;",
     "let r = rate * req.scale;"),
    ("scaled_mult_no_floor",
     "(r * m, r * native_max(m, 1.0))",
     "(r * m, r * m)"),
    ("negative_leg_still_discounts",
     "if second < 0.0 || first < 0.0 {",
     "if false && (second < 0.0 || first < 0.0) {"),
    ("trial_surcharge_adds_rates",
     "let diff = native_max((prev_second + prev_first) - rate, 0.0);",
     "let diff = native_max((prev_second + prev_first) + rate, 0.0);"),
    ("builder_rate_denom_wrong",
     "pub const BUILDER_RATE_DENOM: f64 = 100_000.0;",
     "pub const BUILDER_RATE_DENOM: f64 = 10_000.0;"),
    ("debit_builder_wrapping_add",
     "debit = debit.checked_add(amount).unwrap_or_else(|| {\n                sink.report(\n                    SpotFeeOverflowSite::DebitBuilderAdd,\n                    OverflowKind::UnsignedAdd,\n                );\n                u64::MAX\n            });",
     "debit = debit.wrapping_add(amount);"),
    ("split_sub_wrapping",
     "let right = amount.checked_sub(left).unwrap_or_else(|| {\n                sink.report(\n                    SpotFeeOverflowSite::SplitResidualSub,\n                    OverflowKind::SignedSub,\n                );\n                amount.saturating_sub(left)\n            });",
     "let right = amount.wrapping_sub(left);"),
    ("referral_cutoff_inclusive",
     "if total < REFERRAL_DISCOUNT_VOLUME_CUTOFF {",
     "if total <= REFERRAL_DISCOUNT_VOLUME_CUTOFF {"),
    ("referrer_cutoff_inclusive",
     "if volume >= REFERRER_REWARD_VOLUME_CUTOFF {",
     "if volume > REFERRER_REWARD_VOLUME_CUTOFF {"),
    ("caller_group_halted_ignored",
     "SpotFeeGroupTarget::Rejected(code) => Err(SpotGroupFeeError::Rejected(code)),",
     "SpotFeeGroupTarget::Rejected(code) => Ok(SpotGroupFeePreview { breakdown, extra_word, target_tag: code, destination: [0; 20] }),"),
]


def require(cond, msg):
    if type(cond) is not bool:
        raise TypeError("require() condition must be bool, got %s: %r" % (type(cond).__name__, cond))
    if type(msg) is not str or not msg:
        raise TypeError("require() message must be non-empty str, got %r" % (msg,))
    if not cond:
        raise AssertionError(msg)


def raw_bytes(image, va, count):
    at = image.offset(va)
    return bytes(image.blob[at:at + count])


def f64_hex(val):
    return "0x%016x" % struct.unpack("<Q", struct.pack("<d", float(val)))[0]


def f64_from_hex(text):
    require(isinstance(text, str) and text.startswith("0x") and len(text) == 18, "bad f64 hex: %r" % (text,))
    return struct.unpack("<d", struct.pack("<Q", int(text, 16)))[0]


def native_max(dst, src):
    return dst if dst > src else src


def float_to_i64_node115(v):
    if not math.isfinite(v):
        return 0
    if v >= 9223372036854775808.0:
        return I64_MAX
    if v <= -9223372036854775808.0:
        return I64_MIN
    return int(math.trunc(v))


class Diverge(Exception):
    def __init__(self, kind, detail):
        super().__init__("%s: %r" % (kind, detail))
        self.kind = kind
        self.detail = detail


class BumpAllocator:
    def __init__(self, base, limit):
        self.base = base
        self.next = base
        self.limit = limit

    def alloc(self, size, align=8):
        pos = (self.next + align - 1) & ~(align - 1)
        end = pos + max(size, 1)
        require(end <= self.limit, "heap fixture overflow: %#x > %#x" % (end, self.limit))
        self.next = end
        return pos


def run_native_hash_addr(image, k0, k1, addr_bytes):
    m = x.Machine(image)
    m.real = frozenset({FN_HASH_ADDR, FN_SIPHASH_ROUND})
    m.memory.reset(0x100)
    key_ptr = x.HEAP_BASE + 0x20
    m.memory.put_bytes(key_ptr, addr_bytes)
    return m.run(FN_HASH_ADDR, {x.RDI: k0, x.RSI: k1, x.RDX: key_ptr})


def run_native_hash_u64(image, k0, k1, key_u64):
    m = x.Machine(image)
    m.real = frozenset({FN_HASH_U64, FN_SIPHASH_ROUND})
    m.memory.reset(0x100)
    return m.run(FN_HASH_U64, {x.RDI: k0, x.RSI: k1, x.RDX: key_u64})


def build_rawtable(mem, alloc, hashes_and_indices):
    """Build a 16-bucket hashbrown::RawTable<usize> compatible with 0x3ee6280/0x3ed2180/0x3ed2280."""
    n_buckets = 16
    mask = n_buckets - 1
    require(len(hashes_and_indices) < n_buckets, "RawTable fixture supports < 16 entries")
    # 128 bytes of buckets immediately followed by 32 bytes of control bytes (16 + 16 mirror).
    block = alloc.alloc(n_buckets * 8 + 32, 16)
    ctrl_ptr = block + n_buckets * 8
    ctrl = bytearray(b"\xff" * 32)
    buckets = [0] * n_buckets
    for h, entry_idx in hashes_and_indices:
        h2 = (h >> 57) & 0x7F
        pos = h & mask
        for step in range(n_buckets):
            b = (pos + step) & mask
            if ctrl[b] == 0xFF:
                ctrl[b] = h2
                ctrl[b + n_buckets] = h2
                buckets[b] = entry_idx
                break
    for b, entry_idx in enumerate(buckets):
        mem.write(ctrl_ptr - 8 * (b + 1), 8, entry_idx)
    mem.put_bytes(ctrl_ptr, bytes(ctrl))
    return ctrl_ptr, mask


def put_volume_window(mem, alloc, at, volumes, layout):
    """Populate user +0xa0 TokenVolumes as wrapped VecDeque or height-0/1 BTreeMap."""
    n = len(volumes)
    if layout == "deque":
        cap = max(4, 1 << (n + 1).bit_length()) if n > 0 else 0
        if cap == 0:
            mem.put_bytes(at, struct.pack("<4Q", 0, 8, 0, 0))
            return
        buf = alloc.alloc(56 * cap, 8)
        mem.put_bytes(buf, b"\x5a" * (56 * cap))
        head = (cap - max(1, n // 2)) % cap if n > 0 else 0
        for i, v in enumerate(volumes):
            slot = (head + i) % cap
            row_at = buf + 56 * slot
            mem.write(row_at, 8, i + 1)
            mem.write(row_at + 8, 8, v)
        mem.put_bytes(at, struct.pack("<4Q", cap, buf, head, n))
        return

    require(layout == "tree", "unknown volume layout: %r" % (layout,))
    if n == 0:
        # Empty tree with bogus len=7 to prove null root overrides len.
        mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, 0, 0, 7))
        return

    def write_leaf(items, parent=0, parent_idx=0):
        require(0 < len(items) <= 11, "leaf size out of range: %d" % len(items))
        node = alloc.alloc(0x278, 8)
        mem.put_bytes(node, b"\x5a" * 0x278)
        for i, (k, v) in enumerate(items):
            mem.write(node + 48 * i, 8, v)
            mem.write(node + 0x218 + 8 * i, 8, k)
        mem.write(node + 0x210, 8, parent)
        mem.write(node + 0x270, 2, parent_idx)
        mem.write(node + 0x272, 2, len(items))
        return node

    pairs = [(i + 1, v) for i, v in enumerate(volumes)]
    if n <= 11:
        root = write_leaf(pairs)
        height = 0
    else:
        # Height-1 B-tree: split into leaves of <= 6 items separated by root keys.
        require(n <= 60, "height-1 fixture supports <= 60 rows")
        root = alloc.alloc(0x2D8, 8)
        mem.put_bytes(root, b"\x5a" * 0x2D8)
        chunks = []
        seps = []
        idx = 0
        while idx < n:
            rem = n - idx
            if rem <= 11:
                chunks.append(pairs[idx:])
                break
            take = 6
            chunks.append(pairs[idx:idx + take])
            seps.append(pairs[idx + take])
            idx += take + 1
        require(len(chunks) == len(seps) + 1 and len(seps) <= 11, "invalid height-1 split")
        for i, (k, v) in enumerate(seps):
            mem.write(root + 48 * i, 8, v)
            mem.write(root + 0x218 + 8 * i, 8, k)
        mem.write(root + 0x210, 8, 0)
        mem.write(root + 0x270, 2, 0)
        mem.write(root + 0x272, 2, len(seps))
        for i, chunk in enumerate(chunks):
            child = write_leaf(chunk, parent=root, parent_idx=i)
            mem.write(root + 0x278 + 8 * i, 8, child)
        height = 1
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, root, height, n))


def put_u64_btree_set(mem, alloc, at, keys):
    if not keys:
        mem.write(at, 8, 0)
        mem.write(at + 8, 8, 0)
        return
    sk = sorted(keys)
    require(len(sk) <= 11, "BTreeSet leaf supports <= 11 keys")
    node = alloc.alloc(0xC0, 8)
    mem.put_bytes(node, bytes(0xC0))
    for i, k in enumerate(sk):
        mem.write(node + 8 + 8 * i, 8, k)
    mem.write(node + 0x62, 2, len(sk))
    mem.write(at, 8, node)
    mem.write(at + 8, 8, 0)


def put_tracker(image, mem, alloc, tracker_spec):
    """Lay out FeeTracker in heap memory with real IndexMap<UserAddress, UserEntry>."""
    t_ptr = alloc.alloc(0x140, 16)
    mem.put_bytes(t_ptr, bytes(0x140))

    tiers = tracker_spec["stake_tiers"]
    if tiers:
        tiers_ptr = alloc.alloc(16 * len(tiers), 8)
        for i, (bps_h, disc_h) in enumerate(tiers):
            mem.write(tiers_ptr + 16 * i, 8, int(bps_h, 16))
            mem.write(tiers_ptr + 16 * i + 8, 8, int(disc_h, 16))
        mem.write(t_ptr + 0x38, 8, tiers_ptr)
        mem.write(t_ptr + 0x40, 8, len(tiers))

    base_rates = [int(h, 16) for h in tracker_spec["base_rates"]]
    for i, bits in enumerate(base_rates):
        mem.write(t_ptr + 0x68 + 8 * i, 8, bits)
    mem.write(t_ptr + 0x88, 8, int(tracker_spec["referral_discount_rate"], 16))
    mem.write(t_ptr + 0x90, 8, int(tracker_spec["spot_referrer_fraction"], 16))

    users = tracker_spec["users"]
    k0, k1 = 0x1122334455667788, 0x99AABBCCDDEEFF01
    mem.write(t_ptr + 0xB0 + 0x38, 8, k0)
    mem.write(t_ptr + 0xB0 + 0x40, 8, k1)
    if users:
        entries_ptr = alloc.alloc(0x100 * len(users), 16)
        mem.put_bytes(entries_ptr, bytes(0x100 * len(users)))
        hashes_and_idx = []
        for idx, u in enumerate(users):
            addr = bytes.fromhex(u["address"])
            entry = entries_ptr + 0x100 * idx
            st = u["state"]
            if st is not None:
                mem.write(entry, 4, 1)
                for j, h in enumerate(st["rates"]):
                    mem.write(entry + 0x08 + 8 * j, 8, int(h, 16))
                mem.write(entry + 0x28, 8, int(st["staked_bps"], 16))
                for j, h in enumerate(st["previous_rates"]):
                    mem.write(entry + 0x50 + 8 * j, 8, int(h, 16))
                mem.write(entry + 0x70, 4, 1 if st["trial_active"] else 0)
                mem.write(entry + 0x78, 8, int(st["referrer_scale"], 16))
            put_volume_window(mem, alloc, entry + 0xA0, u["token_volumes"], u["volume_layout"])
            if u["referrer"] is not None:
                mem.write(entry + 0xC4, 1, 1)
                mem.put_bytes(entry + 0xC5, bytes.fromhex(u["referrer"]))
            mem.put_bytes(entry + 0xE8, addr)
            h_val = run_native_hash_addr(image, k0, k1, addr)
            hashes_and_idx.append((h_val, idx))
        mem.write(t_ptr + 0xB0 + 0x08, 8, entries_ptr)
        mem.write(t_ptr + 0xB0 + 0x10, 8, len(users))
        if len(users) > 1:
            ctrl_ptr, mask = build_rawtable(mem, alloc, hashes_and_idx)
            mem.write(t_ptr + 0xB0 + 0x18, 8, ctrl_ptr)
            mem.write(t_ptr + 0xB0 + 0x20, 8, mask)
    return t_ptr


def put_market_config(image, mem, alloc, market_spec):
    """Lay out SpotClearinghouse A (0x340 bytes) for 0x3c11de0 / 0x3c00900 / 0x3d4e450 / 0x3c07600."""
    a_ptr = alloc.alloc(0x340, 16)
    mem.put_bytes(a_ptr, bytes(0x340))

    pairs = market_spec["pairs"]
    if pairs:
        pairs_ptr = alloc.alloc(32 * len(pairs), 8)
        for i, (base_tok, quote_tok) in enumerate(pairs):
            mem.put_bytes(pairs_ptr + 32 * i, struct.pack("<QQ16s", base_tok, quote_tok, bytes(16)))
        mem.write(a_ptr + 0x18, 8, pairs_ptr)
        mem.write(a_ptr + 0x20, 8, len(pairs))

    # A+0x58: token_to_group IndexMap<u64, u64> (24-byte entries: hash, key, val).
    tg = sorted(market_spec["token_to_group"].items(), key=lambda kv: int(kv[0]))
    k0_tg, k1_tg = 0x2233445566778899, 0xAABBCCDDEEFF0011
    mem.write(a_ptr + 0x58 + 0x38, 8, k0_tg)
    mem.write(a_ptr + 0x58 + 0x40, 8, k1_tg)
    if tg:
        ent_ptr = alloc.alloc(24 * len(tg), 8)
        hashes_idx = []
        for idx, (tok_str, grp) in enumerate(tg):
            tok = int(tok_str)
            hv = run_native_hash_u64(image, k0_tg, k1_tg, tok)
            mem.put_bytes(ent_ptr + 24 * idx, struct.pack("<3Q", hv, tok, grp))
            hashes_idx.append((hv, idx))
        mem.write(a_ptr + 0x58 + 0x08, 8, ent_ptr)
        mem.write(a_ptr + 0x58 + 0x10, 8, len(tg))
        if len(tg) > 1:
            ctrl_ptr, mask = build_rawtable(mem, alloc, hashes_idx)
            mem.write(a_ptr + 0x58 + 0x18, 8, ctrl_ptr)
            mem.write(a_ptr + 0x58 + 0x20, 8, mask)

    # A+0xe8 (A+0x58 + 0x90): groups IndexMap<u64, GroupRow> (160-byte entries).
    grps = sorted(market_spec["groups"].items(), key=lambda kv: int(kv[0]))
    k0_g, k1_g = 0x33445566778899AA, 0xBBCCDDEEFF001122
    mem.write(a_ptr + 0xE8 + 0x38, 8, k0_g)
    mem.write(a_ptr + 0xE8 + 0x40, 8, k1_g)
    if grps:
        ent_ptr = alloc.alloc(0xA0 * len(grps), 16)
        mem.put_bytes(ent_ptr, bytes(0xA0 * len(grps)))
        hashes_idx = []
        for idx, (gid_str, g) in enumerate(grps):
            gid = int(gid_str)
            row = ent_ptr + 0xA0 * idx
            mem.write(row + 0x70, 8, int(g["multiplier"], 16))
            mem.write(row + 0x78, 1, g["status"])
            if g["status"] == 2:
                mem.write(row + 0x79, 1, g["aux_code"])
            else:
                mem.put_bytes(row + 0x79, bytes.fromhex(g["destination"]))
            mem.write(row + 0x98, 8, gid)
            hv = run_native_hash_u64(image, k0_g, k1_g, gid)
            hashes_idx.append((hv, idx))
        mem.write(a_ptr + 0xE8 + 0x08, 8, ent_ptr)
        mem.write(a_ptr + 0xE8 + 0x10, 8, len(grps))
        if len(grps) > 1:
            ctrl_ptr, mask = build_rawtable(mem, alloc, hashes_idx)
            mem.write(a_ptr + 0xE8 + 0x18, 8, ctrl_ptr)
            mem.write(a_ptr + 0xE8 + 0x20, 8, mask)

    # A+0x1c8 (A+0x58 + 0x170): scale f64.
    mem.write(a_ptr + 0x1C8, 8, int(market_spec["scale"], 16))

    # A+0x210 (A+0x58 + 0x1b8): classified_tokens BTreeSet<u64>.
    put_u64_btree_set(mem, alloc, a_ptr + 0x210, market_spec["classified_tokens"])

    # A+0x2f8 (spot_meta + 0x2e8): fifth_tokens (B-tree or VecDeque<(u64, u64)> form).
    fifth_form = market_spec.get("fifth_layout", "tree")
    fifth = sorted(market_spec["fifth_tokens"])
    if fifth_form == "tree":
        mem.write(a_ptr + 0x2F8, 8, I64_MIN_U64)
        put_u64_btree_set(mem, alloc, a_ptr + 0x300, fifth)
    else:
        require(fifth_form == "deque", "unknown fifth_layout: %r" % (fifth_form,))
        cap = max(4, 1 << (len(fifth) + 1).bit_length()) if fifth else 0
        if cap == 0:
            mem.put_bytes(a_ptr + 0x2F8, struct.pack("<4Q", 0, 8, 0, 0))
        else:
            buf = alloc.alloc(16 * cap, 8)
            mem.put_bytes(buf, bytes(16 * cap))
            head = cap - 1 if len(fifth) >= 2 else 0
            for i, tok in enumerate(fifth):
                slot = (head + i) % cap
                mem.put_bytes(buf + 16 * slot, struct.pack("<QQ", tok, 0xCAFE))
            mem.put_bytes(a_ptr + 0x2F8, struct.pack("<4Q", cap, buf, head, len(fifth)))
    return a_ptr


def put_builder_order(mem, alloc, order_spec):
    if order_spec is None:
        return 0, None, None
    b_ptr = alloc.alloc(0x40, 8)
    shares = order_spec["shares"]
    fake_len = order_spec.get("forged_len")
    if shares:
        s_ptr = alloc.alloc(32 * len(shares), 8)
        raw_rows = bytearray()
        for i, row in enumerate(shares):
            pad = bytes([0xA0 + i, 0xB0 + i, 0xC0 + i, 0xD0 + i])
            packed = struct.pack("<Q20s4s", row["numerator"], bytes.fromhex(row["recipient"]), pad)
            mem.put_bytes(s_ptr + 32 * i, packed)
            raw_rows.extend(packed)
        s_len = fake_len if fake_len is not None else len(shares)
        s_cap = len(shares)
    else:
        s_ptr = 8
        s_len = fake_len if fake_len is not None else 0
        s_cap = 0
        raw_rows = bytearray()
    mem.put_bytes(b_ptr, struct.pack("<QQQQ20s", s_cap, s_ptr, s_len, order_spec["fee_rate"],
                                     bytes.fromhex(order_spec["address"])))
    return b_ptr, s_ptr, bytes(raw_rows)


def make_machine(image, patches=None, fail_alloc=False):
    m = x.Machine(image, patches)
    m.real = frozenset(EXACT_FDES)
    m.memory.reset()
    # Wire RELATIVE slots for real target functions and synthetic markers for runtime hooks.
    m.memory.statics.update({
        0x64E6DA8: FN_ACTIVE_DISCOUNT,
        0x64E9638: FN_BUILDER_DISCOUNT,
        0x64E9640: FN_REFERRER_FRAC,
        0x64E4EC8: FN_CLASSIFY_TOKEN,
        SLOT_MEMCPY: MARK_MEMCPY,
        SLOT_REPORT: MARK_REPORT,
        SLOT_ALLOC: MARK_ALLOC,
        SLOT_ALLOC_ERR: MARK_ALLOC_ERR,
        SLOT_DEALLOC: MARK_DEALLOC,
        SLOT_UNWRAP_RES: MARK_UNWRAP_RES,
        SLOT_BOUNDS: MARK_BOUNDS,
        SLOT_UNWRAP_OPT: MARK_UNWRAP_OPT,
    })

    dyn_alloc = BumpAllocator(x.HEAP_BASE + 0x20000, x.HEAP_BASE + x.HEAP_SIZE)
    state = {
        "reports": [],
        "allocs": [],
        "frees": [],
        "copies": [],
    }

    def on_memcpy(mach):
        dst, src, n = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
        mach.memory.copy(dst, src, n)
        state["copies"].append((dst, src, n))
        mach.regs[x.RAX] = dst

    def on_report(mach):
        kind, loc_va = mach.regs[x.RDI], mach.regs[x.RSI]
        require(loc_va in LOC_SITE_NAMES, "unexpected overflow report Location %#x" % loc_va)
        state["reports"].append((kind, loc_va))

    def on_alloc(mach):
        size = mach.regs[x.RDI]
        if fail_alloc:
            mach.regs[x.RAX] = 0
            return
        ptr = dyn_alloc.alloc(size, 8)
        state["allocs"].append((ptr, size))
        mach.regs[x.RAX] = ptr

    def on_dealloc(mach):
        state["frees"].append((mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]))

    def on_alloc_err(mach):
        raise Diverge("alloc_error", {"align": mach.regs[x.RDI], "size": mach.regs[x.RSI]})

    def on_unwrap_res(mach):
        msg_ptr, msg_len, loc_va = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.R8]
        msg = mach.memory.bytes_at(msg_ptr, msg_len).decode()
        raise Diverge("unwrap_failed", {"msg": msg, "loc": hex(loc_va)})

    def on_bounds(mach):
        idx, length, loc_va = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
        raise Diverge("bounds_check", {"index": idx, "len": length, "loc": hex(loc_va)})

    def on_unwrap_opt(mach):
        raise Diverge("option_unwrap_failed", {"loc": hex(mach.regs[x.RDI])})

    m.slots.update({
        MARK_MEMCPY: on_memcpy,
        MARK_REPORT: on_report,
        MARK_ALLOC: on_alloc,
        MARK_ALLOC_ERR: on_alloc_err,
        MARK_DEALLOC: on_dealloc,
        MARK_UNWRAP_RES: on_unwrap_res,
        MARK_BOUNDS: on_bounds,
        MARK_UNWRAP_OPT: on_unwrap_opt,
    })
    return m, state


def read_breakdown(mem, out_ptr, expected_input_shares_ptr=None, expected_raw_shares=None):
    has_ref = mem.read(out_ptr, 8)
    require(has_ref in (0, 1), "invalid referral tag: %#x" % has_ref)
    if has_ref == 1:
        referral = {
            "amount": mem.read(out_ptr + 0x08, 8),
            "recipient": mem.bytes_at(out_ptr + 0x10, 20).hex(),
        }
    else:
        referral = None

    b_cap = mem.read(out_ptr + 0x28, 8)
    if b_cap == I64_MIN_U64:
        builder = None
    else:
        b_ptr = mem.read(out_ptr + 0x30, 8)
        b_len = mem.read(out_ptr + 0x38, 8)
        b_amt = mem.read(out_ptr + 0x40, 8)
        b_addr = mem.bytes_at(out_ptr + 0x48, 20).hex()
        require(b_cap == b_len, "cloned shares cap != len (%d != %d)" % (b_cap, b_len))
        shares = []
        if b_len > 0:
            if expected_input_shares_ptr is not None:
                require(b_ptr != expected_input_shares_ptr, "shares were not cloned to a fresh buffer")
            cloned_raw = mem.bytes_at(b_ptr, 32 * b_len)
            if expected_raw_shares is not None:
                require(cloned_raw == expected_raw_shares, "cloned share bytes differ from input")
            for i in range(b_len):
                num, rec = struct.unpack_from("<Q20s", cloned_raw, 32 * i)
                shares.append({"numerator": num, "recipient": rec.hex()})
        else:
            require(b_ptr == 8, "empty cloned shares should carry aligned dangling pointer 8, got %#x" % b_ptr)
        builder = {
            "address": b_addr,
            "amount": b_amt,
            "shares": shares,
        }

    debit, rebate, trial, s0, s1 = struct.unpack("<QQQqq", mem.bytes_at(out_ptr + 0x60, 40))
    return {
        "builder": builder,
        "debit": debit,
        "rebate": rebate,
        "referral": referral,
        "split": [s0, s1],
        "trial": trial,
    }


def emulate_case(image, case, patches=None, out_fill=None):
    kind = case["kind"]
    m, state = make_machine(image, patches=patches, fail_alloc=case.get("fail_alloc", False))
    alloc = BumpAllocator(x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x1F000)
    t_ptr = put_tracker(image, m.memory, alloc, case["tracker"])

    if kind == "direct":
        req = case["request"]
        b_ptr, s_ptr, raw_shares = put_builder_order(m.memory, alloc, req["builder"])
        req_ptr = alloc.alloc(0x48, 8)
        mult_present = 1 if req["multiplier"] is not None else 0
        mult_bits = int(req["multiplier"], 16) if req["multiplier"] is not None else int(req.get("junk_multiplier", f64_hex(5.0)), 16)
        m.memory.put_bytes(
            req_ptr,
            struct.pack(
                "<QQQBB6xQQ20sBB2x",
                mult_present,
                mult_bits,
                int(req["scale"], 16),
                1 if req["settle"] else 0,
                req["pricing"],
                req["notional"],
                b_ptr,
                bytes.fromhex(req["user"]),
                1 if req["cross"] else 0,
                req["mode"],
            ),
        )
        out_ptr = alloc.alloc(0x88, 8)
        if out_fill is not None:
            m.memory.put_bytes(out_ptr, bytes([out_fill]) * 0x88)
        try:
            m.run(FN_BREAKDOWN, {x.RDI: out_ptr, x.RSI: t_ptr, x.RDX: req_ptr})
            outcome = {"status": "ok", "breakdown": read_breakdown(m.memory, out_ptr, s_ptr, raw_shares)}
        except Diverge as d:
            outcome = {"status": "diverge", "diverge_kind": d.kind, "detail": d.detail}

    elif kind == "caller_fill":
        a_ptr = put_market_config(image, m.memory, alloc, case["market"])
        call = case["call"]
        b_ptr, s_ptr, raw_shares = put_builder_order(m.memory, alloc, call["builder"])
        arg_ptr = alloc.alloc(0x40, 8)
        m.memory.put_bytes(
            arg_ptr,
            struct.pack(
                "<QQQQ20sBBB1x",
                b_ptr,
                call["spot_index"],
                call["notional"],
                t_ptr,
                bytes.fromhex(call["user"]),
                call["mode"],
                1 if call["cross"] else 0,
                1 if call["settle"] else 0,
            ),
        )
        out_ptr = alloc.alloc(0x88, 8)
        if out_fill is not None:
            m.memory.put_bytes(out_ptr, bytes([out_fill]) * 0x88)
        try:
            m.run(FN_CALLER_FILL, {x.RDI: out_ptr, x.RSI: a_ptr, x.RDX: arg_ptr})
            outcome = {"status": "ok", "breakdown": read_breakdown(m.memory, out_ptr, s_ptr, raw_shares)}
        except Diverge as d:
            outcome = {"status": "diverge", "diverge_kind": d.kind, "detail": d.detail}

    elif kind == "caller_group":
        a_ptr = put_market_config(image, m.memory, alloc, case["market"])
        call = case["call"]
        user_ptr = alloc.alloc(0x20, 8)
        m.memory.put_bytes(user_ptr, bytes.fromhex(call["user"]))
        out_ptr = alloc.alloc(0xB0, 8)
        if out_fill is not None:
            m.memory.put_bytes(out_ptr, bytes([out_fill]) * 0xB0)
        try:
            m.run(
                FN_CALLER_GROUP,
                {
                    x.RDI: out_ptr,
                    x.RSI: a_ptr + 0x58,
                    x.RDX: call["mode"],
                    x.RCX: user_ptr,
                    x.R8: call["group_id"],
                    x.R9: call["extra_word"],
                },
                stack=(call["notional"], t_ptr),
            )
            tag = m.memory.read(out_ptr, 8)
            if tag == 2:
                outcome = {"status": "rejected", "code": m.memory.read(out_ptr + 8, 1)}
            else:
                outcome = {
                    "status": "ok",
                    "breakdown": read_breakdown(m.memory, out_ptr),
                    "extra_word": m.memory.read(out_ptr + 0x88, 8),
                    "group_status": m.memory.read(out_ptr + 0x90, 1),
                    "destination": m.memory.bytes_at(out_ptr + 0x91, 20).hex(),
                }
        except Diverge as d:
            outcome = {"status": "diverge", "diverge_kind": d.kind, "detail": d.detail}
    else:
        raise ValueError("unknown case kind: %r" % (kind,))

    outcome["reports"] = [LOC_SITE_NAMES[loc] for _, loc in state["reports"]]
    return outcome, m.seen, m.steps


# ---------------------------------------------------------------- independent Python reference model


def model_stake_discount(tiers, level):
    if level != level:
        raise ValueError("stake level is NaN")
    selected = 0.0
    for bps_h, disc_h in tiers:
        bps = f64_from_hex(bps_h)
        disc = f64_from_hex(disc_h)
        if bps > level:
            break
        selected = disc
    return selected


def model_sum_volumes(volumes, reports):
    total = 0
    for v in volumes:
        s = total + v
        if s > U64_MAX:
            reports.append("VolumeSum")
            total = U64_MAX
        else:
            total = s
    return total


def model_breakdown(tracker_spec, req, reports):
    users = {u["address"]: u for u in tracker_spec["users"]}
    tiers = tracker_spec["stake_tiers"]
    base_rates = [f64_from_hex(h) for h in tracker_spec["base_rates"]]
    ref_disc_rate = f64_from_hex(tracker_spec["referral_discount_rate"])
    spot_ref_frac = f64_from_hex(tracker_spec["spot_referrer_fraction"])
    special = {"ff" * 20, "fe" * 20}

    def staked_level(addr):
        if addr in special:
            return 0.0
        u = users.get(addr)
        if u is None or u["state"] is None:
            return 0.0
        return f64_from_hex(u["state"]["staked_bps"])

    def active_discount(addr):
        u = users.get(addr)
        if u is None or u["referrer"] is None:
            return 0.0
        total = model_sum_volumes(u["token_volumes"], reports)
        return ref_disc_rate if (total >> 8) <= 0x9502F8 else 0.0

    def builder_inc_discount(b_addr, u_addr, mode):
        if mode != 0:
            return None
        b_disc = model_stake_discount(tiers, staked_level(b_addr))
        if b_disc == 0.0:
            return None
        u = users.get(u_addr)
        if u is None:
            own_staked, own_scale = 0.0, 1.0
        else:
            model_sum_volumes(u["token_volumes"], reports)
            if u["state"] is None:
                own_staked, own_scale = 0.0, 1.0
            else:
                own_staked = f64_from_hex(u["state"]["staked_bps"])
                own_scale = f64_from_hex(u["state"]["referrer_scale"])
        own_disc = model_stake_discount(tiers, own_staked)
        return own_scale * native_max(b_disc - own_disc, 0.0)

    def ref_reward_frac(r_addr, u_addr, mode):
        u = users.get(u_addr)
        if u is None:
            vol, own_staked, own_scale = 0, 0.0, 1.0
        else:
            vol = model_sum_volumes(u["token_volumes"], reports)
            if u["state"] is None:
                own_staked, own_scale = 0.0, 1.0
            else:
                own_staked = f64_from_hex(u["state"]["staked_bps"])
                own_scale = f64_from_hex(u["state"]["referrer_scale"])
        if (vol >> 11) > 0x2E90EDC:
            return 0.0
        if mode != 0:
            return spot_ref_frac
        r_disc = model_stake_discount(tiers, staked_level(r_addr))
        if r_disc > 0.0:
            own_disc = model_stake_discount(tiers, own_staked)
            return native_max(own_scale * (r_disc - own_disc), 0.0)
        return 0.0

    def spot_legs(rates):
        rate = rates[2] if req["cross"] else rates[3]
        pricing = req["pricing"]
        if pricing == 0:
            first, second = 0.0, rate
        elif pricing == 1:
            first, second = 0.0, rate / 5.0
        else:
            r = native_max(rate, 0.0) * f64_from_hex(req["scale"])
            m_val = f64_from_hex(req["multiplier"]) if req["multiplier"] is not None else 0.0
            first, second = r * m_val, r * native_max(m_val, 1.0)
        if second < 0.0 or first < 0.0:
            return first, second
        keep = 1.0 - active_discount(req["user"])
        return first * keep, second * keep

    u_addr = req["user"]
    if u_addr in special:
        active_rates, trial_prev = [0.0, 0.0, 0.0, 0.0], None
    else:
        u = users.get(u_addr)
        if u is not None and u["state"] is not None:
            st = u["state"]
            active_rates = [f64_from_hex(h) for h in st["rates"]]
            trial_prev = [f64_from_hex(h) for h in st["previous_rates"]] if st["trial_active"] else None
        else:
            active_rates, trial_prev = base_rates, None

    old_legs = spot_legs(trial_prev) if trial_prev is not None else None
    if req["settle"]:
        first, second = spot_legs(active_rates)
    else:
        first, second = old_legs if old_legs is not None else spot_legs(active_rates)

    notional = req["notional"]
    if notional >= I64_MIN_U64:
        return {
            "status": "diverge",
            "diverge_kind": "unwrap_failed",
            "detail": {"msg": "called `Result::unwrap()` on an `Err` value", "loc": hex(LOC_NEG_NOTIONAL)},
            "reports": reports,
        }

    n = float(notional)
    rate = second + first
    fee = float_to_i64_node115(rate * n)
    debit = fee if fee > 0 else 0
    rebate = -fee if fee < 0 else 0

    def split_amt(amount):
        share = 0.0 if rate == 0.0 else (first / rate)
        left = float_to_i64_node115(float(amount) * share)
        diff = amount - left
        if diff > I64_MAX:
            reports.append("SplitResidualSub")
            right = I64_MAX
        elif diff < I64_MIN:
            reports.append("SplitResidualSub")
            right = I64_MIN
        else:
            right = diff
        return [left, right]

    if not req["settle"]:
        return {
            "status": "ok",
            "breakdown": {
                "builder": None,
                "debit": debit,
                "rebate": rebate,
                "referral": None,
                "split": split_amt(fee),
                "trial": 0,
            },
            "reports": reports,
        }

    trial = 0
    if old_legs is not None:
        diff_rate = native_max((old_legs[1] + old_legs[0]) - rate, 0.0)
        trial = max(float_to_i64_node115(diff_rate * n), 0)
    debit += trial

    builder_out = None
    b_in = req["builder"]
    if b_in is not None:
        b_amt = max(float_to_i64_node115((float(b_in["fee_rate"]) / 100_000.0) * n), 0)
        total_debit = debit + b_amt
        if total_debit > U64_MAX:
            reports.append("DebitBuilderAdd")
            debit = U64_MAX
        else:
            debit = total_debit
        forged_len = b_in.get("forged_len")
        share_len = forged_len if forged_len is not None else len(b_in["shares"])
        byte_size = (share_len << 5) & U64_MAX
        if (share_len >> 59) != 0 or byte_size > (I64_MAX - 7):
            return {
                "status": "diverge",
                "diverge_kind": "alloc_error",
                "detail": {"align": 0, "size": byte_size},
                "reports": reports,
            }
        if req.get("_fail_alloc", False) and byte_size > 0:
            return {
                "status": "diverge",
                "diverge_kind": "alloc_error",
                "detail": {"align": 8, "size": byte_size},
                "reports": reports,
            }
        builder_out = {
            "address": b_in["address"],
            "amount": b_amt,
            "shares": list(b_in["shares"]),
        }

    remaining = fee
    referral_out = None
    if fee > 0:
        reward = 0
        if builder_out is not None:
            inc = builder_inc_discount(builder_out["address"], u_addr, req["mode"])
            if inc is not None:
                reward = float_to_i64_node115(inc * float(fee))
        if reward > 0:
            builder_out["amount"] += reward
            remaining -= reward
        else:
            u = users.get(u_addr)
            if u is not None and u["referrer"] is not None:
                recip = u["referrer"]
                frac = ref_reward_frac(recip, u_addr, req["mode"])
                amt = max(float_to_i64_node115(frac * float(fee)), 0)
                remaining -= amt
                referral_out = {"amount": amt, "recipient": recip}

    return {
        "status": "ok",
        "breakdown": {
            "builder": builder_out,
            "debit": debit,
            "rebate": rebate,
            "referral": referral_out,
            "split": split_amt(remaining),
            "trial": trial,
        },
        "reports": reports,
    }


def model_case(case):
    reports = []
    kind = case["kind"]
    if kind == "direct":
        req = dict(case["request"])
        req["_fail_alloc"] = case.get("fail_alloc", False)
        return model_breakdown(case["tracker"], req, reports)
    if kind == "caller_fill":
        mkt = case["market"]
        call = case["call"]
        spot_idx = call["spot_index"]
        if spot_idx >= len(mkt["pairs"]):
            return {
                "status": "diverge",
                "diverge_kind": "bounds_check",
                "detail": {"index": spot_idx, "len": len(mkt["pairs"]), "loc": hex(LOC_SPOT_OOB_1)},
                "reports": reports,
            }
        base_tok = mkt["pairs"][spot_idx][0]
        if base_tok in mkt["fifth_tokens"]:
            pricing = 1
        elif base_tok in mkt["classified_tokens"] or str(base_tok) in mkt["token_to_group"]:
            pricing = 2
        else:
            pricing = 0
        gid = mkt["token_to_group"].get(str(base_tok))
        grp = mkt["groups"].get(str(gid)) if gid is not None else None
        req = {
            "multiplier": grp["multiplier"] if grp is not None else None,
            "scale": mkt["scale"],
            "settle": call["settle"],
            "pricing": pricing,
            "notional": call["notional"],
            "builder": call["builder"],
            "user": call["user"],
            "cross": call["cross"],
            "mode": call["mode"],
            "_fail_alloc": case.get("fail_alloc", False),
        }
        return model_breakdown(case["tracker"], req, reports)
    if kind == "caller_group":
        mkt = case["market"]
        call = case["call"]
        grp = mkt["groups"].get(str(call["group_id"]))
        if grp is None:
            return {"status": "rejected", "code": 4, "reports": reports}
        req = {
            "multiplier": grp["multiplier"],
            "scale": mkt["scale"],
            "settle": False,
            "pricing": 2,
            "notional": call["notional"],
            "builder": None,
            "user": call["user"],
            "cross": True,
            "mode": call["mode"],
        }
        res = model_breakdown(case["tracker"], req, reports)
        if res["status"] != "ok":
            return res
        if grp["status"] == 2:
            return {"status": "rejected", "code": grp["aux_code"], "reports": reports}
        return {
            "status": "ok",
            "breakdown": res["breakdown"],
            "extra_word": call["extra_word"],
            "group_status": grp["status"],
            "destination": grp["destination"],
            "reports": reports,
        }
    raise ValueError("unknown kind: %r" % (kind,))


# ---------------------------------------------------------------- test vector corpus

ALICE = "11" * 20
BOB = "22" * 20
REF = "33" * 20
BUILDER = "44" * 20
SHARE1 = "55" * 20
SHARE2 = "66" * 20
DEST = "77" * 20
SPEC_FF = "ff" * 20
SPEC_FE = "fe" * 20
UNKNOWN = "99" * 20

DEFAULT_TIERS = [
    (f64_hex(10.0), f64_hex(0.05)),
    (f64_hex(100.0), f64_hex(0.10)),
    (f64_hex(1000.0), f64_hex(0.30)),
]


def mk_state(spot_cross=0.0007, spot_add=0.0004, staked=0.0,
             prev_cross=0.0010, prev_add=0.0006, trial=False, scale=1.0):
    return {
        "previous_rates": [f64_hex(0.0), f64_hex(0.0), f64_hex(prev_cross), f64_hex(prev_add)],
        "rates": [f64_hex(0.0), f64_hex(0.0), f64_hex(spot_cross), f64_hex(spot_add)],
        "referrer_scale": f64_hex(scale),
        "staked_bps": f64_hex(staked),
        "trial_active": trial,
    }


def mk_user(address, state=None, volumes=(), layout="deque", referrer=None):
    return {
        "address": address,
        "referrer": referrer,
        "state": state,
        "token_volumes": list(volumes),
        "volume_layout": layout,
    }


def mk_tracker(users, tiers=DEFAULT_TIERS, base_cross=0.0007, base_add=0.0004,
               ref_disc=0.04, spot_ref_frac=0.10):
    return {
        "base_rates": [f64_hex(0.0), f64_hex(0.0), f64_hex(base_cross), f64_hex(base_add)],
        "referral_discount_rate": f64_hex(ref_disc),
        "spot_referrer_fraction": f64_hex(spot_ref_frac),
        "stake_tiers": [[a, b] for a, b in tiers],
        "users": list(users),
    }


def mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
           pricing=0, scale=1.0, multiplier=None, builder=None, junk_multiplier=5.0):
    return {
        "builder": builder,
        "cross": cross,
        "junk_multiplier": f64_hex(junk_multiplier),
        "mode": mode,
        "multiplier": f64_hex(multiplier) if multiplier is not None else None,
        "notional": notional,
        "pricing": pricing,
        "scale": f64_hex(scale),
        "settle": settle,
        "user": user,
    }


def mk_builder(address=BUILDER, fee_rate=50, shares=(), forged_len=None):
    out = {
        "address": address,
        "fee_rate": fee_rate,
        "shares": [{"numerator": n, "recipient": r} for n, r in shares],
    }
    if forged_len is not None:
        out["forged_len"] = forged_len
    return out


def build_cases():
    # 15 rows summing to exact cutoff edge for height-1 B-tree vs wrapped VecDeque twins.
    disc_ok_15 = [100_000_000] * 14 + [2_499_999_999 - 1_400_000_000]
    disc_drop_15 = [100_000_000] * 14 + [2_500_000_000 - 1_400_000_000]
    ref_ok_15 = [1_000_000_000] * 14 + [99_999_999_999 - 14_000_000_000]
    ref_drop_15 = [1_000_000_000] * 14 + [100_000_000_000 - 14_000_000_000]

    base_users = [
        mk_user(ALICE, mk_state(0.0005, 0.0002, staked=10.0, scale=0.8), [500_000], "deque", REF),
        mk_user(REF, mk_state(0.0005, 0.0002, staked=1000.0), [], "deque", None),
        mk_user(BUILDER, mk_state(0.0005, 0.0002, staked=100.0), [], "deque", None),
    ]
    tr_std = mk_tracker(base_users)

    cases = [
        # --- 1. Standard pricing, user lookup paths (0, 1, multi-entry), special users, rebates ---
        {
            "id": "direct_std_empty_map_base_cross",
            "kind": "direct",
            "tracker": mk_tracker([]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, settle=True, pricing=0),
        },
        {
            "id": "direct_std_single_entry_simd_hit_add",
            "kind": "direct",
            "tracker": mk_tracker([mk_user(ALICE, mk_state(0.0009, 0.0003), [100], "deque", None)]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=False, settle=True, pricing=0),
        },
        {
            "id": "direct_std_single_entry_simd_miss",
            "kind": "direct",
            "tracker": mk_tracker([mk_user(ALICE, mk_state(0.0009, 0.0003), [100], "deque", None)]),
            "request": mk_req(user=BOB, notional=10_000_000, cross=False, settle=True, pricing=0),
        },
        {
            "id": "direct_std_inactive_state_falls_back_to_base",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, None, [100], "deque", REF),
                mk_user(REF, mk_state(staked=100.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_std_negative_rebate_skips_discount",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0005, -0.0002), [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=False, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_std_zero_rate_skips_split_div",
            "kind": "direct",
            "tracker": mk_tracker([mk_user(ALICE, mk_state(0.0, 0.0), [], "deque", None)]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, settle=True, pricing=0),
        },
        {
            "id": "direct_special_ff_zero_fee_with_builder",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(SPEC_FF, mk_state(0.05, 0.05), [U64_MAX, 1], "deque", REF),
                mk_user(BUILDER, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=SPEC_FF, notional=10_000_000, cross=True, mode=0, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 25)),
        },
        {
            "id": "direct_special_fe_zero_fee_preview",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(SPEC_FE, mk_state(0.05, 0.05, prev_cross=0.09, trial=True), [], "deque", None),
            ]),
            "request": mk_req(user=SPEC_FE, notional=10_000_000, cross=True, settle=False, pricing=0),
        },
        # --- 2. Fifth pricing (pricing=1) ---
        {
            "id": "direct_fifth_cross_with_discount",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=100_000_000, cross=True, mode=1, settle=True, pricing=1),
        },
        {
            "id": "direct_fifth_add_negative_rebate",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, -0.0005), [100], "deque", REF),
                mk_user(REF, mk_state(staked=100.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=100_000_000, cross=False, mode=1, settle=True, pricing=1),
        },
        {
            "id": "direct_fifth_preview_no_settle",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=100_000_000, cross=False, mode=1, settle=False,
                              pricing=1, builder=mk_builder(BUILDER, 50)),
        },
        # --- 3. Scaled pricing (pricing=2) ---
        {
            "id": "direct_scaled_mult_none_ignores_junk_payload",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=2, scale=2.0, multiplier=None, junk_multiplier=9.5),
        },
        {
            "id": "direct_scaled_mult_half_floors_second_at_one",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=2, scale=1.5, multiplier=0.5),
        },
        {
            "id": "direct_scaled_mult_two_splits_evenly",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=2, scale=1.5, multiplier=2.0),
        },
        {
            "id": "direct_scaled_negative_rate_floored_at_zero",
            "kind": "direct",
            "tracker": mk_tracker([mk_user(ALICE, mk_state(-0.002, -0.003), [], "deque", None)]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, settle=True,
                              pricing=2, scale=2.0, multiplier=1.5),
        },
        {
            "id": "direct_scaled_negative_mult_bypasses_discount",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=2, scale=1.0, multiplier=-0.5),
        },
        {
            "id": "direct_scaled_negative_scale_rebate",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=2, scale=-0.5, multiplier=2.0),
        },
        # --- 4. Trial paths (settle=false vs settle=true, all 3 pricing modes, negative prev leg) ---
        {
            "id": "direct_trial_preview_uses_previous_and_drops_builder",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0002, 0.0001, prev_cross=0.0010, prev_add=0.0005, trial=True),
                        [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=False, mode=1, settle=False,
                              pricing=1, builder=mk_builder(BUILDER, 50)),
        },
        {
            "id": "direct_trial_settle_positive_surcharge_std",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0003, 0.0001, prev_cross=0.0009, prev_add=0.0006, trial=True),
                        [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_trial_settle_negative_diff_clamped_zero",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0010, 0.0008, prev_cross=0.0004, prev_add=0.0002, trial=True),
                        [100], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, settle=True, pricing=0),
        },
        {
            "id": "direct_trial_settle_scaled_both_legs_and_builder",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0004, 0.0002, staked=10.0, prev_cross=0.0012, prev_add=0.0008, trial=True),
                        [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
                mk_user(BUILDER, mk_state(staked=100.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=False, mode=0, settle=True,
                              pricing=2, scale=1.25, multiplier=1.5,
                              builder=mk_builder(BUILDER, 20, [(25_000, SHARE1), (50_000, SHARE2)])),
        },
        {
            "id": "direct_trial_prev_negative_active_positive_settle",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0004, 0.0003, prev_cross=-0.0005, prev_add=-0.0002, trial=True),
                        [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_trial_prev_negative_preview",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0004, 0.0003, prev_cross=-0.0005, prev_add=-0.0002, trial=True),
                        [100], "deque", REF),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=False, mode=1, settle=False, pricing=1),
        },
        # --- 5. Volume window cutoffs & representation independence (Deque vs height-1 B-tree, empty, carry) ---
        {
            "id": "direct_disc_cutoff_ok_deque_15",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005), disc_ok_15, "deque", REF),
                mk_user(REF, mk_state(staked=100.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_disc_cutoff_ok_tree_15",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005), disc_ok_15, "tree", REF),
                mk_user(REF, mk_state(staked=100.0), [], "tree", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_disc_cutoff_exceeded_deque_15",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005), disc_drop_15, "deque", REF),
                mk_user(REF, mk_state(staked=100.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_disc_cutoff_exceeded_tree_15",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005), disc_drop_15, "tree", REF),
                mk_user(REF, mk_state(staked=100.0), [], "tree", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_ref_cutoff_ok_tree_15",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005, staked=10.0), ref_ok_15, "tree", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "tree", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True, pricing=0),
        },
        {
            "id": "direct_ref_cutoff_exceeded_tree_15_emits_some_zero",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005, staked=10.0), ref_drop_15, "tree", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "tree", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True, pricing=0),
        },
        {
            "id": "direct_empty_tree_null_root_ignores_len",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005, staked=10.0), [], "tree", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "tree", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True, pricing=0),
        },
        {
            "id": "direct_volume_carry_reports_across_all_three_helpers",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005, staked=100.0), [U64_MAX, 1, 5], "tree", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "tree", None),
                mk_user(BUILDER, mk_state(staked=100.0), [], "tree", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 10)),
        },
        # --- 6. Builder reward vs fallback to referral, empty vs nonempty shares ---
        {
            "id": "direct_builder_reward_overrides_referral_mode0",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 30, [(10_000, SHARE1)])),
        },
        {
            "id": "direct_builder_equal_stake_falls_back_to_referral",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005, staked=100.0, scale=0.5), [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
                mk_user(BUILDER, mk_state(staked=100.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 30)),
        },
        {
            "id": "direct_builder_mode1_skips_inc_discount_falls_back_to_spot_ref",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 30, [(15_000, SHARE1), (20_000, SHARE2)])),
        },
        {
            "id": "direct_builder_unknown_and_special_ref_zero_reward",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005, staked=10.0), [100], "deque", SPEC_FF),
                mk_user(SPEC_FF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True,
                              pricing=0, builder=mk_builder(UNKNOWN, 25)),
        },
        {
            "id": "direct_builder_on_rebate_skips_rewards",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=0, settle=True,
                              pricing=2, scale=-0.5, multiplier=1.0, builder=mk_builder(BUILDER, 40)),
        },
        {
            "id": "direct_negative_spot_ref_frac_emits_some_zero",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005), [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ], spot_ref_frac=-0.25),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        # --- 7. Overflow reports & finite/non-finite clamps ---
        {
            "id": "direct_debit_builder_carry_saturates_and_reports",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(1e15, 0.0, prev_cross=3e15, trial=True), [], "deque", None),
                mk_user(BUILDER, mk_state(staked=0.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 100)),
        },
        {
            "id": "direct_split_sub_overflow_settle_reports",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(1e15, 0.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=2, scale=1.0, multiplier=-0.5),
        },
        {
            "id": "direct_split_sub_overflow_preview_reports",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(1e15, 0.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=False,
                              pricing=2, scale=1.0, multiplier=-0.5),
        },
        {
            "id": "direct_builder_reward_clamp_i64max_finite",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0, staked=0.0, scale=1e300), [100], "deque", REF),
                mk_user(BUILDER, mk_state(staked=1000.0), [], "deque", None),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000, cross=True, mode=0, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 10)),
        },
        {
            "id": "direct_builder_reward_negative_scale_falls_back_to_ref",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0, staked=0.0, scale=-1e300), [100], "deque", REF),
                mk_user(BUILDER, mk_state(staked=1000.0), [], "deque", None),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000, cross=True, mode=0, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 10)),
        },
        {
            "id": "direct_ref_reward_clamp_i64max_finite",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0), [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ], spot_ref_frac=1e300),
            "request": mk_req(user=ALICE, notional=10_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_nonfinite_fee_product_becomes_zero",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(1e308, 0.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=1_000_000, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_trial_settle_std_add_hits_7a0",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0003, 0.0001, prev_cross=0.0009, prev_add=0.0006, trial=True),
                        [100], "deque", REF),
                mk_user(REF, mk_state(staked=1000.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=False, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_preview_std_negative_rebate",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0005, -0.0002), [100], "deque", REF),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=False, mode=1, settle=False, pricing=0),
        },
        {
            "id": "direct_preview_scaled_negative_scale",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=False,
                              pricing=2, scale=-0.5, multiplier=1.5),
        },
        {
            "id": "direct_preview_diverge_negative_notional",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=I64_MIN_U64, cross=True, mode=1, settle=False, pricing=0),
        },
        {
            "id": "direct_builder_charge_clamps_to_i64max",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, U64_MAX)),
        },
        {
            "id": "direct_split_clamp_outside_i64_settle",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(1e15, 0.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=2, scale=1.0, multiplier=-0.9),
        },
        {
            "id": "direct_split_clamp_outside_i64_preview",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(1e15, 0.0), [], "deque", None),
            ]),
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=False,
                              pricing=2, scale=1.0, multiplier=-0.9),
        },
        # --- 8. Diverging paths of 0x3c16680 ---
        {
            "id": "direct_diverge_negative_notional_after_volume_report",
            "kind": "direct",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0), [U64_MAX, 1], "deque", REF),
            ]),
            "request": mk_req(user=ALICE, notional=I64_MIN_U64, cross=True, mode=1, settle=True, pricing=0),
        },
        {
            "id": "direct_diverge_shares_capacity_overflow",
            "kind": "direct",
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 10, forged_len=1 << 59)),
        },
        {
            "id": "direct_diverge_shares_alloc_oom",
            "kind": "direct",
            "fail_alloc": True,
            "tracker": tr_std,
            "request": mk_req(user=ALICE, notional=10_000_000, cross=True, mode=1, settle=True,
                              pricing=0, builder=mk_builder(BUILDER, 10, [(10_000, SHARE1), (20_000, SHARE2)])),
        },
        # --- 9. Caller 0x3c11de0 (spot fill fee dispatch) ---
        {
            "id": "caller_fill_standard_unclassified",
            "kind": "caller_fill",
            "tracker": tr_std,
            "market": {
                "pairs": [[10, 0], [20, 0]],
                "fifth_tokens": [30],
                "fifth_layout": "tree",
                "classified_tokens": [40],
                "token_to_group": {"50": 1},
                "groups": {"1": {"multiplier": f64_hex(1.5), "status": 0, "aux_code": 0, "destination": DEST}},
                "scale": f64_hex(2.0),
            },
            "call": {
                "spot_index": 0, "notional": 10_000_000, "user": ALICE,
                "cross": True, "mode": 1, "settle": True, "builder": None,
            },
        },
        {
            "id": "caller_fill_fifth_btree",
            "kind": "caller_fill",
            "tracker": tr_std,
            "market": {
                "pairs": [[10, 0], [30, 0]],
                "fifth_tokens": [25, 30, 35],
                "fifth_layout": "tree",
                "classified_tokens": [],
                "token_to_group": {},
                "groups": {},
                "scale": f64_hex(2.0),
            },
            "call": {
                "spot_index": 1, "notional": 100_000_000, "user": ALICE,
                "cross": False, "mode": 1, "settle": True, "builder": None,
            },
        },
        {
            "id": "caller_fill_fifth_deque_binary_search",
            "kind": "caller_fill",
            "tracker": tr_std,
            "market": {
                "pairs": [[10, 0], [30, 0]],
                "fifth_tokens": [12, 25, 30, 42],
                "fifth_layout": "deque",
                "classified_tokens": [],
                "token_to_group": {},
                "groups": {},
                "scale": f64_hex(2.0),
            },
            "call": {
                "spot_index": 1, "notional": 100_000_000, "user": ALICE,
                "cross": True, "mode": 1, "settle": True, "builder": None,
            },
        },
        {
            "id": "caller_fill_scaled_classified_set_mult_none",
            "kind": "caller_fill",
            "tracker": tr_std,
            "market": {
                "pairs": [[40, 0]],
                "fifth_tokens": [],
                "fifth_layout": "tree",
                "classified_tokens": [40],
                "token_to_group": {},
                "groups": {},
                "scale": f64_hex(1.25),
            },
            "call": {
                "spot_index": 0, "notional": 10_000_000, "user": ALICE,
                "cross": True, "mode": 1, "settle": True, "builder": None,
            },
        },
        {
            "id": "caller_fill_scaled_single_entry_maps",
            "kind": "caller_fill",
            "tracker": tr_std,
            "market": {
                "pairs": [[50, 0]],
                "fifth_tokens": [],
                "fifth_layout": "tree",
                "classified_tokens": [],
                "token_to_group": {"50": 7},
                "groups": {"7": {"multiplier": f64_hex(2.0), "status": 0, "aux_code": 0, "destination": DEST}},
                "scale": f64_hex(1.5),
            },
            "call": {
                "spot_index": 0, "notional": 10_000_000, "user": ALICE,
                "cross": True, "mode": 0, "settle": True,
                "builder": mk_builder(BUILDER, 20, [(30_000, SHARE1)]),
            },
        },
        {
            "id": "caller_fill_scaled_hashed_multi_entry_maps",
            "kind": "caller_fill",
            "tracker": tr_std,
            "market": {
                "pairs": [[50, 0], [60, 0]],
                "fifth_tokens": [99],
                "fifth_layout": "deque",
                "classified_tokens": [88],
                "token_to_group": {"50": 7, "60": 8},
                "groups": {
                    "7": {"multiplier": f64_hex(0.5), "status": 0, "aux_code": 0, "destination": DEST},
                    "8": {"multiplier": f64_hex(2.5), "status": 1, "aux_code": 3, "destination": SHARE2},
                },
                "scale": f64_hex(1.5),
            },
            "call": {
                "spot_index": 1, "notional": 10_000_000, "user": ALICE,
                "cross": False, "mode": 1, "settle": True, "builder": None,
            },
        },
        {
            "id": "caller_fill_diverge_spot_index_oob",
            "kind": "caller_fill",
            "tracker": tr_std,
            "market": {
                "pairs": [[10, 0]],
                "fifth_tokens": [],
                "fifth_layout": "tree",
                "classified_tokens": [],
                "token_to_group": {},
                "groups": {},
                "scale": f64_hex(1.0),
            },
            "call": {
                "spot_index": 2, "notional": 10_000_000, "user": ALICE,
                "cross": True, "mode": 1, "settle": True, "builder": None,
            },
        },
        # --- 10. Caller 0x3c00900 (spot fee group preview) ---
        {
            "id": "caller_group_ok_single_entry_preview",
            "kind": "caller_group",
            "tracker": tr_std,
            "market": {
                "pairs": [],
                "fifth_tokens": [],
                "classified_tokens": [],
                "token_to_group": {},
                "groups": {"7": {"multiplier": f64_hex(2.0), "status": 1, "aux_code": 9, "destination": DEST}},
                "scale": f64_hex(1.5),
            },
            "call": {
                "group_id": 7, "extra_word": 0x12345678, "notional": 10_000_000,
                "user": ALICE, "mode": 1,
            },
        },
        {
            "id": "caller_group_ok_hashed_multi_entry_trial_prior",
            "kind": "caller_group",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.0002, 0.0001, prev_cross=0.0010, prev_add=0.0006, trial=True),
                        [100], "deque", REF),
                mk_user(REF, mk_state(staked=100.0), [], "deque", None),
            ]),
            "market": {
                "pairs": [],
                "fifth_tokens": [],
                "classified_tokens": [],
                "token_to_group": {},
                "groups": {
                    "7": {"multiplier": f64_hex(0.5), "status": 0, "aux_code": 0, "destination": SHARE1},
                    "8": {"multiplier": f64_hex(1.5), "status": 1, "aux_code": 5, "destination": DEST},
                },
                "scale": f64_hex(2.0),
            },
            "call": {
                "group_id": 8, "extra_word": 42, "notional": 10_000_000,
                "user": ALICE, "mode": 0,
            },
        },
        {
            "id": "caller_group_rejected_missing_code_4",
            "kind": "caller_group",
            "tracker": tr_std,
            "market": {
                "pairs": [],
                "fifth_tokens": [],
                "classified_tokens": [],
                "token_to_group": {},
                "groups": {
                    "7": {"multiplier": f64_hex(0.5), "status": 0, "aux_code": 0, "destination": DEST},
                    "8": {"multiplier": f64_hex(1.5), "status": 0, "aux_code": 0, "destination": SHARE1},
                },
                "scale": f64_hex(2.0),
            },
            "call": {
                "group_id": 99, "extra_word": 42, "notional": 10_000_000,
                "user": ALICE, "mode": 0,
            },
        },
        {
            "id": "caller_group_rejected_halted_status_2_after_quote",
            "kind": "caller_group",
            "tracker": mk_tracker([
                mk_user(ALICE, mk_state(0.001, 0.0005), [U64_MAX, 1], "deque", REF),
                mk_user(REF, mk_state(staked=100.0), [], "deque", None),
            ]),
            "market": {
                "pairs": [],
                "fifth_tokens": [],
                "classified_tokens": [],
                "token_to_group": {},
                "groups": {"7": {"multiplier": f64_hex(1.0), "status": 2, "aux_code": 11, "destination": DEST}},
                "scale": f64_hex(1.0),
            },
            "call": {
                "group_id": 7, "extra_word": 77, "notional": 10_000_000,
                "user": ALICE, "mode": 1,
            },
        },
    ]
    return cases


def verify_static(image):
    # 1. Exact .eh_frame FDE bounds & linear decode check.
    insn_counts = {}
    for entry, (start, end, name) in EXACT_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        rows = x.decode_range(image, start, end)
        insn_counts[entry] = len(rows)

    # 2. Pinned RELATIVE slots.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))

    # 3. Pinned panic/overflow Location records.
    for loc_va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(loc_va, rel)
        require(got_loc == expected_loc, "Location %#x: expected %r, got %r" % (loc_va, expected_loc, got_loc))

    # 4. Pinned rodata f64 constants.
    for va, expected_val in PINNED_RODATA_F64.items():
        got_val = struct.unpack("<d", raw_bytes(image, va, 8))[0]
        require(got_val == expected_val, "rodata f64 %#x: expected %r, got %r" % (va, expected_val, got_val))

    # 5. Verify exact direct E8 callers of 0x3c16680 across entire .text.
    text_va, text = image.text_bytes()
    callers = []
    pos = 0
    while True:
        idx = text.find(b"\xe8", pos)
        if idx == -1:
            break
        if idx + 5 <= len(text):
            rel32 = struct.unpack_from("<i", text, idx + 1)[0]
            va = text_va + idx
            if va + 5 + rel32 == FN_BREAKDOWN:
                callers.append((va, image.fde(va)))
        pos = idx + 1
    expected_callers = [
        (0x3C00A4C, (0x3C00900, 0x3C00BCE)),
        (0x3C11FCB, (0x3C11DE0, 0x3C12005)),
    ]
    require(callers == expected_callers, "direct E8 callers of 0x3c16680 changed: %r" % (callers,))

    # 6. Verify every surgical ELF mutant against exact ELF bytes AND GNU objdump disassembly.
    for patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant insn bytes mismatch at %#x (%s): got %s" % (insn_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if shutil.which("objdump") is not None:
            out = subprocess.check_output(
                [
                    "objdump", "-d", "-Mintel", "--insn-width=16",
                    "--start-address=%#x" % insn_va,
                    "--stop-address=%#x" % (insn_va + len(expected_bytes)),
                    str(x.BINARY),
                ],
                text=True,
                stderr=subprocess.DEVNULL,
            )
            prefix = "%x:" % insn_va
            matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
            require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x" % insn_va)
            hex_tokens = " ".join("%02x" % b for b in expected_bytes)
            require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (insn_va, matched[0]))

    return insn_counts


def run_rust_mutants():
    """Run all 12 surgical Rust mutants in an isolated temporary directory (never modifying worktree)."""
    with tempfile.TemporaryDirectory(prefix="re004-spot-breakdown-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        # Symlink all sibling crates in src/ except node115-fees, which we copy (excluding target/).
        for entry in (ROOT / "src").iterdir():
            if entry.name == "node115-fees":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_fees = tmp_src / "node115-fees"
        shutil.copytree(
            ROOT / "src" / "node115-fees",
            dst_fees,
            ignore=shutil.ignore_patterns("target"),
        )
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_fees / "Cargo.toml"

        def run_cargo():
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--test", "spot_fee_breakdown_115",
                    "--target-dir", str(target_dir),
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        base_rc, base_out = run_cargo()
        require(base_rc == 0 and "test result: ok." in base_out,
                "unmutated isolated Rust baseline failed (rc=%d):\n%s" % (base_rc, base_out))

        src_file = dst_fees / "src" / "spot_fee_breakdown.rs"
        original = src_file.read_text(encoding="utf-8")
        killed = []
        for name, target, replacement in RUST_MUTANTS:
            count = original.count(target)
            require(count == 1, "Rust mutant %s target matched %d times (expected 1)" % (name, count))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            src_file.write_text(original.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo()
            finally:
                src_file.write_text(original, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)
        return killed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        expected = model_case(case)
        require(actual == expected, "model mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], actual, expected))
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Representation-independence checks (height-1 B-tree vs wrapped VecDeque twins).
    by_id = {r["case"]["id"]: r["expected"] for r in results}
    require(by_id["direct_disc_cutoff_ok_deque_15"] == by_id["direct_disc_cutoff_ok_tree_15"],
            "deque vs tree mismatch at discount cutoff ok")
    require(by_id["direct_disc_cutoff_exceeded_deque_15"] == by_id["direct_disc_cutoff_exceeded_tree_15"],
            "deque vs tree mismatch at discount cutoff exceeded")
    require(by_id["direct_disc_cutoff_ok_deque_15"]["breakdown"]["debit"]
            < by_id["direct_disc_cutoff_exceeded_deque_15"]["breakdown"]["debit"],
            "discount cutoff did not change debit")
    require(by_id["direct_ref_cutoff_ok_tree_15"]["breakdown"]["referral"]["amount"] > 0,
            "referrer reward cutoff ok should be positive")
    require(by_id["direct_ref_cutoff_exceeded_tree_15_emits_some_zero"]["breakdown"]["referral"]
            == {"amount": 0, "recipient": REF},
            "referrer reward cutoff exceeded must still emit Some(0, referrer)")

    # Exact reachable-instruction completeness check for 0x3c16680:
    # Only 1 unreachable +inf builder-product zeroing insn (0x3c16c06) and 16 unwind landing-pad
    # insns (0x3c1734b..0x3c17390) remain unvisited -> 710/710 reachable instructions executed!
    b_start, b_end, _ = EXACT_FDES[FN_BREAKDOWN]
    b_insns = x.decode_range(image, b_start, b_end)
    unvisited_breakdown = sorted(r.va for r in b_insns if r.va not in seen_all)
    expected_unvisited = [0x3C16C06] + [r.va for r in b_insns if r.va >= 0x3C1734B]
    require(unvisited_breakdown == expected_unvisited,
            "unexpected unvisited instructions in 0x3c16680: %s" % [hex(v) for v in unvisited_breakdown])

    # OUT-buffer poison-independence check across all 65 vectors (0x00 and 0xCC vs default 0xA5).
    for poison_byte in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], out_fill=poison_byte)
            require(got == row["expected"],
                    "OUT poison 0x%02x changed result on %s" % (poison_byte, row["case"]["id"]))

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: each must alter at least one vector outcome.
    elf_killed = []
    for patch_va, old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            try:
                got, _, _ = emulate_case(image, case, patches=patch)
            except (x.Halt, x.EvidenceError, AssertionError, ValueError) as exc:
                got = {"status": "fault", "error": type(exc).__name__}
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic verification report.
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified" % (len(EXACT_FDES), len(EXACT_FDES)))
    print("direct_callers_0x3c16680: 0x3c00a4c (0x3c00900), 0x3c11fcb (0x3c11de0)")
    print("relative_slots: %d/%d verified; locations: %d/%d verified; rodata_f64: %d/%d verified"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(PINNED_LOCATIONS), len(PINNED_LOCATIONS),
             len(PINNED_RODATA_F64), len(PINNED_RODATA_F64)))
    print("vectors: %d (%d direct, %d caller_fill, %d caller_group), total_steps=%d, sha256=%s"
          % (len(results),
             sum(1 for r in results if r["case"]["kind"] == "direct"),
             sum(1 for r in results if r["case"]["kind"] == "caller_fill"),
             sum(1 for r in results if r["case"]["kind"] == "caller_group"),
             total_steps,
             vectors_sha))
    print("out_poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for entry, (start, end, name) in EXACT_FDES.items():
        hit = sum(1 for va in seen_all if start <= va < end)
        print("coverage: %#x %s %d/%d insns (%d B)" % (entry, name, hit, insn_counts[entry], end - start))
    print("elf_mutants: %d/%d KILLED" % (len(elf_killed), len(ELF_MUTANTS)))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
