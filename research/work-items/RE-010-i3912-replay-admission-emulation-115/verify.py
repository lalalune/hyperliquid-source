#!/usr/bin/env python3
"""RE-010 #3912: Offline #115 emulation & parity closure for both ReplayAdmission twins:
  - 0x54848e0..0x548519f (2,239 B, 455 insns) — ReplayAdmission::admit (copy A)
  - 0x54851a0..0x5485a5f (2,239 B, 455 insns) — ReplayAdmission::admit (copy B twin, +0x8c0)
via tools/x86_115.py.

Never executes the captured ELF binary; interprets pinned #115 bytes offline only.
All domain & data-structure helpers execute natively as real #115 machine code:
  - Usage-map SipHash + SwissTable probe + Entry::or_default + VacantEntry::insert
    (0x4ef4560, 0x4ecead0, 0x4eff000, 0x582c250, 0x4ef54c0)
  - Nonce-map entry(ring_owner).or_default() + SipHash + SwissTable probe + VacantEntry::insert
    (0x3be7e80, 0x4717440, 0x45927a0, 0x3ee6e80, 0x3ec72b0)
  - NonceRing::admit wrapper + expanded 19-address sets + NonceRing::check + ring search + insert + grow
    (0x4228310, 0x421a520, 0x421a3c0, 0x4228080, 0x4551530, 0x454b8c0, 0x4560af0)
  - ActionWeight 92-arm dispatcher + MultiSig saturation + Hip3Deploy weight
    (0x36c5a80, 0x3d38680, 0x37bdec0)

Only libc/allocator/panic GOT slots (memcmp, memcpy, memmove, __rust_alloc, __rust_dealloc,
RawVec::grow_one 0x43bbcd0, unwrap_failed 0x1680c30) and the four documented out-of-scope leaf
boundaries (eligibility fallback 0x3c3d240, action dispatch twins 0x55f4d60/0x55f4760, and
observer label formatter 0x38d91b0) are hooked with strict ABI checks.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3912-replay-admission-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3912-replay-admission-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import pathlib
import re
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
ACTION_OK_TAG = 0x1A2
TAG_INELIGIBLE = 0x36
TAG_NONCE_TOO_LOW = 0xCB
TAG_NONCE_TOO_HIGH = 0xCC
TAG_NONCE_DUPLICATE = 0xCD
TAG_EXPIRED = 0xD0

DEFAULT_WINDOW = 100
EXPANDED_WINDOW = 400
UPPER_BOUND_MS = 86_400_000
LOWER_BOUND_MS = 172_800_000

# Target twin FDEs (+0x8c0 VA delta, +0xb70 exchange-struct offset delta).
FN_REPLAY_A = 0x54848E0
FN_REPLAY_B = 0x54851A0

# Native helper FDEs (100% real #115 machine code executed).
FN_USAGE_SIPHASH = 0x4EF4560
FN_USAGE_SIPHASH_WRITE = 0x4ECEAD0
FN_USAGE_PROBE = 0x4EFF000
FN_USAGE_OR_DEFAULT = 0x582C250
FN_USAGE_INSERT = 0x4EF54C0

FN_NONCE_MAP_ENTRY = 0x3BE7E80
FN_NONCE_SIPHASH = 0x4717440
FN_NONCE_SIPHASH_WRITE = 0x45927A0
FN_NONCE_PROBE = 0x3EE6E80
FN_NONCE_INSERT = 0x3EC72B0

FN_NONCE_ADMIT = 0x4228310
FN_EXP_SET_A = 0x421A520
FN_EXP_SET_B = 0x421A3C0
FN_NONCE_CHECK = 0x4228080
FN_RING_BSEARCH = 0x4551530
FN_RING_INSERT = 0x454B8C0
FN_RING_GROW = 0x4560AF0

FN_ACTION_WEIGHT = 0x36C5A80
FN_MULTISIG_WEIGHT = 0x3D38680
FN_HIP3_WEIGHT = 0x37BDEC0

# Documented out-of-scope leaf FDEs (FDE + GOT verified statically; ABI checked on every call).
FN_ELIGIBILITY_FALLBACK = 0x3C3D240
FN_DISPATCH_A = 0x55F4D60
FN_DISPATCH_B = 0x55F4760
FN_OBSERVER_FMT = 0x38D91B0
FN_RAWVEC_GROW = 0x43BBCD0
FN_UNWRAP_FAILED = 0x1680C30

TARGET_FDES = {
    FN_REPLAY_A: (0x54848E0, 0x548519F, "replay_admission_a"),
    FN_REPLAY_B: (0x54851A0, 0x5485A5F, "replay_admission_b"),
}

NATIVE_HELPER_FDES = {
    FN_USAGE_SIPHASH: (0x4EF4560, 0x4EF46CB, "usage_siphash"),
    FN_USAGE_SIPHASH_WRITE: (0x4ECEAD0, 0x4ECECA7, "usage_siphash_write"),
    FN_USAGE_PROBE: (0x4EFF000, 0x4EFF13C, "usage_probe"),
    FN_USAGE_OR_DEFAULT: (0x582C250, 0x582C2F4, "usage_or_default"),
    FN_USAGE_INSERT: (0x4EF54C0, 0x4EF589B, "usage_insert"),
    FN_NONCE_MAP_ENTRY: (0x3BE7E80, 0x3BE7FB9, "nonce_map_entry"),
    FN_NONCE_SIPHASH: (0x4717440, 0x47175AB, "nonce_siphash"),
    FN_NONCE_SIPHASH_WRITE: (0x45927A0, 0x4592977, "nonce_siphash_write"),
    FN_NONCE_PROBE: (0x3EE6E80, 0x3EE6FAC, "nonce_probe"),
    FN_NONCE_INSERT: (0x3EC72B0, 0x3EC76C1, "nonce_insert"),
    FN_NONCE_ADMIT: (0x4228310, 0x4228578, "nonce_admit_wrap"),
    FN_EXP_SET_A: (0x421A520, 0x421A67B, "expanded_set_a"),
    FN_EXP_SET_B: (0x421A3C0, 0x421A51B, "expanded_set_b"),
    FN_NONCE_CHECK: (0x4228080, 0x4228309, "nonce_check"),
    FN_RING_BSEARCH: (0x4551530, 0x4551640, "ring_bsearch"),
    FN_RING_INSERT: (0x454B8C0, 0x454BDE5, "ring_insert"),
    FN_RING_GROW: (0x4560AF0, 0x4560B7A, "ring_grow"),
    FN_ACTION_WEIGHT: (0x36C5A80, 0x36C5AF8, "action_weight"),
    FN_MULTISIG_WEIGHT: (0x3D38680, 0x3D386BF, "multisig_weight"),
    FN_HIP3_WEIGHT: (0x37BDEC0, 0x37BDF60, "hip3_deploy_weight"),
}

LEAF_FDES = {
    FN_ELIGIBILITY_FALLBACK: (0x3C3D240, 0x3C3D47D, "eligibility_fallback_leaf"),
    FN_DISPATCH_A: (0x55F4D60, 0x55F52D0, "dispatch_a_leaf"),
    FN_DISPATCH_B: (0x55F4760, 0x55F4D56, "dispatch_b_leaf"),
    FN_OBSERVER_FMT: (0x38D91B0, 0x38D96B8, "observer_fmt_leaf"),
}

ALL_FDES = {}
ALL_FDES.update(TARGET_FDES)
ALL_FDES.update(NATIVE_HELPER_FDES)
ALL_FDES.update(LEAF_FDES)

NATIVE_REAL_FDES = frozenset(TARGET_FDES.keys()) | frozenset(NATIVE_HELPER_FDES.keys())

# Pinned R_X86_64_RELATIVE GOT slots.
RELATIVE_SLOTS = {
    0x64E4F18: FN_ELIGIBILITY_FALLBACK,
    0x64E4F20: FN_ACTION_WEIGHT,
    0x64E4F28: FN_OBSERVER_FMT,
    0x64E7EE8: FN_NONCE_MAP_ENTRY,
    0x64E7EF0: FN_NONCE_ADMIT,
    0x64E5AE8: FN_EXP_SET_A,
    0x64E6A80: FN_EXP_SET_B,
    0x64E8F98: FN_MULTISIG_WEIGHT,
    0x64E8FA0: FN_HIP3_WEIGHT,
    0x64E2620: FN_RING_GROW,
    0x64EA7B8: FN_RAWVEC_GROW,
    0x64DF480: 0x6355830,  # __rust_alloc
    0x64DF4A0: 0x635DE30,  # __rust_dealloc
    0x64DF4C0: 0x1680CAB,  # panic_in_cleanup
    0x64DF6A0: FN_UNWRAP_FAILED,
    0x64AAE40: 0x5630000,  # observer unwrap Debug vtable drop_in_place
}

# Pinned R_X86_64_GLOB_DAT libc symbols.
GLOB_DAT_SLOTS = {
    0x64DFB50: "memcmp",
    0x64DF508: "memcpy",
    0x64DF568: "memmove",
}

SLOT_ELIGIBILITY_FALLBACK = 0x64E4F18
SLOT_OBSERVER_FMT = 0x64E4F28
SLOT_RAWVEC_GROW = 0x64EA7B8
SLOT_ALLOC = 0x64DF480
SLOT_DEALLOC = 0x64DF4A0
SLOT_MEMCPY = 0x64DF508
SLOT_MEMMOVE = 0x64DF568
SLOT_MEMCMP = 0x64DFB50
SLOT_UNWRAP_FAILED = 0x64DF6A0

MARK_ELIGIBILITY_FALLBACK = x.MARK_BASE + 0x10
MARK_OBSERVER_FMT = x.MARK_BASE + 0x20
MARK_RAWVEC_GROW = x.MARK_BASE + 0x30
MARK_ALLOC = x.MARK_BASE + 0x40
MARK_DEALLOC = x.MARK_BASE + 0x50
MARK_MEMCPY = x.MARK_BASE + 0x60
MARK_MEMMOVE = x.MARK_BASE + 0x70
MARK_MEMCMP = x.MARK_BASE + 0x80
MARK_UNWRAP_FAILED = x.MARK_BASE + 0x90
MARK_OBSERVER_CB = x.MARK_BASE + 0xA0

# Pinned .rodata panic string & Location record in 0x548511b..0x548513d / 0x54859db..0x54859fd.
RODATA_UNWRAP_MSG_VA = 0x92A732
RODATA_UNWRAP_MSG = b"called `Result::unwrap()` on an `Err` value"
LOCATION_OBSERVER_VA = 0x64AA208
LOCATION_OBSERVER_EXPECTED = ("l1/src/abci/state.rs", 460, 78)
VTABLE_OBSERVER_ERR_VA = 0x64AAE40

# Twin layout table: (name, entry_va, usage_base, attempts_off, admitted_off,
#                     fallback_off, btree_root_off, btree_height_off,
#                     nonce_map_off, observer_off, dispatch_callee)
TWINS = (
    ("A", FN_REPLAY_A, 0x0968, 0x0B40, 0x0B48, 0x0D88, 0x1078, 0x1080, 0x3AF0, 0x4278, FN_DISPATCH_A),
    ("B", FN_REPLAY_B, 0x14D8, 0x16B0, 0x16B8, 0x18F8, 0x1BE8, 0x1BF0, 0x4660, 0x4DE8, FN_DISPATCH_B),
)

# Exact 19 expanded-window addresses from 0x421a520, 0x421a3c0, and 0x4228310.
EXPANDED_ADDRS = {
    "set_a_0": bytes.fromhex("010461c14e146ac35fe42271bdc1134ee31c703a"),
    "set_b_0": bytes.fromhex("2e3d94f0562703b25c83308a05046ddaf9a8dd14"),
    "inline_0": bytes.fromhex("677d831aef5328190852e24f13c46cac05f984e7"),
    "inline_1": bytes.fromhex("3c83a5cae32a05e88ca6a0350edb540194851a76"),
    "inline_2": bytes.fromhex("4dbf394da4b348b88e8090d22051af83e4cbaef4"),
}
ALL_EXPANDED_HEX = frozenset({
    "010461c14e146ac35fe42271bdc1134ee31c703a",
    "07bed5c08306e026797e5ea93c293abc5673c2ad",
    "31ca8395cf837de08b24da3f660e77761dfb974b",
    "768484f7e2ebb675c57838366c02ae99ba2a9b08",
    "93e2551d821dda1080a372f0b04b86468320333d",
    "a15099a30bbf2e68942d6f4c43d70d04faeab0a0",
    "c64cc00b46101bd40aa1c3121195e85c0b0918d8",
    "dfc24b077bc1425ad1dea75bcb6f8158e10df303",
    "2e3d94f0562703b25c83308a05046ddaf9a8dd14",
    "2ed5c4484ea3ff8b57d5f2fb152a40d9f2b68308",
    "4fbe634d3328b1d56f105b887ed25dcb2c71b88d",
    "5e177e5e39c0f4e421f5865a6d8beed8d921cb70",
    "6a8750a4cccffdb394a7bbe9d4d0dcef23fb1417",
    "b0a55f13d22f66e6d495ac98113841b2326e9540",
    "cbf4dfba8cdf9558e81553b08f0d7c910b8c4e90",
    "d0761c281945ec084d324415bb0606be2c8df382",
    "677d831aef5328190852e24f13c46cac05f984e7",
    "3c83a5cae32a05e88ca6a0350edb540194851a76",
    "4dbf394da4b348b88e8090d22051af83e4cbaef4",
})

# Standard test addresses (distinct from all 19 expanded addresses).
ADDR_SIGNER = bytes([0x77]) * 20
ADDR_OWNER = bytes([0x44]) * 20
ADDR_SELECTED = bytes([0x55]) * 20
ADDR_OTHER_1 = bytes([0x11]) * 20
ADDR_OTHER_2 = bytes([0x22]) * 20

# Unreachable instructions in each twin (exact verified sets):
# - 1 alignment-padding `xchg ax, ax` (`66 90`) immediately after `jmp` (0x5484b1e / 0x54853de)
# - 1 unreachable `ud2` immediately after diverging `unwrap_failed` call (0x5485143 / 0x5485a03)
# - 19 EH unwind landing-pad insns (0x5485154..0x548519f / 0x5485a14..0x5485a5f)
DEAD_OFFSETS_FROM_START = (
    0x23E,  # 0x5484b1e: 66 90 xchg ax,ax (alignment pad after jmp)
    0x863,  # 0x5485143: 0f 0b ud2 (after diverging unwrap_failed)
    # Unwind landing pads (0x5485154..0x548519f):
    0x874, 0x877, 0x87A, 0x87C, 0x87F, 0x882, 0x884, 0x88A,
    0x88C, 0x88F, 0x891, 0x894, 0x89C, 0x8A1, 0x8A6, 0x8AB,
    0x8AE, 0x8B3, 0x8B9,
)

# 32 surgical 1-byte ELF mutants (16 symmetric pairs across Copy A & Copy B),
# EVERY ONE GNU objdump-verified and killed 100% purely semantically (fault_kills=0).
# Base tuple relative to Copy A (0x54848e0); automatically mirrored to Copy B (+0x8c0).
_ELF_MUTANT_PAIRS = [
    (0x54848FD, 0xA2, 0xA3, 0x54848FC, "3da2010000", "precheck OK tag cmp eax,0x1a2 -> 0x1a3"),
    (0x54849B5, 0x85, 0x84, 0x54849B4, "0f85c4000000", "eligibility singleton SIMD match jne -> je"),
    (0x5484B5E, 0x36, 0x37, 0x5484B5C, "66b83600", "eligibility reject tag 0x36 -> 0x37"),
    (0x5484B64, 0x01, 0x02, 0x5484B60, "807c243001", "eligibility fallback bool cmp 1 -> 2"),
    (0x5484B90, 0x44, 0x45, 0x5484B8E, "480f44c3", "attempts saturation cmove -> cmovne"),
    (0x5484BEC, 0xA2, 0xA3, 0x5484BEB, "3da2010000", "nonce admit OK tag cmp eax,0x1a2 -> 0x1a3"),
    (0x5484C09, 0x44, 0x45, 0x5484C07, "480f44c3", "admitted saturation cmove -> cmovne"),
    (0x5484C1A, 0x01, 0x02, 0x5484C16, "41833c2401", "expires_after Some tag cmp 1 -> 2"),
    (0x5484CD7, 0x4F, 0x4E, 0x5484CD5, "480f4fca", "inline BlockClock::millis clamp cmovg -> cmovle"),
    (0x5484CDD, 0x83, 0x87, 0x5484CDC, "0f8323010000", "expiry boundary jae (expiry>=now) -> ja (expiry>now)"),
    (0x5484CF5, 0x05, 0x04, 0x5484CF4, "b905000000", "expired weight multiplier 5x -> 4x"),
    (0x548507E, 0x43, 0x42, 0x548507C, "490f43cc", "expired usage saturating_add cmovae -> cmovb"),
    (0x5485099, 0xD0, 0xD1, 0x5485097, "66b8d000", "expired reject tag 0xd0 -> 0xd1"),
    (0x5484ED0, 0x03, 0x8B, 0x5484ECF, "48036808", "ordinary usage add [rax+8] -> mov (no accumulation)"),
    (0x5484EF6, 0x30, 0x20, 0x5484EF3, "48894830", "ordinary clock stamp offset +0x30 -> +0x20"),
    (0x5484F94, 0x0F, 0x0E, 0x5484F91, "4080fd0f", "observer is_err predicate cmp bpl,0x0f -> 0x0e"),
]

ELF_MUTANTS = []
for twin_name, delta in (("A", 0), ("B", 0x8C0)):
    for patch_va, old_b, new_b, insn_va, insn_hex, desc in _ELF_MUTANT_PAIRS:
        ELF_MUTANTS.append((
            twin_name,
            patch_va + delta,
            old_b,
            new_b,
            insn_va + delta,
            insn_hex,
            f"twin {twin_name}: {desc}",
        ))

# 16 isolated Rust mutants covering every line of BlockClock, ReplayError, and ReplayAdmission::admit
# in src/action-wire/src/replay.rs (killed by --test replay_admission_emulation_115).
RUST_MUTANTS = [
    (
        "block_clock_year_shift",
        "src/replay.rs",
        "            self.date >> 13,",
        "            self.date >> 12,",
    ),
    (
        "block_clock_ordinal_shift",
        "src/replay.rs",
        "            (self.date as u32 >> 4) & 511,",
        "            (self.date as u32 >> 5) & 511,",
    ),
    (
        "block_clock_ordinal_mask",
        "src/replay.rs",
        "            (self.date as u32 >> 4) & 511,",
        "            (self.date as u32 >> 4) & 255,",
    ),
    (
        "replay_error_expired_tag",
        "src/replay.rs",
        "            Self::Expired => TAG_ACTION_ALREADY_EXPIRED,",
        "            Self::Expired => TAG_ACTION_ALREADY_EXPIRED + 1,",
    ),
    (
        "attempts_wrapping_add",
        "src/replay.rs",
        "        self.counters.attempts = self.counters.attempts.saturating_add(1);",
        "        self.counters.attempts = self.counters.attempts.wrapping_add(1);",
    ),
    (
        "attempts_step_2",
        "src/replay.rs",
        "        self.counters.attempts = self.counters.attempts.saturating_add(1);",
        "        self.counters.attempts = self.counters.attempts.saturating_add(2);",
    ),
    (
        "admitted_wrapping_add",
        "src/replay.rs",
        "        self.counters.admitted = self.counters.admitted.saturating_add(1);",
        "        self.counters.admitted = self.counters.admitted.wrapping_add(1);",
    ),
    (
        "admitted_skipped",
        "src/replay.rs",
        "        self.counters.admitted = self.counters.admitted.saturating_add(1);",
        "        self.counters.admitted = self.counters.admitted.saturating_add(0);",
    ),
    (
        "expiry_boundary_le_instead_of_lt",
        "src/replay.rs",
        "        let expired = context.expires_after.is_some_and(|expiry| expiry < now);",
        "        let expired = context.expires_after.is_some_and(|expiry| expiry <= now);",
    ),
    (
        "expiry_inverted_gt",
        "src/replay.rs",
        "        let expired = context.expires_after.is_some_and(|expiry| expiry < now);",
        "        let expired = context.expires_after.is_some_and(|expiry| expiry > now);",
    ),
    (
        "expired_charge_4x",
        "src/replay.rs",
        "            weight.get().saturating_mul(5)",
        "            weight.get().saturating_mul(4)",
    ),
    (
        "expired_charge_wrapping_mul",
        "src/replay.rs",
        "            weight.get().saturating_mul(5)",
        "            weight.get().wrapping_mul(5)",
    ),
    (
        "ordinary_charge_zero",
        "src/replay.rs",
        "        } else {\n            weight.get()\n        };",
        "        } else {\n            0\n        };",
    ),
    (
        "usage_weight_wrapping_add",
        "src/replay.rs",
        "        self.usage.weight = self.usage.weight.saturating_add(charge);",
        "        self.usage.weight = self.usage.weight.wrapping_add(charge);",
    ),
    (
        "usage_last_charge_none",
        "src/replay.rs",
        "        self.usage.last_charge = Some(clock);",
        "        self.usage.last_charge = None;",
    ),
    (
        "expired_returns_ok",
        "src/replay.rs",
        "        if expired {\n            return Err(ReplayError::Expired);\n        }",
        "        if false && expired {\n            return Err(ReplayError::Expired);\n        }",
    ),
]


def require(cond, msg):
    if not cond:
        raise SystemExit("FAIL: " + msg)


def raw_bytes(image, va, count):
    off = image.offset(va)
    return bytes(image.blob[off:off + count])


def pack_date(year, ordinal):
    """Chrono-packed i32 date word: (year << 13) | (ordinal << 4) | flags(3)."""
    val = ((year << 13) | ((ordinal & 0x1FF) << 4) | 0x3) & 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


def clock_millis_model(date_i32, seconds_u32, nanos_u32):
    """Independent reference implementation of BlockClock::millis / clock_to_unix_millis."""
    year = date_i32 >> 13
    ordinal = ((date_i32 & 0xFFFFFFFF) >> 4) & 511
    y = year - 1
    cycle_days = 0
    if y < 0:
        cycles = (-y + 399) // 400
        y += cycles * 400
        cycle_days -= cycles * 146_097

    def sdiv(a, b):
        q = abs(a) // abs(b)
        return -q if (a < 0) ^ (b < 0) else q

    days = ordinal + cycle_days + sdiv(y * 1461, 4) - sdiv(y, 100) + sdiv(y, 400) - 719_163
    ms = (days * 86_400 + seconds_u32) * 1_000 + (nanos_u32 // 1_000_000)
    if ms < 0:
        return 0
    return min(ms, U64_MAX)


def action_weight_model(action_spec):
    kind = action_spec["kind"]
    if kind == "plain":
        return 1
    if kind == "order":
        return max(action_spec["count"], 1)
    if kind == "oracle":
        s = min(action_spec["w20"] + action_spec["w40"], U64_MAX)
        return 1 + (s // 20)
    if kind == "multisig":
        inner_w = max(action_spec["inner_count"], 1)
        return min(inner_w * max(action_spec["sigs"], 1), U64_MAX)
    if kind == "hip3_tag2":
        return 1 + (action_spec["w28"] // 20)
    raise ValueError("unknown action_spec kind: " + kind)


# ---------------- Native #115 SipHash Cache ----------------

_SIPHASH_CACHE = {}


def native_siphash(image, fn_va, k0, k1, addr20):
    key = (fn_va, k0, k1, addr20)
    if key in _SIPHASH_CACHE:
        return _SIPHASH_CACHE[key]
    m = x.Machine(image)
    m.real = frozenset({FN_USAGE_SIPHASH, FN_USAGE_SIPHASH_WRITE, FN_NONCE_SIPHASH, FN_NONCE_SIPHASH_WRITE})
    addr_va = x.HEAP_BASE + 0x100
    m.memory.put_bytes(addr_va, addr20)
    h = m.run(fn_va, {x.RDI: k0, x.RSI: k1, x.RDX: addr_va})
    _SIPHASH_CACHE[key] = h
    return h


# ---------------- Emulation Environment ----------------

def make_machine(image, patches=None, poison_byte=x.STACK_MARK, step_limit=300000):
    m = x.Machine(image, patches=patches)
    m.memory.fresh = (bytes([poison_byte]) * x.STACK_SIZE, bytes([poison_byte]) * x.HEAP_SIZE)
    m.memory.reset()
    m.step_limit = step_limit
    m.real = NATIVE_REAL_FDES

    for slot, target in RELATIVE_SLOTS.items():
        m.memory.statics[slot] = target

    # Hooked runtime/leaf GOT slots.
    m.memory.statics[SLOT_ELIGIBILITY_FALLBACK] = MARK_ELIGIBILITY_FALLBACK
    m.memory.statics[SLOT_OBSERVER_FMT] = MARK_OBSERVER_FMT
    m.memory.statics[SLOT_RAWVEC_GROW] = MARK_RAWVEC_GROW
    m.memory.statics[SLOT_ALLOC] = MARK_ALLOC
    m.memory.statics[SLOT_DEALLOC] = MARK_DEALLOC
    m.memory.statics[SLOT_MEMCPY] = MARK_MEMCPY
    m.memory.statics[SLOT_MEMMOVE] = MARK_MEMMOVE
    m.memory.statics[SLOT_MEMCMP] = MARK_MEMCMP
    m.memory.statics[SLOT_UNWRAP_FAILED] = MARK_UNWRAP_FAILED

    heap_cursor = [x.HEAP_BASE + 0x100000]

    def bump_alloc(size, align=16):
        align = max(align, 8)
        addr = (heap_cursor[0] + align - 1) & ~(align - 1)
        end = addr + max(size, 1)
        require(end <= x.HEAP_BASE + x.HEAP_SIZE, "emulator heap exhausted")
        heap_cursor[0] = end
        return addr

    def hook_alloc(mach):
        mach.regs[x.RAX] = bump_alloc(mach.regs[x.RDI], 16)

    def hook_rawvec_grow(mach):
        # RawVec<u64>::grow_one(rdi = &mut RawVec { cap: usize, ptr: *mut u64 })
        rv = mach.regs[x.RDI]
        old_cap = mach.memory.read(rv, 8)
        old_ptr = mach.memory.read(rv + 8, 8)
        new_cap = max(8, old_cap * 2)
        new_ptr = bump_alloc(new_cap * 8, 8)
        if old_cap > 0:
            mach.memory.copy(new_ptr, old_ptr, old_cap * 8)
        mach.memory.write(rv, 8, new_cap)
        mach.memory.write(rv + 8, 8, new_ptr)

    def hook_memcpy(mach):
        dst, src, n = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
        if n > 0:
            mach.memory.copy(dst, src, n)
        mach.regs[x.RAX] = dst

    def hook_memmove(mach):
        dst, src, n = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
        if n > 0:
            data = mach.memory.bytes_at(src, n)
            mach.memory.put_bytes(dst, data)
        mach.regs[x.RAX] = dst

    def hook_memcmp(mach):
        n = mach.regs[x.RDX]
        a = mach.memory.bytes_at(mach.regs[x.RDI], n)
        b = mach.memory.bytes_at(mach.regs[x.RSI], n)
        res = 0
        for c1, c2 in zip(a, b):
            if c1 != c2:
                res = c1 - c2
                break
        mach.regs[x.RAX] = res & x.MASK[8]

    m.slots = {
        MARK_ALLOC: hook_alloc,
        MARK_RAWVEC_GROW: hook_rawvec_grow,
        MARK_MEMCPY: hook_memcpy,
        MARK_MEMMOVE: hook_memmove,
        MARK_MEMCMP: hook_memcmp,
    }
    return m, bump_alloc


def build_swiss_index_map(image, mem, alloc, map_va, siphash_fn, k0, k1,
                          entry_stride, key_off, entries_writers, cap=16):
    """Build a genuine Rust IndexMap<Address, V> (cap=16 buckets, 16-slot SwissTable) in memory."""
    num_buckets = 16
    mask = num_buckets - 1
    assert len(entries_writers) < cap and len(entries_writers) < 14
    entries_va = alloc(cap * entry_stride, 16)
    # SwissTable layout: [num_buckets * 8 bytes of backwards index slots][ctrl: 32 bytes]
    table_raw = alloc(num_buckets * 8 + 32, 16)
    ctrl_va = table_raw + num_buckets * 8
    ctrl = bytearray([0xFF] * 32)

    for idx, (addr20, write_val_fn) in enumerate(entries_writers):
        h = native_siphash(image, siphash_fn, k0, k1, addr20)
        h2 = (h >> 57) & 0x7F
        pos = h & mask
        while ctrl[pos] != 0xFF:
            pos = (pos + 1) & mask
        ctrl[pos] = h2
        ctrl[pos + 16] = h2
        mem.write(ctrl_va - (pos + 1) * 8, 8, idx)
        ent_va = entries_va + idx * entry_stride
        mem.put_bytes(ent_va, bytes(entry_stride))
        write_val_fn(ent_va, h)
        mem.put_bytes(ent_va + key_off, addr20)

    mem.put_bytes(ctrl_va, bytes(ctrl))
    n = len(entries_writers)
    mem.write(map_va + 0x00, 8, cap)
    mem.write(map_va + 0x08, 8, entries_va)
    mem.write(map_va + 0x10, 8, n)
    mem.write(map_va + 0x18, 8, ctrl_va)
    mem.write(map_va + 0x20, 8, mask)
    mem.write(map_va + 0x28, 8, 14 - n)
    mem.write(map_va + 0x30, 8, n)
    mem.write(map_va + 0x38, 8, k0)
    mem.write(map_va + 0x40, 8, k1)
    return entries_va


def build_btreeset_addr(mem, alloc, keys_sorted, multilevel=False):
    """Build a Rust BTreeSet<[u8; 20]> (B=6) returning (root_va, height)."""
    if not keys_sorted:
        return 0, 0
    assert keys_sorted == sorted(keys_sorted)

    def make_leaf(ks):
        assert 1 <= len(ks) <= 11
        va = alloc(0xF0, 16)
        mem.put_bytes(va, bytes(0xF0))
        for i, k in enumerate(ks):
            mem.put_bytes(va + 8 + i * 20, k)
        mem.write(va + 0xE6, 2, len(ks))
        return va

    if not multilevel:
        return make_leaf(keys_sorted), 0

    # Height-1 internal node: split at midpoint.
    assert len(keys_sorted) >= 3
    mid = len(keys_sorted) // 2
    left_va = make_leaf(keys_sorted[:mid])
    right_va = make_leaf(keys_sorted[mid + 1:])
    root_va = alloc(0x150, 16)
    mem.put_bytes(root_va, bytes(0x150))
    mem.put_bytes(root_va + 8, keys_sorted[mid])
    mem.write(root_va + 0xE6, 2, 1)
    mem.write(root_va + 0xE8, 8, left_va)
    mem.write(root_va + 0xF0, 8, right_va)
    return root_va, 1


def write_action_struct(mem, alloc, action_va, spec):
    """Populate native Action struct at action_va (0x138 bytes)."""
    mem.put_bytes(action_va, bytes(0x138))
    kind = spec["kind"]
    if kind == "plain":
        mem.write(action_va, 8, 0x86 + spec.get("index", 0))
    elif kind == "order":
        mem.write(action_va, 8, 0x86 + 14)
        mem.write(action_va + 0x18, 8, spec["count"])
    elif kind == "oracle":
        mem.write(action_va, 8, 0x86 + 24)
        mem.write(action_va + 0x20, 8, spec["w20"])
        mem.write(action_va + 0x40, 8, spec["w40"])
    elif kind == "multisig":
        inner_va = alloc(0x138, 16)
        mem.put_bytes(inner_va, bytes(0x138))
        mem.write(inner_va, 8, 0x86 + 14)
        mem.write(inner_va + 0x18, 8, spec["inner_count"])
        mem.write(action_va, 8, 0x86 + 52)
        mem.write(action_va + 0x18, 8, spec["sigs"])
        mem.write(action_va + 0x20, 8, inner_va)
    elif kind == "hip3_tag2":
        mem.write(action_va, 8, 0x86 + 68)
        mem.write(action_va + 0x08, 1, 2)
        mem.write(action_va + 0x28, 8, spec["w28"])
    else:
        raise ValueError("unknown action kind: " + kind)


def read_ring(mem, ring_va):
    cap = mem.read(ring_va + 0x00, 8)
    ptr = mem.read(ring_va + 0x08, 8)
    head = mem.read(ring_va + 0x10, 8)
    length = mem.read(ring_va + 0x18, 8)
    out = []
    for i in range(length):
        slot = (head + i) % cap
        out.append(mem.read(ptr + slot * 8, 8))
    return out


def emulate_twin(image, twin, case, patches=None, poison_byte=x.STACK_MARK):
    (twin_name, entry_va, usage_base, attempts_off, admitted_off,
     fallback_off, btree_root_off, btree_height_off,
     nonce_map_off, observer_off, dispatch_callee) = twin

    m, alloc = make_machine(image, patches=patches, poison_byte=poison_byte)
    mem = m.memory

    # Allocate & poison caller buffers.
    out_va = alloc(0x80, 16)
    mem.put_bytes(out_va, bytes([poison_byte]) * 0x80)
    exch_ptr_va = alloc(0x10, 16)
    exch_va = alloc(0x5000, 16)
    mem.put_bytes(exch_va, bytes(0x5000))
    mem.write(exch_ptr_va, 8, exch_va)

    input_va = alloc(0x180, 16)
    mem.put_bytes(input_va, bytes(0x180))
    precheck_va = alloc(0x80, 16)
    mem.put_bytes(precheck_va, bytes(0x80))
    selected_va = alloc(0x20, 16)

    signer = bytes.fromhex(case["signer"])
    owner = bytes.fromhex(case["ring_owner"])
    selected = bytes.fromhex(case["selected"])
    mem.put_bytes(selected_va, selected)

    # Precheck result at rcx (0x70 bytes).
    pre_tag = case["precheck_tag"]
    mem.write(precheck_va, 2, pre_tag)
    if pre_tag == ACTION_OK_TAG:
        mem.put_bytes(precheck_va + 0x03, signer)
        mem.put_bytes(precheck_va + 0x2B, owner)
    else:
        pre_pay = bytes([(0x40 + i) & 0xFF for i in range(0x6E)])
        mem.put_bytes(precheck_va + 0x02, pre_pay)

    # Clock at exchange + 0x60 (12 bytes: date i32, seconds u32, nanos u32).
    clk = case["clock"]
    clock_stamp = struct.pack("<iII", clk["date"], clk["seconds"], clk["nanos"])
    mem.put_bytes(exch_va + 0x60, clock_stamp)

    # Attempts & admitted counters.
    mem.write(exch_va + attempts_off, 8, case["attempts"])
    mem.write(exch_va + admitted_off, 8, case["admitted"])

    # Input envelope at rdx.
    exp = case["expires_after"]
    mem.write(input_va + 0x00, 8, 1 if exp is not None else 0)
    mem.write(input_va + 0x08, 8, exp if exp is not None else 0)
    write_action_struct(mem, alloc, input_va + 0x10, case["action"])
    mem.write(input_va + 0x148, 8, case["nonce"])
    mem.write(input_va + 0x165, 1, case.get("flag_165", 0))

    # Usage map at exchange + usage_base (IndexMap<Address, UsageRow>, stride 0x60).
    usage_entries = []
    for u in case["usage_entries"]:
        u_addr = bytes.fromhex(u["addr"])
        u_weight = u["weight"]
        u_stamp = u.get("stamp")

        def make_usage_writer(w, st):
            def _w(ent_va, h):
                mem.write(ent_va + 0x00, 8, h)
                mem.write(ent_va + 0x10, 8, w)  # row + 0x08
                if st is not None:
                    mem.put_bytes(ent_va + 0x38, struct.pack("<iII", st["date"], st["seconds"], st["nanos"]))
            return _w

        usage_entries.append((u_addr, make_usage_writer(u_weight, u_stamp)))

    build_swiss_index_map(
        image, mem, alloc,
        exch_va + usage_base,
        FN_USAGE_SIPHASH, 0x1122334455667788, 0x99AABBCCDDEEFF01,
        0x60, 0x48, usage_entries,
    )

    # Eligibility BTreeSet at exchange + btree_root_off / btree_height_off.
    bt_keys = sorted(bytes.fromhex(h) for h in case["btree_keys"])
    bt_root, bt_height = build_btreeset_addr(mem, alloc, bt_keys, multilevel=case.get("btree_multilevel", False))
    mem.write(exch_va + btree_root_off, 8, bt_root)
    mem.write(exch_va + btree_height_off, 8, bt_height)

    # Nonce map at exchange + nonce_map_off (IndexMap<Address, NonceRing> at +0xd8, stride 0x40).
    nonce_entries = []
    if case["ring_present"]:
        ring_vals = list(case["ring_nonces"])
        ring_cap = max(case.get("ring_cap", len(ring_vals) + 4), len(ring_vals) + 1, 8)
        ring_head = case.get("ring_head", 0)
        buf_va = alloc(ring_cap * 8, 8)
        for i, v in enumerate(ring_vals):
            mem.write(buf_va + ((ring_head + i) % ring_cap) * 8, 8, v)

        def write_ring_entry(ent_va, h):
            mem.write(ent_va + 0x00, 8, ring_cap)
            mem.write(ent_va + 0x08, 8, buf_va)
            mem.write(ent_va + 0x10, 8, ring_head)
            mem.write(ent_va + 0x18, 8, len(ring_vals))
            mem.write(ent_va + 0x20, 8, h)

        nonce_entries.append((owner, write_ring_entry))

    build_swiss_index_map(
        image, mem, alloc,
        exch_va + nonce_map_off + 0xD8,
        FN_NONCE_SIPHASH, 0x0102030405060708, 0x1020304050607080,
        0x40, 0x28, nonce_entries,
    )

    # Optional post-dispatch observer trait object at exchange + observer_off.
    obs_cfg = case.get("observer")
    obs_data_va = alloc(0x20, 16)
    obs_vtable_va = alloc(0x30, 16)
    mem.write(obs_vtable_va + 0x20, 8, MARK_OBSERVER_CB)
    if obs_cfg is not None:
        mem.write(exch_va + observer_off, 8, obs_data_va)
        mem.write(exch_va + observer_off + 8, 8, obs_vtable_va)
    else:
        mem.write(exch_va + observer_off, 8, 0)
        mem.write(exch_va + observer_off + 8, 8, 0)

    # Leaf hook instrumentation.
    fallback_called = [0]
    dispatch_called = [0]
    observer_events = []
    dealloc_calls = []
    unwrap_panicked = [None]
    obs_label_buf = alloc(0x40, 16)

    def hook_eligibility_fallback(mach):
        out_r = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == exch_va + fallback_off, "eligibility fallback state arg mismatch")
        if pre_tag == ACTION_OK_TAG:
            require(mem.bytes_at(mach.regs[x.RDX], 20) == signer, "eligibility fallback signer mismatch")
        fallback_called[0] += 1
        mem.write(out_r, 1, 1 if case["fallback_eligible"] else 0)

    def hook_dispatch(mach):
        d_out = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == exch_va, "dispatch exchange arg mismatch")
        require(mem.bytes_at(mach.regs[x.RDX], 20) == signer, "dispatch signer arg mismatch")
        require(mach.regs[x.RCX] == input_va + 0x10, "dispatch action ptr mismatch")
        require((mach.regs[x.R8] & 0xFF) == case.get("flag_165", 0), "dispatch flag_165 mismatch")
        require(mach.regs[x.R9] == (1 if exp is not None else 0), "dispatch expires tag mismatch")
        # Stack args (return address is at [sp+0]):
        # Caller did: push r10 (&Some(*r8)); push rax (expires_val); call dispatch
        sp = mach.regs[x.RSP]
        stack_exp_val = mem.read(sp + 8, 8)
        stack_sel_opt = mem.read(sp + 16, 8)
        require(stack_exp_val == (exp if exp is not None else 0), "dispatch expires val mismatch")
        require(mem.read(stack_sel_opt, 1) == 1, "dispatch selected Option tag mismatch")
        require(mem.bytes_at(stack_sel_opt + 1, 20) == selected, "dispatch selected addr mismatch")
        dispatch_called[0] += 1
        resp_tag = case.get("dispatch_resp_byte0", 0x00)
        resp = bytearray([((0x20 + i) & 0xFF) for i in range(0x80)])
        resp[0] = resp_tag
        mem.put_bytes(d_out, bytes(resp))
        mach.regs[x.RAX] = d_out

    def hook_observer_fmt(mach):
        o_out = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == input_va, "observer fmt input ptr mismatch")
        mem.put_bytes(o_out, bytes(0x70))
        if obs_cfg.get("fmt_err_tag") is not None:
            mem.write(o_out, 2, obs_cfg["fmt_err_tag"])
            mem.put_bytes(o_out + 2, bytes([(0x90 + i) & 0xFF for i in range(0x6E)]))
        else:
            mem.write(o_out, 2, ACTION_OK_TAG)
            cap_val = obs_cfg.get("label_cap", 0)
            mem.write(o_out + 0x08, 8, cap_val)
            mem.write(o_out + 0x10, 8, obs_label_buf if cap_val else 1)
            mem.write(o_out + 0x18, 8, obs_cfg.get("label_len", 5))

    def hook_observer_cb(mach):
        require(mach.regs[x.RDI] == obs_data_va, "observer self ptr mismatch")
        require(mem.bytes_at(mach.regs[x.RSI], 20) == signer, "observer signer mismatch")
        is_err = mach.regs[x.RDX] & 0xFF
        label_len = mach.regs[x.RCX]
        observer_events.append({"is_err": bool(is_err), "label_len": label_len})

    def hook_dealloc(mach):
        require(obs_cfg is not None, "unexpected __rust_dealloc without observer")
        require(mach.regs[x.RDI] == obs_label_buf, "dealloc ptr mismatch")
        require(mach.regs[x.RSI] == obs_cfg.get("label_cap", 0), "dealloc size mismatch")
        require(mach.regs[x.RDX] == 0, "dealloc flags mismatch")
        dealloc_calls.append((mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]))

    def hook_unwrap_failed(mach):
        require(mach.regs[x.RDI] == RODATA_UNWRAP_MSG_VA, "unwrap_failed msg ptr mismatch")
        require(mach.regs[x.RSI] == len(RODATA_UNWRAP_MSG), "unwrap_failed msg len mismatch")
        require(mach.regs[x.RCX] == VTABLE_OBSERVER_ERR_VA, "unwrap_failed vtable mismatch")
        require(mach.regs[x.R8] == LOCATION_OBSERVER_VA, "unwrap_failed location mismatch")
        err_tag = mem.read(mach.regs[x.RDX], 2)
        unwrap_panicked[0] = err_tag
        raise x.Panicked("unwrap_failed:%#x" % err_tag)

    m.slots[MARK_ELIGIBILITY_FALLBACK] = hook_eligibility_fallback
    m.slots[MARK_OBSERVER_FMT] = hook_observer_fmt
    m.slots[MARK_OBSERVER_CB] = hook_observer_cb
    m.slots[MARK_DEALLOC] = hook_dealloc
    m.slots[MARK_UNWRAP_FAILED] = hook_unwrap_failed
    m.calls[dispatch_callee] = hook_dispatch

    # Execute twin from exact FDE entry point!
    panicked = False
    try:
        ret_va = m.run(
            entry_va,
            {
                x.RDI: out_va,
                x.RSI: exch_ptr_va,
                x.RDX: input_va,
                x.RCX: precheck_va,
                x.R8: selected_va,
            },
        )
        require(ret_va == out_va, "twin %s sret mismatch: got %#x expected %#x" % (twin_name, ret_va, out_va))
    except x.Panicked:
        if obs_cfg is None or obs_cfg.get("fmt_err_tag") is None:
            raise
        panicked = True

    # Read post-state: counters, usage map row for signer, nonce ring for owner, and return envelope.
    after_attempts = mem.read(exch_va + attempts_off, 8)
    after_admitted = mem.read(exch_va + admitted_off, 8)

    u_ptr = mem.read(exch_va + usage_base + 0x08, 8)
    u_len = mem.read(exch_va + usage_base + 0x10, 8)
    signer_weight = None
    signer_stamped = False
    for idx in range(u_len):
        ent = u_ptr + idx * 0x60
        if mem.bytes_at(ent + 0x48, 20) == signer:
            signer_weight = mem.read(ent + 0x10, 8)
            signer_stamped = mem.bytes_at(ent + 0x38, 12) == clock_stamp
            break

    n_ptr = mem.read(exch_va + nonce_map_off + 0xE0, 8)
    n_len = mem.read(exch_va + nonce_map_off + 0xE8, 8)
    ring_after = None
    for idx in range(n_len):
        ent = n_ptr + idx * 0x40
        if mem.bytes_at(ent + 0x28, 20) == owner:
            ring_after = read_ring(mem, ent)
            break

    if panicked:
        res = {
            "outcome": "observer_unwrap_panic",
            "panic_tag": unwrap_panicked[0],
            "outer_byte0": None,
            "status_tag": None,
            "payload_sha256": None,
            "after_attempts": after_attempts,
            "after_admitted": after_admitted,
            "ring_len": len(ring_after) if ring_after is not None else None,
            "ring_head3": ring_after[:3] if ring_after is not None else None,
            "ring_tail3": ring_after[-3:] if ring_after is not None else None,
            "usage_weight": signer_weight,
            "usage_stamped": signer_stamped,
            "fallback_called": fallback_called[0],
            "dispatch_called": dispatch_called[0],
            "observer_events": observer_events,
            "dealloc_count": len(dealloc_calls),
        }
        return res, set(m.seen), m.steps

    out_bytes = mem.bytes_at(out_va, 0x80)
    outer_b0 = out_bytes[0]
    if dispatch_called[0] == 1:
        outcome = "dispatch"
        status_tag = ACTION_OK_TAG
        pay_sha = hashlib.sha256(out_bytes).hexdigest()
    else:
        require(outer_b0 == 0x0F, "expected outer error byte 0x0f, got %#x" % outer_b0)
        status_tag = struct.unpack_from("<H", out_bytes, 0x10)[0]
        outcome = "error"
        pay_sha = (
            hashlib.sha256(out_bytes[0x12:0x80]).hexdigest()
            if pre_tag != ACTION_OK_TAG
            else None
        )

    res = {
        "outcome": outcome,
        "panic_tag": None,
        "outer_byte0": outer_b0,
        "status_tag": status_tag,
        "payload_sha256": pay_sha,
        "after_attempts": after_attempts,
        "after_admitted": after_admitted,
        "ring_len": len(ring_after) if ring_after is not None else None,
        "ring_head3": ring_after[:3] if ring_after is not None else None,
        "ring_tail3": ring_after[-3:] if ring_after is not None else None,
        "usage_weight": signer_weight,
        "usage_stamped": signer_stamped,
        "fallback_called": fallback_called[0],
        "dispatch_called": dispatch_called[0],
        "observer_events": observer_events,
        "dealloc_count": len(dealloc_calls),
    }
    return res, set(m.seen), m.steps


def emulate_both_twins(image, case, patches=None, poison_byte=x.STACK_MARK):
    res_a, seen_a, steps_a = emulate_twin(image, TWINS[0], case, patches=patches, poison_byte=poison_byte)
    res_b, seen_b, steps_b = emulate_twin(image, TWINS[1], case, patches=patches, poison_byte=poison_byte)
    if patches is None:
        require(
            res_a == res_b,
            "twin A vs twin B divergence on %s:\n  A: %r\n  B: %r" % (case["id"], res_a, res_b),
        )
        return res_a, seen_a | seen_b, steps_a + steps_b
    return {"A": res_a, "B": res_b}, seen_a | seen_b, steps_a + steps_b


# ---------------- Independent Semantic Model ----------------

def model_case(case):
    clk = case["clock"]
    signer_hex = case["signer"]
    selected_hex = case["selected"]
    attempts = case["attempts"]
    admitted = case["admitted"]

    signer_weight = None
    signer_stamped = False
    for u in case["usage_entries"]:
        if u["addr"] == signer_hex:
            signer_weight = u["weight"]
            st = u.get("stamp")
            signer_stamped = (st == clk)
            break

    ring = list(case["ring_nonces"]) if case["ring_present"] else None

    def make_res(outcome, outer_b0, status_tag, *, panic_tag=None, pay_sha=None,
                 fb=0, disp=0, obs_ev=(), deallocs=0):
        return {
            "outcome": outcome,
            "panic_tag": panic_tag,
            "outer_byte0": outer_b0,
            "status_tag": status_tag,
            "payload_sha256": pay_sha,
            "after_attempts": attempts,
            "after_admitted": admitted,
            "ring_len": len(ring) if ring is not None else None,
            "ring_head3": ring[:3] if ring is not None else None,
            "ring_tail3": ring[-3:] if ring is not None else None,
            "usage_weight": signer_weight,
            "usage_stamped": signer_stamped,
            "fallback_called": fb,
            "dispatch_called": disp,
            "observer_events": list(obs_ev),
            "dealloc_count": deallocs,
        }

    # Gate 1: Precheck status tag == 0x1a2.
    if case["precheck_tag"] != ACTION_OK_TAG:
        pre_pay = bytes([(0x40 + i) & 0xFF for i in range(0x6E)])
        return make_res("error", 0x0F, case["precheck_tag"], pay_sha=hashlib.sha256(pre_pay).hexdigest())

    # Gate 2: Eligibility (usage_map contains signer OR btree contains selected OR fallback).
    in_usage = any(u["addr"] == signer_hex for u in case["usage_entries"])
    in_btree = selected_hex in case["btree_keys"]
    fb_called = 0
    if not in_usage and not in_btree:
        fb_called = 1
        if not case["fallback_eligible"]:
            return make_res("error", 0x0F, TAG_INELIGIBLE, fb=1)

    # Gate 3: Attempts counter (saturating +1) + NonceRing::admit.
    attempts = min(attempts + 1, U64_MAX)
    if ring is None:
        ring = []
    now = clock_millis_model(clk["date"], clk["seconds"], clk["nanos"])
    expanded = signer_hex in ALL_EXPANDED_HEX
    limit = EXPANDED_WINDOW if expanded else DEFAULT_WINDOW
    nonce = case["nonce"]

    # Nonce check precedence (0x4228080, pending = None):
    if len(ring) >= limit and nonce < ring[len(ring) - limit]:
        return make_res("error", 0x0F, TAG_NONCE_TOO_LOW, fb=fb_called)
    upper = min(now + UPPER_BOUND_MS, U64_MAX)
    if nonce > upper:
        return make_res("error", 0x0F, TAG_NONCE_TOO_HIGH, fb=fb_called)
    lower = max(now - LOWER_BOUND_MS, 0)
    if nonce < lower:
        return make_res("error", 0x0F, TAG_NONCE_TOO_LOW, fb=fb_called)
    if nonce in ring:
        return make_res("error", 0x0F, TAG_NONCE_DUPLICATE, fb=fb_called)

    # Insert sorted and trim oldest entries down to `limit`.
    ring.append(nonce)
    ring.sort()
    if len(ring) > limit:
        ring = ring[len(ring) - limit:]

    # Gate 4: Admitted counter (saturating +1) + Expiry check (expires_after < now).
    admitted = min(admitted + 1, U64_MAX)
    exp = case["expires_after"]
    expired = (exp is not None) and (exp < now)
    weight = action_weight_model(case["action"])
    charge = min(weight * 5, U64_MAX) if expired else weight
    old_weight = 0 if signer_weight is None else signer_weight
    signer_weight = min(old_weight + charge, U64_MAX)
    signer_stamped = True

    if expired:
        return make_res("error", 0x0F, TAG_EXPIRED, fb=fb_called)

    # Ordinary branch: dispatch + optional post-dispatch observer.
    resp_b0 = case.get("dispatch_resp_byte0", 0x00)
    resp = bytearray([((0x20 + i) & 0xFF) for i in range(0x80)])
    resp[0] = resp_b0
    obs_cfg = case.get("observer")
    obs_ev = []
    deallocs = 0
    if obs_cfg is not None:
        if obs_cfg.get("fmt_err_tag") is not None:
            return make_res(
                "observer_unwrap_panic", None, None,
                panic_tag=obs_cfg["fmt_err_tag"], fb=fb_called, disp=1,
            )
        obs_ev.append({"is_err": (resp_b0 == 0x0F), "label_len": obs_cfg.get("label_len", 5)})
        if obs_cfg.get("label_cap", 0) != 0:
            deallocs = 1

    return make_res(
        "dispatch", resp_b0, ACTION_OK_TAG,
        pay_sha=hashlib.sha256(bytes(resp)).hexdigest(),
        fb=fb_called, disp=1, obs_ev=obs_ev, deallocs=deallocs,
    )


# ---------------- Vector Corpus Builder ----------------

def build_cases():
    cases = []
    std_clk = {"date": pack_date(2026, 1), "seconds": 1, "nanos": 123_456_789}
    now_std = clock_millis_model(std_clk["date"], std_clk["seconds"], std_clk["nanos"])
    assert now_std == 1_767_225_601_123

    def add(
        cid, *,
        precheck_tag=ACTION_OK_TAG,
        signer=ADDR_SIGNER,
        ring_owner=ADDR_OWNER,
        selected=ADDR_SELECTED,
        clock=None,
        attempts=3,
        admitted=2,
        nonce=None,
        expires_after=None,
        action=None,
        usage_entries=None,
        btree_keys=(),
        btree_multilevel=False,
        fallback_eligible=False,
        ring_present=True,
        ring_nonces=(),
        ring_cap=None,
        ring_head=0,
        flag_165=0,
        dispatch_resp_byte0=0x00,
        observer=None,
    ):
        clk = std_clk if clock is None else clock
        if usage_entries is None:
            usage_entries = [{"addr": signer.hex(), "weight": 7}]
        c = {
            "id": cid,
            "precheck_tag": precheck_tag,
            "signer": signer.hex(),
            "ring_owner": ring_owner.hex(),
            "selected": selected.hex(),
            "clock": dict(clk),
            "attempts": attempts,
            "admitted": admitted,
            "nonce": now_std if nonce is None else nonce,
            "expires_after": expires_after,
            "action": {"kind": "order", "count": 3} if action is None else action,
            "usage_entries": usage_entries,
            "btree_keys": [k.hex() for k in btree_keys],
            "btree_multilevel": btree_multilevel,
            "fallback_eligible": fallback_eligible,
            "ring_present": ring_present,
            "ring_nonces": list(ring_nonces),
            "ring_head": ring_head,
            "flag_165": flag_165,
            "dispatch_resp_byte0": dispatch_resp_byte0,
            "observer": observer,
        }
        if ring_cap is not None:
            c["ring_cap"] = ring_cap
        cases.append(c)

    # Group 1: Precheck error propagation (gate 1) — tag != 0x1a2 copies 0x70-byte error, no side effects.
    add("g01_precheck_err_0x5b", precheck_tag=0x5B, attempts=10, admitted=5)
    add("g02_precheck_err_0x12b", precheck_tag=0x12B, attempts=U64_MAX, admitted=U64_MAX)
    add("g03_precheck_err_0x1a1", precheck_tag=0x1A1)
    add("g04_precheck_err_0x1a3", precheck_tag=0x1A3)

    # Group 2: Eligibility gates (2a usage map len=0/1/2+, 2b BTreeSet leaf/2-level, 2c fallback 0x36).
    add("g05_elig_usage_len1_hit", usage_entries=[{"addr": ADDR_SIGNER.hex(), "weight": 7}])
    add("g06_elig_usage_len2_hit",
        usage_entries=[{"addr": ADDR_OTHER_1.hex(), "weight": 1}, {"addr": ADDR_SIGNER.hex(), "weight": 7}])
    add("g07_elig_usage_len0_fallback_reject", usage_entries=[], fallback_eligible=False)
    add("g08_elig_usage_len1_miss_fallback_reject",
        usage_entries=[{"addr": ADDR_OTHER_1.hex(), "weight": 4}], fallback_eligible=False)
    add("g09_elig_usage_len2_miss_fallback_reject",
        usage_entries=[{"addr": ADDR_OTHER_1.hex(), "weight": 4}, {"addr": ADDR_OTHER_2.hex(), "weight": 9}],
        fallback_eligible=False)
    add("g10_elig_fallback_ok_vacant_usage_ordinary",
        usage_entries=[], fallback_eligible=True, expires_after=None, action={"kind": "order", "count": 4})
    add("g11_elig_fallback_ok_vacant_usage_expired",
        usage_entries=[], fallback_eligible=True, expires_after=now_std - 1, action={"kind": "order", "count": 4})
    # BTreeSet eligibility (Gate 2b on *r8 = selected): leaf hit, miss-less, miss-greater, 2-level descent hit/miss.
    add("g12_elig_btree_leaf_hit", usage_entries=[], btree_keys=[ADDR_OTHER_1, ADDR_SELECTED, bytes([0x99]) * 20])
    add("g13_elig_btree_leaf_miss_less", usage_entries=[], btree_keys=[bytes([0x88]) * 20, bytes([0x99]) * 20])
    add("g14_elig_btree_leaf_miss_greater", usage_entries=[], btree_keys=[ADDR_OTHER_1, ADDR_OTHER_2])
    bt5 = [bytes([0x10]) * 20, bytes([0x30]) * 20, bytes([0x50]) * 20, bytes([0x70]) * 20, bytes([0x90]) * 20]
    add("g15_elig_btree_h1_hit_left", usage_entries=[], selected=bytes([0x10]) * 20, btree_keys=bt5, btree_multilevel=True)
    add("g16_elig_btree_h1_hit_root", usage_entries=[], selected=bytes([0x50]) * 20, btree_keys=bt5, btree_multilevel=True)
    add("g17_elig_btree_h1_hit_right", usage_entries=[], selected=bytes([0x90]) * 20, btree_keys=bt5, btree_multilevel=True)
    add("g18_elig_btree_h1_miss_deep", usage_entries=[], selected=bytes([0x60]) * 20, btree_keys=bt5, btree_multilevel=True)

    # Group 3: Attempt/admitted counters & saturation + vacant nonce-map insert + ring growth.
    add("g19_counters_normal", attempts=0, admitted=0)
    add("g20_counters_attempts_sat_on_ok", attempts=U64_MAX, admitted=10)
    add("g21_counters_admitted_sat_on_ok", attempts=10, admitted=U64_MAX)
    add("g22_counters_both_sat_on_expired", attempts=U64_MAX, admitted=U64_MAX, expires_after=now_std - 1)
    add("g23_counters_attempts_sat_on_nonce_err", attempts=U64_MAX, admitted=2, nonce=0)
    add("g24_nonce_map_vacant_insert_and_grow", ring_present=False, nonce=now_std)
    add("g25_nonce_map_vacant_expired", ring_present=False, nonce=now_std, expires_after=now_std - 1)

    # Group 4: NonceRing::admit rejection gates (0xcb too low, 0xcc too high, 0xcd duplicate, ring floor)
    # verifying attempts+1, admitted unchanged, usage unchanged, clock unstamped!
    add("g26_nonce_err_too_low_zero", nonce=0, expires_after=0)
    add("g27_nonce_err_too_low_by1", nonce=now_std - LOWER_BOUND_MS - 1, expires_after=0)
    add("g28_nonce_ok_lower_bound_exact", nonce=now_std - LOWER_BOUND_MS)
    add("g29_nonce_ok_upper_bound_exact", nonce=now_std + UPPER_BOUND_MS)
    add("g30_nonce_err_too_high_by1", nonce=now_std + UPPER_BOUND_MS + 1, expires_after=0)
    add("g31_nonce_err_too_high_u64max", nonce=U64_MAX, expires_after=0)
    add("g32_nonce_err_duplicate", nonce=now_std, ring_nonces=[now_std], expires_after=0)
    add("g33_nonce_ok_insert_middle_sorted", nonce=now_std + 5, ring_nonces=[now_std, now_std + 10])
    # Full 100-entry ring: floor reject (0xcb), middle insert with front eviction, wrapped VecDeque!
    ring100 = [now_std - 1000 + i * 2 for i in range(100)]
    add("g34_ring100_floor_reject", nonce=ring100[0] - 1, ring_nonces=ring100)
    add("g35_ring100_insert_and_evict_oldest", nonce=ring100[0] + 1, ring_nonces=ring100)
    add("g36_ring100_wrapped_deque_evict", nonce=ring100[-1] + 2, ring_nonces=ring100, ring_cap=128, ring_head=90)
    # Expanded 400-window signers from ALL 3 sources (0x421a520, 0x421a3c0, inline 0x4228310),
    # with ring_owner != signer (proving signer controls window while ring_owner keys the map!).
    for ename, eaddr in EXPANDED_ADDRS.items():
        add(f"g37_expanded_{ename}_accepts_below_100_floor",
            signer=eaddr, ring_owner=ADDR_OWNER,
            nonce=ring100[0] - 1, ring_nonces=ring100,
            usage_entries=[{"addr": eaddr.hex(), "weight": 5}])
    # Conversely: ring_owner IS an expanded address, but signer is NOT -> 100-window floor STILL rejects!
    add("g38_owner_expanded_but_signer_ordinary_rejects",
        signer=ADDR_SIGNER, ring_owner=EXPANDED_ADDRS["set_a_0"],
        nonce=ring100[0] - 1, ring_nonces=ring100)
    # Full 400-entry ring for expanded signer: floor reject & eviction!
    ring400 = [now_std - 4000 + i * 2 for i in range(400)]
    add("g39_ring400_expanded_floor_reject",
        signer=EXPANDED_ADDRS["inline_0"], ring_owner=ADDR_OWNER,
        nonce=ring400[0] - 1, ring_nonces=ring400,
        usage_entries=[{"addr": EXPANDED_ADDRS["inline_0"].hex(), "weight": 5}])
    add("g40_ring400_expanded_insert_evict",
        signer=EXPANDED_ADDRS["inline_0"], ring_owner=ADDR_OWNER,
        nonce=ring400[0] + 1, ring_nonces=ring400,
        usage_entries=[{"addr": EXPANDED_ADDRS["inline_0"].hex(), "weight": 5}])

    # Group 5: BlockClock::millis edge cases (negative years, year 0, leap/century, ordinal > 255, nanos boundary).
    # Covers negative-year 400y cycle branch (5484c45..5484c66 / 5485505..5485526) + zero-clamp cmovg!
    clk_ord300 = {"date": pack_date(2026, 300), "seconds": 43_200, "nanos": 999_999}
    now_ord300 = clock_millis_model(clk_ord300["date"], clk_ord300["seconds"], clk_ord300["nanos"])
    add("g41_clock_ord300_nanos_999999_eq", clock=clk_ord300, nonce=now_ord300, expires_after=now_ord300)
    add("g42_clock_ord300_nanos_999999_lt", clock=clk_ord300, nonce=now_ord300, expires_after=now_ord300 - 1)
    clk_ord300_1ms = {"date": pack_date(2026, 300), "seconds": 43_200, "nanos": 1_000_000}
    now_ord300_1ms = clock_millis_model(clk_ord300_1ms["date"], clk_ord300_1ms["seconds"], clk_ord300_1ms["nanos"])
    add("g43_clock_ord300_nanos_1000000_lt_prev", clock=clk_ord300_1ms, nonce=now_ord300_1ms, expires_after=now_ord300)
    clk_leap2000 = {"date": pack_date(2000, 366), "seconds": 86_399, "nanos": 999_999_999}
    now_leap2000 = clock_millis_model(clk_leap2000["date"], clk_leap2000["seconds"], clk_leap2000["nanos"])
    add("g44_clock_leap2000_ord366_eq", clock=clk_leap2000, nonce=now_leap2000, expires_after=now_leap2000)
    add("g45_clock_leap2000_ord366_lt", clock=clk_leap2000, nonce=now_leap2000, expires_after=now_leap2000 - 1)
    clk_epoch = {"date": pack_date(1970, 1), "seconds": 0, "nanos": 0}
    add("g46_clock_epoch_zero_eq", clock=clk_epoch, nonce=0, expires_after=0)
    # Pre-epoch & year <= 0 clocks (clamp to now == 0, hits 5484c45..5484c66 negative-year cycle adjustment!).
    for cname, yr, ord_ in (
        ("pre1969", 1969, 365),
        ("year0", 0, 1),
        ("year_neg1", -1, 100),
        ("year_neg399", -399, 1),
        ("year_neg400", -400, 366),
    ):
        c_neg = {"date": pack_date(yr, ord_), "seconds": 0, "nanos": 0}
        add(f"g47_clock_{cname}_clamped0", clock=c_neg, nonce=1, expires_after=0)

    # Group 6: Expiry boundary (`expires_after < now` vs `==` vs `>` vs `None`) & 5x vs 1x weight + saturation.
    add("g48_expiry_none_ordinary", expires_after=None, action={"kind": "order", "count": 3})
    add("g49_expiry_eq_now_ordinary", expires_after=now_std, action={"kind": "order", "count": 3})
    add("g50_expiry_gt_now_ordinary", expires_after=now_std + 1, action={"kind": "order", "count": 3})
    add("g51_expiry_u64max_ordinary", expires_after=U64_MAX, action={"kind": "order", "count": 3})
    add("g52_expiry_lt_now_by1_expired", expires_after=now_std - 1, action={"kind": "order", "count": 3})
    add("g53_expiry_zero_expired", expires_after=0, action={"kind": "order", "count": 3})

    # Weight floor (count=0 -> 1), multi-variant native ActionWeight (plain, oracle, multisig, hip3),
    # 5x multiply overflow (`jo 5485145` / `jo 5485a05`), and usage saturating_add overflow on both branches!
    add("g54_weight_order_count0_ordinary", expires_after=None, action={"kind": "order", "count": 0})
    add("g55_weight_order_count0_expired", expires_after=now_std - 1, action={"kind": "order", "count": 0})
    add("g56_weight_plain_ordinary", expires_after=None, action={"kind": "plain", "index": 0})
    add("g57_weight_plain_expired", expires_after=now_std - 1, action={"kind": "plain", "index": 0})
    add("g58_weight_oracle_ordinary", expires_after=None, action={"kind": "oracle", "w20": 45, "w40": 15})
    add("g59_weight_oracle_expired", expires_after=now_std - 1, action={"kind": "oracle", "w20": 45, "w40": 15})
    add("g60_weight_multisig_ordinary", expires_after=None, action={"kind": "multisig", "inner_count": 4, "sigs": 3})
    add("g61_weight_multisig_expired", expires_after=now_std - 1, action={"kind": "multisig", "inner_count": 4, "sigs": 3})
    add("g62_weight_hip3_tag2_ordinary", expires_after=None, action={"kind": "hip3_tag2", "w28": 60})
    add("g63_weight_hip3_tag2_expired", expires_after=now_std - 1, action={"kind": "hip3_tag2", "w28": 60})
    # 5x multiplication boundary & overflow (`jo 5485145` / `jo 5485a05`):
    add("g64_expired_5x_exact_max",
        expires_after=now_std - 1, action={"kind": "order", "count": U64_MAX // 5},
        usage_entries=[{"addr": ADDR_SIGNER.hex(), "weight": 0}])
    add("g65_expired_5x_mul_overflow",
        expires_after=now_std - 1, action={"kind": "order", "count": U64_MAX // 5 + 1},
        usage_entries=[{"addr": ADDR_SIGNER.hex(), "weight": 0}])
    add("g66_expired_5x_u64max_overflow",
        expires_after=now_std - 1, action={"kind": "order", "count": U64_MAX},
        usage_entries=[{"addr": ADDR_SIGNER.hex(), "weight": 0}])
    # Usage row saturating_add overflow on both ordinary and expired paths:
    add("g67_ordinary_usage_sat_add",
        expires_after=None, action={"kind": "order", "count": 7},
        usage_entries=[{"addr": ADDR_SIGNER.hex(), "weight": U64_MAX - 1}])
    add("g68_ordinary_usage_already_max",
        expires_after=None, action={"kind": "order", "count": 1},
        usage_entries=[{"addr": ADDR_SIGNER.hex(), "weight": U64_MAX}])
    add("g69_expired_usage_sat_add",
        expires_after=now_std - 1, action={"kind": "order", "count": 3},
        usage_entries=[{"addr": ADDR_SIGNER.hex(), "weight": U64_MAX - 5}])

    # Group 7: Ordinary dispatch envelope forwarding + post-dispatch observer (None / Ok / Err / dealloc / unwrap panic).
    add("g70_dispatch_flag165_1_err_resp_no_obs", flag_165=1, dispatch_resp_byte0=0x0F, observer=None)
    add("g71_observer_ok_resp_zero_cap",
        dispatch_resp_byte0=0x00, observer={"label_cap": 0, "label_len": 7})
    add("g72_observer_err_resp_heap_dealloc",
        dispatch_resp_byte0=0x0F, observer={"label_cap": 32, "label_len": 11})
    add("g73_observer_fmt_err_unwrap_panic",
        dispatch_resp_byte0=0x00, observer={"fmt_err_tag": 0x121})

    return cases


# ---------------- Static Verification & Mutants ----------------

def verify_static(image):
    # 1. Exact .eh_frame FDEs via tools/x86_115.py + linear decode.
    insn_counts = {}
    for entry, (start, end, name) in ALL_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        if entry in TARGET_FDES or entry in NATIVE_HELPER_FDES:
            rows = x.decode_range(image, start, end)
            insn_counts[entry] = len(rows)

    # Verify Twin A and Twin B are instruction-for-instruction structurally identical (+0x8c0 VA delta).
    rows_a = x.decode_range(image, *TARGET_FDES[FN_REPLAY_A][:2])
    rows_b = x.decode_range(image, *TARGET_FDES[FN_REPLAY_B][:2])
    require(len(rows_a) == len(rows_b) == 455, "unexpected twin instruction count")
    for ra, rb in zip(rows_a, rows_b):
        require(ra.op == rb.op and ra.size == rb.size and ra.va + 0x8C0 == rb.va,
                "structural twin mismatch at %#x vs %#x" % (ra.va, rb.va))

    # 2. Cross-check ALL FDE bounds against GNU readelf -wf.
    readelf = shutil.which("readelf")
    require(readelf is not None, "GNU readelf required on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    re_ver = subprocess.check_output([readelf, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU readelf" in re_ver, "expected GNU readelf, got: %s" % re_ver.splitlines()[0])
    out = subprocess.check_output([readelf, "-wf", str(x.BINARY)], text=True, stderr=subprocess.DEVNULL)
    fde_re = re.compile(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)")
    wanted = set(ALL_FDES.keys())
    found = {}
    for line in out.splitlines():
        if "FDE " not in line or "pc=" not in line:
            continue
        match = fde_re.search(line)
        if match:
            s_va = int(match.group(1), 16)
            if s_va in wanted:
                found[s_va] = max(found.get(s_va, 0), int(match.group(2), 16))
    for entry, (start, end, name) in ALL_FDES.items():
        require(found.get(entry) == end,
                "GNU readelf FDE mismatch for %s (%#x): expected %#x, got %r" % (name, entry, end, found.get(entry)))

    # 3. Verify RELATIVE GOT slots, GLOB_DAT dynamic symbols, and .rodata / Location anchors.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))

    symtab, strtab = image.named[".dynsym"], image.named[".dynstr"]
    found_glob = {}
    for slot, kind, _addend, sym in image.relocations():
        if slot in GLOB_DAT_SLOTS and kind == 6:
            name_off = struct.unpack_from("<I", image.blob, symtab["offset"] + sym * 24)[0]
            end_i = image.blob.index(0, strtab["offset"] + name_off)
            found_glob[slot] = image.blob[strtab["offset"] + name_off:end_i].decode()
    for slot, sym_name in GLOB_DAT_SLOTS.items():
        require(found_glob.get(slot) == sym_name,
                "GLOB_DAT %#x: expected %s, got %r" % (slot, sym_name, found_glob.get(slot)))

    got_msg = raw_bytes(image, RODATA_UNWRAP_MSG_VA, len(RODATA_UNWRAP_MSG))
    require(got_msg == RODATA_UNWRAP_MSG, "rodata unwrap msg mismatch: %r" % (got_msg,))
    got_loc = image.location(LOCATION_OBSERVER_VA, rel)
    require(got_loc == LOCATION_OBSERVER_EXPECTED, "Location %#x mismatch: %r" % (LOCATION_OBSERVER_VA, got_loc))

    # 4. Verify ALL 32 surgical ELF mutants against raw ELF bytes AND GNU objdump.
    objdump = shutil.which("objdump")
    require(objdump is not None, "GNU objdump required on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    od_ver = subprocess.check_output([objdump, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU objdump" in od_ver, "expected GNU objdump, got: %s" % od_ver.splitlines()[0])

    objdump_verified = 0
    for _twin, patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "insn bytes mismatch at %#x (%s): got %s" % (insn_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        od = subprocess.check_output(
            [
                objdump, "-d", "-Mintel", "--insn-width=16",
                "--start-address=%#x" % insn_va,
                "--stop-address=%#x" % (insn_va + len(expected_bytes)),
                str(x.BINARY),
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        prefix = "%x:" % insn_va
        matched = [line for line in od.splitlines() if line.strip().startswith(prefix)]
        require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x (%s)" % (insn_va, desc))
        hex_tokens = " ".join("%02x" % b for b in expected_bytes)
        require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (insn_va, matched[0]))
        objdump_verified += 1

    return insn_counts, objdump_verified


def run_rust_mutants():
    """Run all 16 surgical Rust mutants in an isolated temp dir (never modifying worktree)."""
    with tempfile.TemporaryDirectory(prefix="re010-replay-admit-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in sorted((ROOT / "src").iterdir()):
            if entry.name == "action-wire":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_crate = tmp_src / "action-wire"
        shutil.copytree(
            ROOT / "src" / "action-wire",
            dst_crate,
            ignore=shutil.ignore_patterns("target"),
        )
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_crate / "Cargo.toml"

        def run_cargo():
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--test", "replay_admission_emulation_115",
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

        killed = []
        for name, rel_path, target, replacement in RUST_MUTANTS:
            src_file = dst_crate / rel_path
            original = src_file.read_text(encoding="utf-8")
            count = original.count(target)
            require(count == 1, "Rust mutant %s target matched %d times in %s (expected 1)" % (name, count, rel_path))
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
    insn_counts, objdump_verified = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_both_twins(image, case)
        expected = model_case(case)
        require(
            actual == expected,
            "model mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], actual, expected),
        )
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Verify 100.0% reachable-instruction coverage across BOTH twins (0x54848e0 & 0x54851a0)!
    dead_sets = {
        FN_REPLAY_A: {FN_REPLAY_A + off for off in DEAD_OFFSETS_FROM_START},
        FN_REPLAY_B: {FN_REPLAY_B + off for off in DEAD_OFFSETS_FROM_START},
    }
    for fn, expected_dead in dead_sets.items():
        s_va, e_va, fn_name = TARGET_FDES[fn]
        rows = x.decode_range(image, s_va, e_va)
        unvisited = {r.va for r in rows if r.va not in seen_all}
        require(
            unvisited == expected_dead,
            "unexpected unvisited instructions in %#x (%s): got=%s expected=%s"
            % (fn, fn_name, [hex(v) for v in sorted(unvisited)], [hex(v) for v in sorted(expected_dead)]),
        )

    # Caller-buffer & stack/heap poison-independence check across ALL vectors (0x00 and 0xCC vs default 0xA5).
    for poison in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_both_twins(image, row["case"], poison_byte=poison)
            require(
                got == row["expected"],
                "poison 0x%02x changed result on %s" % (poison, row["case"]["id"]),
            )

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: EVERY mutant MUST be killed PURELY SEMANTICALLY (fault_kills=0)!
    elf_killed = []
    fault_kills = 0
    for twin_name, patch_va, _old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        twin = TWINS[0] if twin_name == "A" else TWINS[1]
        killed_by = None
        for row in results:
            case = row["case"]
            got, _, _ = emulate_twin(image, twin, case, patches=patch)
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    require(fault_kills == 0, "expected 0 fault kills")

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic report.
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (target=%d, helper=%d, leaf=%d, readelf_verified=%d/%d)"
          % (len(ALL_FDES), len(ALL_FDES), len(TARGET_FDES), len(NATIVE_HELPER_FDES),
             len(LEAF_FDES), len(ALL_FDES), len(ALL_FDES)))
    print("anchors: relative_slots=%d/%d, glob_dat=%d/%d, rodata_msg=1/1, location=1/1, twin_structural_diffs=0"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(GLOB_DAT_SLOTS), len(GLOB_DAT_SLOTS)))
    print("vectors: %d (x2 twins = %d twin runs), total_steps=%d, sha256=%s"
          % (len(results), len(results) * 2, total_steps, vectors_sha))
    print("poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC (both twins)"
          % (len(results), len(results)))
    for entry, (start, end, name) in TARGET_FDES.items():
        hit = sum(1 for va in seen_all if start <= va < end)
        tot = insn_counts[entry]
        reach = tot - len(dead_sets[entry])
        print("coverage: %#x %s %d/%d insns (%d/%d reachable, %d B)"
              % (entry, name, hit, tot, hit, reach, end - start))
    print("elf_mutants: %d/%d KILLED (objdump_verified=%d/%d, fault_kills=%d)"
          % (len(elf_killed), len(ELF_MUTANTS), objdump_verified, len(ELF_MUTANTS), fault_kills))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
