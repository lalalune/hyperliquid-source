#!/usr/bin/env python3
"""RE-010 #3914: Unified offline #115 emulation & verification of AgentTracker
expiry sweep and approval paths:
  - 0x3be8660..0x3be8984 (804 B):   AgentTracker pending-removal expiry sweep
  - 0x3be8990..0x3be8dc1 (1,073 B): AgentTracker primary-agent approval
  - 0x3be7200..0x3be7996 (1,942 B): AgentTracker named extra-agent approval
via tools/x86_115.py.

Never executes the captured ELF binary; interprets pinned #115 bytes offline only.
All domain, IndexMap, BTreeSet, SipHash-1-3, Vec growth, and chrono NaiveDateTime
arithmetic execute natively as real #115 machine code across 59 verified FDEs;
only runtime allocator/libc/Once/panic GOT slots are hooked.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3914-agent-tracker-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3914-agent-tracker-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import datetime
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
M64 = (1 << 64) - 1

# Target entry points.
FN_EXPIRY = 0x3BE8660
FN_PRIMARY = 0x3BE8990
FN_NAMED = 0x3BE7200
FN_SET_INSERT = 0x3900D60
FN_HASH = 0x4717440

# Exact .eh_frame FDE closure (59 FDEs: 3 targets + 56 native helpers).
# The 4 hashbrown reserve_rehash FDEs contain SIMD lanes outside x86_115's linear
# decoder; they execute natively at runtime and are pinned via exact_fde + readelf.
NON_LINEAR_FDES = frozenset({0x3ED81F0, 0x3EDE850, 0x3EDFF70, 0x3EE2470})

ALL_FDES = {
    0x15ED960: (0x15ED960, 0x15EDB81, "chrono_f64_to_duration"),
    0x16290D0: (0x16290D0, 0x16292FC, "chrono_naive_date_add_days"),
    0x162A9A0: (0x162A9A0, 0x162AB02, "chrono_naive_time_overflowing_add"),
    0x1681DC0: (0x1681DC0, 0x1681DD9, "rawtable_panic_helper"),
    0x34BD400: (0x34BD400, 0x34BDD9A, "btreeset_addr_insert"),
    0x34BDDA0: (0x34BDDA0, 0x34BE763, "btreeset_pending_insert_recursing"),
    0x3526E50: (0x3526E50, 0x35270D8, "btreeset_pending_split_root"),
    0x352A690: (0x352A690, 0x352A97F, "btreeset_addr_split_root"),
    0x3534340: (0x3534340, 0x35346F5, "btreeset_pending_steal_or_merge"),
    0x35AAD30: (0x35AAD30, 0x35AB4DA, "btreeset_pending_remove_kv"),
    0x35BCBF0: (0x35BCBF0, 0x35BCE8D, "btreeset_addr_push_internal"),
    0x35C0CF0: (0x35C0CF0, 0x35C0F14, "btreeset_pending_collapse_root"),
    0x370CDC0: (0x370CDC0, 0x370CEDD, "btreeset_addr_search_tree"),
    0x370E9C0: (0x370E9C0, 0x370EAD5, "btreeset_pending_search_tree"),
    0x3900D60: (0x3900D60, 0x3900EE5, "btreeset_pending_insert"),
    0x39094E0: (0x39094E0, 0x390988A, "btreeset_addr_into_iter_next"),
    0x39139B0: (0x39139B0, 0x3913C00, "btreeset_pending_extract_if_next"),
    0x392FFE0: (0x392FFE0, 0x3930331, "btreeset_pending_drop"),
    0x3BE7200: (0x3BE7200, 0x3BE7996, "agent_tracker_approve_named"),
    0x3BE8660: (0x3BE8660, 0x3BE8984, "agent_tracker_expire_pending"),
    0x3BE8990: (0x3BE8990, 0x3BE8DC1, "agent_tracker_approve_primary"),
    0x3D3A760: (0x3D3A760, 0x3D3A92B, "btreeset_addr_from_vec"),
    0x3D96E50: (0x3D96E50, 0x3D97260, "pending_entries_retain"),
    0x3DDC8B0: (0x3DDC8B0, 0x3DDC928, "rawtable_rehash_in_place_a"),
    0x3DDCEE0: (0x3DDCEE0, 0x3DDCFFE, "rawtable_rehash_in_place_b"),
    0x3DDD030: (0x3DDD030, 0x3DDD0D2, "rawtable_find_insert_slot"),
    0x3DDD970: (0x3DDD970, 0x3DDD9E8, "rawtable_rehash_in_place_c"),
    0x3EC5D20: (0x3EC5D20, 0x3EC5E93, "a2u_single_entry_clear"),
    0x3EC6620: (0x3EC6620, 0x3EC6A1A, "named_map_insert_full"),
    0x3ECA380: (0x3ECA380, 0x3ECA781, "primary_map_insert_full"),
    0x3ECA790: (0x3ECA790, 0x3ECAC0B, "pending_map_insert_full"),
    0x3ECCDB0: (0x3ECCDB0, 0x3ECD1B2, "a2u_map_insert_full"),
    0x3ED26E0: (0x3ED26E0, 0x3ED2802, "protected_map_find"),
    0x3ED2E10: (0x3ED2E10, 0x3ED30F9, "pending_map_retain_and_rebuild"),
    0x3ED4360: (0x3ED4360, 0x3ED463E, "a2u_map_swap_remove"),
    0x3ED5120: (0x3ED5120, 0x3ED5414, "primary_map_swap_remove_core"),
    0x3ED5AB0: (0x3ED5AB0, 0x3ED5DD6, "nonces_map_swap_remove_core"),
    0x3ED81F0: (0x3ED81F0, 0x3ED8991, "primary_rawtable_reserve_rehash"),
    0x3EDE850: (0x3EDE850, 0x3EDEFF1, "named_rawtable_reserve_rehash"),
    0x3EDFF70: (0x3EDFF70, 0x3EE0711, "a2u_rawtable_reserve_rehash"),
    0x3EE2470: (0x3EE2470, 0x3EE2C11, "pending_rawtable_reserve_rehash"),
    0x3EE6C20: (0x3EE6C20, 0x3EE6D4C, "named_map_get_index"),
    0x3EE6D50: (0x3EE6D50, 0x3EE6E7C, "primary_map_get_index"),
    0x3EE6E80: (0x3EE6E80, 0x3EE6FAC, "nonces_map_get_index"),
    0x3EE6FB0: (0x3EE6FB0, 0x3EE70EC, "a2u_map_get_index"),
    0x43BBB80: (0x43BBB80, 0x43BBBE4, "rawvec_primary_grow_one"),
    0x43BBE90: (0x43BBE90, 0x43BBEF4, "rawvec_extra_named_pending_grow_one"),
    0x43BC3D0: (0x43BC3D0, 0x43BC434, "rawvec_a2u_grow_one"),
    0x43BC600: (0x43BC600, 0x43BC664, "rawvec_due_addr_grow_one"),
    0x43BD550: (0x43BD550, 0x43BD639, "rawvec_finish_grow"),
    0x43BD700: (0x43BD700, 0x43BD780, "rawvec_grow_amortized_a"),
    0x43BD880: (0x43BD880, 0x43BD90A, "rawvec_grow_amortized_b"),
    0x45927A0: (0x45927A0, 0x4592977, "rawtable_new_in_fallback"),
    0x4715C00: (0x4715C00, 0x4715CF9, "primary_map_swap_remove"),
    0x4715F30: (0x4715F30, 0x4716066, "nonces_map_swap_remove"),
    0x4716B00: (0x4716B00, 0x4716BD5, "a2u_map_get"),
    0x4716D90: (0x4716D90, 0x4716E5D, "primary_map_get"),
    0x4717440: (0x4717440, 0x47175AB, "siphash13_addr20"),
    0x63EFE40: (0x63EFE40, 0x63EFEB1, "f64_round_helper"),
}

# Pinned R_X86_64_RELATIVE GOT slots (3 caller slots + 16 internal helper slots).
CALLER_RELATIVE_SLOTS = {
    0x64E7900: FN_EXPIRY,
    0x64E7ED0: FN_PRIMARY,
    0x64E7EE0: FN_NAMED,
}

INTERNAL_RELATIVE_SLOTS = {
    0x64DF870: 0x1681DC0,
    0x64E0AA0: 0x16290D0,
    0x64E0F70: 0x15ED960,
    0x64E0F78: 0x162A9A0,
    0x64E1890: 0x63EFE40,
    0x64E60B0: 0x43BBE90,
    0x64E62E0: 0x3EDE850,
    0x64E63A8: 0x43BBE90,
    0x64E63C8: 0x43BBE90,
    0x64E63D0: 0x3EE2470,
    0x64E63E8: 0x43BBB80,
    0x64E63F0: 0x3ED81F0,
    0x64E63F8: 0x43BC3D0,
    0x64E6400: 0x3EDFF70,
    0x64E9588: 0x43BC600,
    0x64EA660: 0x3EDBD80,
}

EXPECTED_GOT_CALLERS = {
    0x64E7900: [
        (0x2BE3ECD, (0x2BDF8F0, 0x2BEAFA1)),
        (0x54AE4F8, (0x54A9C70, 0x54B66A2)),
        (0x54BAD84, (0x54B66B0, 0x54C2AE8)),
    ],
    0x64E7ED0: [
        (0x2C75BA8, (0x2C75620, 0x2C7637B)),
        (0x560C00A, (0x560B9F0, 0x560C76B)),
        (0x560CD8A, (0x560C770, 0x560D4EB)),
    ],
    0x64E7EE0: [
        (0x2C76087, (0x2C75620, 0x2C7637B)),
        (0x560C47C, (0x560B9F0, 0x560C76B)),
        (0x560D1FC, (0x560C770, 0x560D4EB)),
    ],
}

# Runtime allocator, libc, Once, and panic GOT slots (hooked cleanly in Python).
HOOKED_SLOTS = {
    0x64DF480: "malloc",
    0x64DF4A0: "sdallocx",
    0x64DF508: "memcpy",
    0x64DF568: "memmove",
    0x64DF750: "memset",
    0x64DFB50: "memcmp",
    0x64DF9F8: "bcmp",
    0x64DF490: "handle_alloc_error",
    0x64DF4C0: "panic_in_cleanup",
    0x64DF588: "realloc",
    0x64DF580: "rallocx",
    0x64DF590: "mallocx",
    0x64DF498: "raw_vec_error",
    0x64DF520: "panic_const",
    0x64DF570: "panic_570",
    0x64DF620: "panic_bounds",
    0x64DF6D0: "panic_6d0",
    0x64DF6D8: "panic_6d8",
    0x64DF730: "panic_730",
    0x64DF770: "panic_770",
    0x64DF830: "panic_830",
    0x64DF848: "panic_sub",
    0x64DF6B8: "panic",
    0x64DF5D0: "panic_5d0",
    0x64DF9F0: "once_call",
}

# Pinned .rodata / .data anchors.
EMPTY_GROUP = 0x450150
SIX_SECS_VA = 0x458E08
MAX_TIME_VA = 0x4679D0
ONCE_VA = 0x64F01D8
UNLIMITED_VAS = (0x7C936D, 0x7C9381, 0x7C9395)

UNLIMITED_OWNERS = (
    bytes.fromhex("677d831aef5328190852e24f13c46cac05f984e7"),
    bytes.fromhex("3c83a5cae32a05e88ca6a0350edb540194851a76"),
    bytes.fromhex("4dbf394da4b348b88e8090d22051af83e4cbaef4"),
)
MAX_TIME_WORDS = (0x7FFFD6DE, 86399, 999999999)

PINNED_RODATA = {
    EMPTY_GROUP: b"\xff" * 16,
    SIX_SECS_VA: struct.pack("<d", 6.0),
    MAX_TIME_VA: struct.pack("<III", *MAX_TIME_WORDS),
    UNLIMITED_VAS[0]: UNLIMITED_OWNERS[0],
    UNLIMITED_VAS[1]: UNLIMITED_OWNERS[1],
    UNLIMITED_VAS[2]: UNLIMITED_OWNERS[2],
    ONCE_VA: struct.pack("<I", 3),
}

PINNED_LOCATIONS = {
    0x6493B60: ("/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs", 202, 26),
}

# Exact status-tag and error-tag instruction anchors in 0x3be8990 and 0x3be7200.
PINNED_ERROR_TAGS = [
    (0x3BE8A31, "6641bc5400", "primary STATUS_PRIMARY_AGENT_ALREADY_USED (0x0054)"),
    (0x3BE8AD4, "6641bca201", "primary clear STATUS_OK (0x01a2)"),
    (0x3BE8B7D, "6641bca201", "primary write STATUS_OK (0x01a2)"),
    (0x3BE8D88, "6641bca201", "primary scheduled STATUS_OK (0x01a2)"),
    (0x3BE7222, "6641c7075600", "named STATUS_INVALID_AGENT_NAME_LEN (0x0056)"),
    (0x3BE7268, "6641c7075900", "named STATUS_NAMED_AGENT_ALREADY_USED (0x0059)"),
    (0x3BE77A6, "6641c707a201", "named STATUS_OK (0x01a2)"),
    (0x3BE78C2, "6641c7075a00", "named STATUS_TOO_MANY_EXTRA_AGENTS (0x005a)"),
]

# Tracker & container memory layouts (verified against #115).
PRIMARY_OFF = 0x00
NAMED_OFF = 0x48
A2U_OFF = 0x90
NONCES_OFF = 0xD8
PENDING_OFF = 0x120
TRACKER_SIZE = 0x168
EXTRA_SIZE = 0x38

LAYOUT = {
    "primary": (0x40, 0x20, 0x28),    # (valid_until 12B, agent 20B, hash 8B, owner 20B)
    "named": (0x38, 0x18, 0x20),      # (Vec<ExtraAgent> 24B, hash 8B, owner 20B)
    "a2u": (0x30, 0x00, 0x08),        # (hash 8B, agent 20B, user 20B)
    "nonces": (0x40, 0x20, 0x28),     # (VecDeque<u64> 32B, hash 8B, agent 20B)
    "pending": (0x38, 0x00, 0x20),    # (hash 8B, BTreeSet 24B, owner 20B)
    "protected": (0x60, 0x40, 0x48),  # (opaque 64B, hash 8B, key 20B)
}

NODE_LEN = 0x16A
NODE_EDGES = 0x170
LEAF_SIZE = 0x170
INTERNAL_SIZE = 0x1D0

# Fixed low-heap slots; dynamic allocations start at ARENA.
TRACKER_VA = x.HEAP_BASE + 0x1000
PROTECTED_VA = x.HEAP_BASE + 0x1400
OWNER_VA = x.HEAP_BASE + 0x1480
NOW_VA = x.HEAP_BASE + 0x1500
AGENT_VA = x.HEAP_BASE + 0x1580
KEYBUF_VA = x.HEAP_BASE + 0x1600
STATUS_VA = x.HEAP_BASE + 0x1700
ARENA_BASE = x.HEAP_BASE + 0x10000
ARENA_END = x.HEAP_BASE + x.HEAP_SIZE
HOOK_BASE = 0xC0DE0000

# Surgical 1-byte ELF mutants across all 3 target paths.
# EVERY mutant MUST be verified by GNU objdump AND killed PURELY SEMANTICALLY
# (normal exit with different semantic result; ZERO memory/halt fault catches!).
# Format: (patch_va, old_byte, new_byte, insn_va, expected_insn_hex, description)
ELF_MUTANTS = [
    # --- Expiry sweep (0x3be8660 + inline predicate 0x39139b0 + retain 0x3d96e50) ---
    (0x3913A48, 0x9F, 0x97, 0x3913A46, "410f9fc0",
     "expiry predicate: setg -> seta (unsigned instead of signed packed date)"),
    (0x3913A56, 0x97, 0x92, 0x3913A54, "410f97c0",
     "expiry predicate: seta -> setb (secs < instead of >)"),
    (0x3913A62, 0x77, 0x73, 0x3913A62, "770e",
     "expiry predicate: ja -> jae (equal timestamp kept instead of expired)"),
    (0x3BE8877, 0x84, 0x85, 0x3BE8876, "0f84c4feffff",
     "expiry preserve_nonces hash lookup: je -> jne (inverts multi-entry protection)"),
    (0x3BE88AE, 0x84, 0x85, 0x3BE88AD, "0f848dfeffff",
     "expiry preserve_nonces 1-entry inline match: je -> jne (inverts single-entry protection)"),
    (0x3D96FE8, 0x20, 0x00, 0x3D96FE7, "7420",
     "expiry pending retain: je +0x20 -> je +0x00 (keeps emptied pending owner)"),

    # --- Primary approval (0x3be8990) ---
    (0x3BE89E1, 0x84, 0x85, 0x3BE89E0, "0f84e0000000",
     "primary zero-address test: je -> jne (inverts clear vs approve)"),
    (0x3BE8A34, 0x54, 0x55, 0x3BE8A31, "6641bc5400",
     "primary rejection status: 0x0054 -> 0x0055"),
    (0x3BE8A3C, 0x85, 0x84, 0x3BE8A3B, "0f854c030000",
     "primary bound-user == owner check: jne -> je"),
    (0x3BE8A7F, 0x85, 0x84, 0x3BE8A7E, "0f8509030000",
     "primary current-agent == next.address check: jne -> je"),
    (0x3BE8ADF, 0xA9, 0x00, 0x3BE8ADD, "0f85a9000000",
     "primary clear displaced schedule: jne +0xa9 -> jne +0x00 (skips scheduling on clear)"),
    (0x3BE8B85, 0x01, 0x00, 0x3BE8B82, "f6042401",
     "primary replace displaced schedule: test [rsp],1 -> test [rsp],0 (skips scheduling)"),

    # --- Named approval (0x3be7200) ---
    (0x3BE7220, 0x77, 0x73, 0x3BE7220, "7713",
     "named length check: ja -> jae (accepts empty name len=0)"),
    (0x3BE7266, 0x74, 0x75, 0x3BE7266, "7428",
     "named agent_to_user collision test: je -> jne"),
    (0x3BE741A, 0x75, 0x74, 0x3BE741A, "75d4",
     "named row bcmp match: jne -> je (inverts name match)"),
    (0x3BE74F8, 0x00, 0x01, 0x3BE74F7, "b900ca9a3b",
     "named schedule deadline nanos scale: 1_000_000_000 -> 1_000_000_001"),
    (0x3BE7612, 0x03, 0x02, 0x3BE760F, "4883c003",
     "named extra-agent limit offset: +3 -> +2"),
    (0x3BE764D, 0x6B, 0x00, 0x3BE764C, "746b",
     "named unlimited owner #1 bypass: je +0x6b -> je +0x00"),
    (0x3BE767D, 0x3B, 0x00, 0x3BE767C, "743b",
     "named unlimited owner #2 bypass: je +0x3b -> je +0x00"),
    (0x3BE76AD, 0x0B, 0x00, 0x3BE76AC, "740b",
     "named unlimited owner #3 bypass: je +0x0b -> je +0x00"),
    (0x3BE76B4, 0x83, 0x87, 0x3BE76B3, "0f83fa010000",
     "named cap comparison: jae -> ja (allows cap + 1 rows)"),
]

# Isolated Rust mutants in src/l1-shared/src/agent_tracker.rs.
RUST_MUTANTS = [
    ("cmp_timestamp_unsigned_ymdf",
     "(a_ymdf as i32, a_secs, a_frac).cmp(&(b_ymdf as i32, b_secs, b_frac))",
     "(a_ymdf, a_secs, a_frac).cmp(&(b_ymdf, b_secs, b_frac))"),
    ("add_six_seconds_keep_leap_nanos",
     "if frac >= 1_000_000_000 {\n        frac - 1_000_000_000\n    } else {\n        frac\n    }",
     "frac"),
    ("add_six_seconds_wrong_delay",
     "pub const REMOVAL_DELAY_SECONDS: u32 = 6;",
     "pub const REMOVAL_DELAY_SECONDS: u32 = 5;"),
    ("expire_pending_strict_lt_instead_of_le",
     "if cmp_timestamp(entry.remove_at, now) == Ordering::Greater {",
     "if cmp_timestamp(entry.remove_at, now) != Ordering::Less {"),
    ("expire_pending_keep_empty_owner",
     "            !entries.is_empty()\n        });",
     "            true\n        });"),
    ("expire_pending_shift_remove_a2u",
     "                self.agent_to_user.swap_remove(idx);",
     "                self.agent_to_user.remove(idx);"),
    ("expire_pending_ignore_preserve_nonces",
     "            if !preserve_nonces.contains(&key) {",
     "            if true {"),
    ("primary_shift_remove_on_clear",
     "current.map(|idx| self.user_to_main_agent.swap_remove(idx).1)",
     "current.map(|idx| self.user_to_main_agent.remove(idx).1)"),
    ("primary_skip_same_agent_check",
     "if *bound_user != owner || self.user_to_main_agent[idx].1.address != key {",
     "if *bound_user != owner {"),
    ("primary_skip_schedule_displaced",
     "        if let Some(old) = displaced {\n            self.schedule_removal(owner, old.address, now);\n        }",
     "        let _ = (displaced, now);"),
    ("named_allow_len_17",
     "pub const MAX_EXTRA_AGENT_NAME_LEN: usize = 16;",
     "pub const MAX_EXTRA_AGENT_NAME_LEN: usize = 17;"),
    ("named_limit_plus_2",
     "    pub const fn extra_agent_limit(bonus: u64) -> u64 {\n        bonus.saturating_mul(2).saturating_add(3)\n    }",
     "    pub const fn extra_agent_limit(bonus: u64) -> u64 {\n        bonus.saturating_mul(2).saturating_add(2)\n    }"),
    ("named_limit_gt_instead_of_ge",
     "if self.user_to_extra_agents[owner_idx].1.len() as u64 >= cap",
     "if self.user_to_extra_agents[owner_idx].1.len() as u64 > cap"),
    ("named_ignore_unlimited_owners",
     "&& !Self::is_unlimited_extra_agent_owner(&owner)",
     "&& true"),
    ("named_append_pending_instead_of_replace",
     "        if let Some((_, existing)) = self.pending.iter_mut().find(|(k, _)| *k == owner) {\n            *existing = singleton;\n        }",
     "        if let Some((_, existing)) = self.pending.iter_mut().find(|(k, _)| *k == owner) {\n            existing.extend(singleton);\n        }"),
]


def require(cond, msg):
    if not cond:
        raise SystemExit("FAIL: " + msg)


def raw_bytes(image, va, n):
    off = image.offset(va)
    return image.blob[off:off + n]


# ---------------------------------------------------------------------------
# Independent Python reference model (SipHash, hashbrown layout, chrono, state)
# ---------------------------------------------------------------------------

def rotl64(v, b):
    return ((v << b) | (v >> (64 - b))) & M64


def sip13(k0, k1, data):
    v = [
        k0 ^ 0x736F6D6570736575,
        k1 ^ 0x646F72616E646F6D,
        k0 ^ 0x6C7967656E657261,
        k1 ^ 0x7465646279746573,
    ]

    def rnd():
        v[0] = (v[0] + v[1]) & M64
        v[1] = rotl64(v[1], 13) ^ v[0]
        v[0] = rotl64(v[0], 32)
        v[2] = (v[2] + v[3]) & M64
        v[3] = rotl64(v[3], 16) ^ v[2]
        v[0] = (v[0] + v[3]) & M64
        v[3] = rotl64(v[3], 21) ^ v[0]
        v[2] = (v[2] + v[1]) & M64
        v[1] = rotl64(v[1], 17) ^ v[2]
        v[2] = rotl64(v[2], 32)

    full = (len(data) // 8) * 8
    for at in range(0, full, 8):
        word = int.from_bytes(data[at:at + 8], "little")
        v[3] ^= word
        rnd()
        v[0] ^= word
    tail = int.from_bytes(data[full:], "little") | ((len(data) & 0xFF) << 56)
    v[3] ^= tail
    rnd()
    v[0] ^= tail
    v[2] ^= 0xFF
    for _ in range(3):
        rnd()
    return v[0] ^ v[1] ^ v[2] ^ v[3]


def buckets_for(n):
    if n <= 3:
        return 4
    if n <= 7:
        return 8
    b = 16
    while (b * 7) // 8 < n:
        b <<= 1
    return b


def capacity_of(mask):
    if mask == 0:
        return 0
    if mask < 8:
        return mask
    return ((mask + 1) * 7) // 8


def table_model(hashes, buckets):
    mask = buckets - 1
    ctrl = [0xFF] * (buckets + 16)
    slots = {}
    for idx, h in enumerate(hashes):
        h2 = (h >> 57) & 0x7F
        pos = h & mask
        stride = 0
        while True:
            for offset in range(16):
                slot = (pos + offset) & mask
                if ctrl[slot] == 0xFF:
                    ctrl[slot] = h2
                    ctrl[((slot - 16) & mask) + 16] = h2
                    slots[slot] = idx
                    break
            else:
                stride += 16
                pos = (pos + stride) & mask
                continue
            break
    return ctrl, slots


def is_leap_year(year):
    y = year % 400
    return y % 4 == 0 and (y % 100 != 0 or y == 0)


def ymd_to_ce_days(year, month, day):
    months = [31, 29 if is_leap_year(year) else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    ordinal = sum(months[:month - 1]) + day
    y = year - 1
    return 365 * y + (y // 4) - (y // 100) + (y // 400) + ordinal


def packed_ymdf_from_ce_days(ce_days):
    # Matches chrono 0.4 NaiveDate::from_num_days_from_ce_opt & node115_date_from_ce_days.
    q400, rem = divmod(ce_days - 1, 146097)
    d = datetime.date(1, 1, 1) + datetime.timedelta(days=rem)
    year = q400 * 400 + d.year
    if year < -262143 or year > 262142:
        return 0
    ordinal = d.timetuple().tm_yday
    leap = is_leap_year(year)
    jan1_from_0000 = ymd_to_ce_days(year, 1, 1) + 365
    flags = (0 if leap else 8) | ((jan1_from_0000 + 3) % 7 + 1)
    return ((year & 0x7FFFF) << 13) | (ordinal << 4) | flags


def make_ts(year, month, day, hour, minute, second, frac=0):
    ymdf = packed_ymdf_from_ce_days(ymd_to_ce_days(year, month, day))
    assert ymdf != 0, (year, month, day)
    secs = hour * 3600 + minute * 60 + second
    return [ymdf, secs, frac]


def signed32(v):
    return v - (1 << 32) if (v & 0x80000000) else v


def ts_key(t):
    return (signed32(t[0]), t[1], t[2])


def model_add_six_seconds(ts):
    ymdf, secs, frac = ts
    total = secs + 6
    carry, next_secs = divmod(total, 86400)
    next_frac = frac - 1_000_000_000 if frac >= 1_000_000_000 else frac
    if carry == 0:
        return [ymdf, next_secs, next_frac]
    year = signed32(ymdf) >> 13
    ordinal = ((ymdf >> 3) & 0x3FF) >> 1
    y = year - 1
    ce_days = 365 * y + (y // 4) - (y // 100) + (y // 400) + ordinal + carry
    if ce_days > 95745399:
        return list(MAX_TIME_WORDS)
    next_ymdf = packed_ymdf_from_ce_days(ce_days)
    if next_ymdf == 0:
        return list(MAX_TIME_WORDS)
    return [next_ymdf, next_secs, next_frac]


def swap_remove_by_key(rows, key_hex):
    for i, row in enumerate(rows):
        if row[0] == key_hex:
            if i != len(rows) - 1:
                rows[i] = rows[-1]
            rows.pop()
            return True
    return False


def schedule_in_pending(pending, owner_hex, displaced_hex, now):
    entry = [[displaced_hex, model_add_six_seconds(now)]]
    for row in pending:
        if row[0] == owner_hex:
            row[1] = entry
            return
    pending.append([owner_hex, entry])


def model_case(case):
    kind = case["kind"]
    now = case["now"]
    if kind == "expire_pending":
        cutoff = ts_key(now)
        due = set()
        new_pending = []
        for owner_hex, items in case["pending"]:
            kept = []
            for addr_hex, ts in items:
                if ts_key(ts) > cutoff:
                    kept.append([addr_hex, list(ts)])
                else:
                    due.add(addr_hex)
            if kept:
                kept.sort(key=lambda r: (bytes.fromhex(r[0]), ts_key(r[1])))
                new_pending.append([owner_hex, kept])
        a2u = [[a, u] for a, u in case["a2u"]]
        nonces = [[k, list(vals)] for k, vals in case["nonces"]]
        protected = set(case["protected"])
        for key_hex in sorted(due, key=bytes.fromhex):
            swap_remove_by_key(a2u, key_hex)
            if key_hex not in protected:
                swap_remove_by_key(nonces, key_hex)
        return {
            "status": "ok",
            "pending": new_pending,
            "a2u": a2u,
            "nonces": nonces,
        }

    if kind == "approve_primary":
        primary = [[o, a, list(v) if v is not None else None] for o, a, v in case["primary"]]
        a2u = [[a, u] for a, u in case["a2u"]]
        pending = [[o, [[a, list(t)] for a, t in items]] for o, items in case["pending"]]
        owner_hex = case["owner"]
        next_addr = case["next_address"]
        next_vu = list(case["next_valid_until"]) if case["next_valid_until"] is not None else None

        cur_idx = next((i for i, r in enumerate(primary) if r[0] == owner_hex), None)
        displaced = None
        if next_addr == "00" * 20:
            if cur_idx is not None:
                displaced = primary[cur_idx][1]
                if cur_idx != len(primary) - 1:
                    primary[cur_idx] = primary[-1]
                primary.pop()
        else:
            bound = next((u for a, u in a2u if a == next_addr), None)
            if bound is not None:
                if cur_idx is None or bound != owner_hex or primary[cur_idx][1] != next_addr:
                    return {
                        "status": "ok",
                        "code": 0x0054,
                        "primary": primary,
                        "a2u": a2u,
                        "pending": pending,
                    }
                primary[cur_idx][2] = next_vu
            else:
                a2u.append([next_addr, owner_hex])
                if cur_idx is not None:
                    displaced = primary[cur_idx][1]
                    primary[cur_idx] = [owner_hex, next_addr, next_vu]
                else:
                    primary.append([owner_hex, next_addr, next_vu])

        if displaced is not None:
            schedule_in_pending(pending, owner_hex, displaced, now)
        return {
            "status": "ok",
            "code": 0x01A2,
            "primary": primary,
            "a2u": a2u,
            "pending": pending,
        }

    if kind == "approve_named":
        named = [
            [o, [[n, a, list(v) if v is not None else None] for n, a, v in rows]]
            for o, rows in case["named"]
        ]
        a2u = [[a, u] for a, u in case["a2u"]]
        pending = [[o, [[a, list(t)] for a, t in items]] for o, items in case["pending"]]
        owner_hex = case["owner"]
        name_hex = case["name_hex"]
        name_bytes = bytes.fromhex(name_hex)
        next_addr = case["next_address"]
        next_vu = list(case["next_valid_until"]) if case["next_valid_until"] is not None else None
        bonus = case["bonus"]

        if not (1 <= len(name_bytes) <= 16):
            return {
                "status": "ok",
                "code": 0x0056,
                "max_allowed": None,
                "named": named,
                "a2u": a2u,
                "pending": pending,
            }
        if any(a == next_addr for a, _ in a2u):
            return {
                "status": "ok",
                "code": 0x0059,
                "max_allowed": None,
                "named": named,
                "a2u": a2u,
                "pending": pending,
            }

        owner_row = next((r for r in named if r[0] == owner_hex), None)
        if owner_row is None:
            owner_row = [owner_hex, []]
            named.append(owner_row)
        rows = owner_row[1]

        match_idx = next((i for i, r in enumerate(rows) if r[0] == name_hex), None)
        if match_idx is not None:
            displaced = rows[match_idx][1]
            rows[match_idx] = [name_hex, next_addr, next_vu]
            schedule_in_pending(pending, owner_hex, displaced, now)
        else:
            cap = min(bonus * 2 + 3, M64)
            if len(rows) >= cap and bytes.fromhex(owner_hex) not in UNLIMITED_OWNERS:
                return {
                    "status": "ok",
                    "code": 0x005A,
                    "max_allowed": cap,
                    "named": named,
                    "a2u": a2u,
                    "pending": pending,
                }
            rows.append([name_hex, next_addr, next_vu])

        a2u.append([next_addr, owner_hex])
        return {
            "status": "ok",
            "code": 0x01A2,
            "max_allowed": None,
            "named": named,
            "a2u": a2u,
            "pending": pending,
        }

    raise ValueError("unknown case kind: %r" % (kind,))


# ---------------------------------------------------------------------------
# Offline x86-64 emulation harness via tools/x86_115.py
# ---------------------------------------------------------------------------

class TrackerHarness:
    def __init__(self, image, patches=None, poison_byte=x.STACK_MARK, check_invariants=True):
        self.image = image
        self.poison = poison_byte
        self.check_invariants = check_invariants
        self.m = x.Machine(image, patches=patches)
        self.m.memory.fresh = (
            bytes([poison_byte]) * x.STACK_SIZE,
            bytes([poison_byte]) * x.HEAP_SIZE,
        )
        self.m.memory.reset()

        for slot, dest in INTERNAL_RELATIVE_SLOTS.items():
            self.m.memory.statics[slot] = dest

        self.marks = {}
        for idx, (slot, role) in enumerate(sorted(HOOKED_SLOTS.items())):
            mark = HOOK_BASE + idx
            self.m.memory.statics[slot] = mark
            self.marks[mark] = role

        self.m.slots = {mark: self._make_hook(role) for mark, role in self.marks.items()}
        self.m.real = frozenset(ALL_FDES.keys())
        self.arena = ARENA_BASE
        self.live = {}
        self.once_called = False
        self.hashers = {}

    def _make_hook(self, role):
        def _hook(m):
            if role == "malloc":
                size = m.regs[x.RDI]
                m.regs[x.RAX] = self.alloc(size)
            elif role == "mallocx":
                size = m.regs[x.RDI]
                m.regs[x.RAX] = self.alloc(size)
            elif role == "sdallocx":
                ptr, size = m.regs[x.RDI], m.regs[x.RSI]
                if ptr != 0 and size != 0:
                    prev = self.live.pop(ptr, None)
                    if self.check_invariants:
                        require(prev == size, "sdallocx(%#x, %d) mismatch (live=%r)" % (ptr, size, prev))
            elif role in ("realloc", "rallocx"):
                ptr, new_size = m.regs[x.RDI], m.regs[x.RSI]
                old_size = self.live.pop(ptr, 0) if ptr else 0
                new_ptr = self.alloc(new_size)
                if ptr and old_size:
                    m.memory.copy(new_ptr, ptr, min(old_size, new_size))
                m.regs[x.RAX] = new_ptr
            elif role in ("memcpy", "memmove"):
                dst, src, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
                if n:
                    m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
                m.regs[x.RAX] = dst
            elif role == "memset":
                dst, val, n = m.regs[x.RDI], m.regs[x.RSI] & 0xFF, m.regs[x.RDX]
                if n:
                    m.memory.put_bytes(dst, bytes([val]) * n)
                m.regs[x.RAX] = dst
            elif role in ("memcmp", "bcmp"):
                a, b, n = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
                ba = m.memory.bytes_at(a, n) if n else b""
                bb = m.memory.bytes_at(b, n) if n else b""
                if ba == bb:
                    res = 0
                else:
                    for x1, x2 in zip(ba, bb):
                        if x1 != x2:
                            res = (x1 - x2) & 0xFFFFFFFF
                            break
                m.regs[x.RAX] = res
            elif role == "once_call":
                require(m.regs[x.RDI] == ONCE_VA and m.regs[x.RSI] == 1,
                        "unexpected Once::call args (%#x, %d)" % (m.regs[x.RDI], m.regs[x.RSI]))
                self.once_called = True
                m.memory.statics[ONCE_VA] = 0
            else:
                raise x.Panicked(role)
        return _hook

    def alloc(self, size):
        size = max(size, 1)
        addr = (self.arena + 15) & ~15
        end = addr + size
        require(end <= ARENA_END, "emulator arena exhausted")
        self.arena = end
        self.live[addr] = size
        self.m.memory.put_bytes(addr, bytes([self.poison]) * size)
        return addr

    def wr(self, va, val, width=8):
        self.m.memory.write(va, width, val)

    def rd(self, va, width=8):
        return self.m.memory.read(va, width)

    def put(self, va, data):
        self.m.memory.put_bytes(va, data)

    def get(self, va, n):
        return self.m.memory.bytes_at(va, n) if n else b""

    def call(self, entry, regs):
        return self.m.run(entry, regs)

    def target_hash(self, k0, k1, key):
        self.put(KEYBUF_VA, key)
        h = self.call(FN_HASH, {x.RDI: k0, x.RSI: k1, x.RDX: KEYBUF_VA})
        if self.check_invariants:
            require(h == sip13(k0, k1, key), "0x4717440 SipHash-1-3 mismatch")
        return h

    def encode_opt_ts(self, ts):
        if ts is None:
            return struct.pack("<I", 0) + bytes([self.poison]) * 8
        return struct.pack("<III", ts[0], ts[1], ts[2])

    def decode_opt_ts(self, raw12):
        ymdf, secs, frac = struct.unpack("<III", raw12)
        if ymdf == 0:
            return None
        return [ymdf, secs, frac]

    def build_map(self, base, kind, bodies, keys, spare=0):
        stride, hoff, koff = LAYOUT[kind]
        k0, k1 = self.hashers[kind]
        n = len(bodies)
        cap = n + spare
        ptr = self.alloc(cap * stride) if cap else 8
        hashes = []
        for i, (body, key) in enumerate(zip(bodies, keys)):
            h = self.target_hash(k0, k1, key)
            hashes.append(h)
            e = bytearray(body)
            e[hoff:hoff + 8] = h.to_bytes(8, "little")
            e[koff:koff + 20] = key
            self.put(ptr + i * stride, bytes(e))
        if n == 0:
            ctrl, mask, growth = EMPTY_GROUP, 0, 0
        else:
            buckets = buckets_for(n)
            data_bytes = (8 * buckets + 15) & ~15
            mem = self.alloc(data_bytes + buckets + 16)
            ctrl = mem + data_bytes
            cbytes, slots = table_model(hashes, buckets)
            self.put(ctrl, bytes(cbytes))
            for slot, idx in slots.items():
                self.wr(ctrl - 8 * (slot + 1), idx)
            mask = buckets - 1
            growth = capacity_of(mask) - n
        for k, v in enumerate((cap, ptr, n, ctrl, mask, growth, n, k0, k1)):
            self.wr(base + 8 * k, v)

    def build_set(self, at, items):
        for k in range(3):
            self.wr(at + 8 * k, 0)
        for addr_hex, ts in items:
            self.put(KEYBUF_VA, bytes.fromhex(addr_hex) + struct.pack("<III", ts[0], ts[1], ts[2]))
            self.call(FN_SET_INSERT, {x.RDI: at, x.RSI: KEYBUF_VA})

    def walk_set(self, at):
        root, height, length = self.rd(at), self.rd(at + 8), self.rd(at + 16)
        out, nodes = [], []

        def walk(node, h):
            nodes.append((node, INTERNAL_SIZE if h else LEAF_SIZE))
            n = self.rd(node + NODE_LEN, 2)
            if self.check_invariants:
                require(1 <= n <= 11 or (node == root and h == 0 and n == 0), "BTree node len")
            for i in range(n + 1):
                if h:
                    child = self.rd(node + NODE_EDGES + 8 * i)
                    if self.check_invariants:
                        require(self.rd(child + 0x160) == node and self.rd(child + 0x168, 2) == i,
                                "BTree parent link mismatch")
                    walk(child, h - 1)
                if i < n:
                    raw = self.get(node + 0x20 * i, 32)
                    out.append([raw[:20].hex(), list(struct.unpack("<III", raw[20:]))])

        if root:
            walk(root, height)
        if self.check_invariants:
            require(len(out) == length, "BTreeSet len mismatch")
        return out, nodes

    def read_map(self, base, kind):
        stride, hoff, koff = LAYOUT[kind]
        cap, ptr, n, ctrl, mask, growth, items, k0, k1 = [self.rd(base + 8 * k) for k in range(9)]
        rows = [self.get(ptr + i * stride, stride) for i in range(n)]
        if self.check_invariants:
            require(items == n, "%s: table items != entries len" % kind)
            require((k0, k1) == tuple(self.hashers[kind]), "%s: hasher mutated" % kind)
            found = {}
            if mask:
                cbytes = self.get(ctrl, mask + 1 + 16)
                for s in range(mask + 1):
                    if not (cbytes[s] & 0x80):
                        idx = self.rd(ctrl - 8 * (s + 1))
                        require(idx < n and idx not in found, "%s: duplicate/OOB index %d" % (kind, idx))
                        h = int.from_bytes(rows[idx][hoff:hoff + 8], "little")
                        require(cbytes[s] == (h >> 57), "%s: h2 mismatch" % kind)
                        found[idx] = s
                    require(cbytes[((s - 16) & mask) + 16] == cbytes[s], "%s: control mirror mismatch" % kind)
                deleted = sum(1 for s in range(mask + 1) if cbytes[s] == 0x80)
                require(growth + n + deleted == capacity_of(mask), "%s: growth_left mismatch" % kind)
            require(len(found) == n, "%s: missing indexed entry" % kind)
            for row in rows:
                h = int.from_bytes(row[hoff:hoff + 8], "little")
                require(h == sip13(k0, k1, row[koff:koff + 20]), "%s: stored hash mismatch" % kind)
        table_base = (ctrl - ((8 * (mask + 1) + 15) & ~15)) if mask else None
        return {"cap": cap, "ptr": ptr, "ctrl": ctrl, "mask": mask, "rows": rows, "table": table_base}

    def build_pending_map(self, entries, spare=0):
        bodies, keys = [], []
        for owner_hex, items in entries:
            scratch = self.alloc(24)
            self.build_set(scratch, items)
            bodies.append(bytes(8) + self.get(scratch, 24) + bytes(0x18))
            keys.append(bytes.fromhex(owner_hex))
            del self.live[scratch]
        self.build_map(TRACKER_VA + PENDING_OFF, "pending", bodies, keys, spare=spare)

    def read_pending_map(self, reach):
        pm = self.read_map(TRACKER_VA + PENDING_OFF, "pending")
        out = []
        for row in pm["rows"]:
            scratch = self.alloc(24)
            self.put(scratch, row[8:0x20])
            items, nodes = self.walk_set(scratch)
            del self.live[scratch]
            for node, size in nodes:
                reach.add(node)
                if self.check_invariants:
                    require(self.live.get(node) == size, "BTree node allocation size mismatch")
            out.append([row[0x20:0x34].hex(), items])
        if pm["cap"]:
            reach.add(pm["ptr"])
        if pm["table"] is not None:
            reach.add(pm["table"])
        return out

    def run_case(self, case):
        kind = case["kind"]
        self.hashers = {k: tuple(v) for k, v in case["hashers"].items()}
        self.put(TRACKER_VA, bytes([self.poison]) * TRACKER_SIZE)
        self.put(STATUS_VA, bytes([self.poison]) * 16)
        self.put(NOW_VA, struct.pack("<III", *case["now"]))

        reach = set()

        if kind == "expire_pending":
            untouched_before = self.get(TRACKER_VA, A2U_OFF)
            self.build_map(
                TRACKER_VA + A2U_OFF,
                "a2u",
                [bytes(0x1C) + bytes.fromhex(u) for _, u in case["a2u"]],
                [bytes.fromhex(a) for a, _ in case["a2u"]],
                spare=case.get("spare", 0),
            )
            nonce_bodies = []
            nonce_keys = []
            for key_hex, vals in case["nonces"]:
                cap = case.get("nonce_cap", max(len(vals) + 2, 4)) if vals else case.get("empty_nonce_cap", 0)
                head = case.get("nonce_head", 0) % cap if cap else 0
                vp = self.alloc(8 * cap) if cap else 8
                for j in range(cap):
                    self.wr(vp + 8 * j, 0xDEADBEEFCAFEBABE)
                for j, val in enumerate(vals):
                    self.wr(vp + 8 * ((head + j) % cap), val)
                nonce_bodies.append(struct.pack("<QQQQ", cap, vp, head, len(vals)) + bytes(0x20))
                nonce_keys.append(bytes.fromhex(key_hex))
            self.build_map(TRACKER_VA + NONCES_OFF, "nonces", nonce_bodies, nonce_keys, spare=case.get("spare", 0))
            self.build_pending_map(case["pending"], spare=case.get("spare", 0))
            prot_keys = [bytes.fromhex(k) for k in case["protected"]]
            self.build_map(PROTECTED_VA, "protected", [bytes(0x60)] * len(prot_keys), prot_keys)

            # Clear instruction trace from setup helper calls so coverage measures ONLY the target call!
            self.m.seen.clear()
            self.m.steps = 0
            self.call(FN_EXPIRY, {x.RDI: TRACKER_VA, x.RSI: NOW_VA, x.RDX: PROTECTED_VA})

            if self.check_invariants:
                require(self.get(TRACKER_VA, A2U_OFF) == untouched_before,
                        "0x3be8660 touched primary/named maps")
            pending_out = self.read_pending_map(reach)
            a2u_map = self.read_map(TRACKER_VA + A2U_OFF, "a2u")
            nonces_map = self.read_map(TRACKER_VA + NONCES_OFF, "nonces")
            prot_map = self.read_map(PROTECTED_VA, "protected")

            a2u_out = [[r[0x08:0x1C].hex(), r[0x1C:0x30].hex()] for r in a2u_map["rows"]]
            nonces_out = []
            for row in nonces_map["rows"]:
                cap, vp, head, length = struct.unpack_from("<QQQQ", row)
                vals = [self.rd(vp + 8 * ((head + j) % cap)) for j in range(length)] if length else []
                nonces_out.append([row[0x28:0x3C].hex(), vals])
                if cap:
                    reach.add(vp)
            for mp in (a2u_map, nonces_map, prot_map):
                if mp["cap"]:
                    reach.add(mp["ptr"])
                if mp["table"] is not None:
                    reach.add(mp["table"])
            if self.check_invariants:
                require(set(self.live.keys()) == reach,
                        "0x3be8660 live allocation leak/mismatch: extra=%s missing=%s"
                        % (set(self.live.keys()) - reach, reach - set(self.live.keys())))
            return {
                "status": "ok",
                "pending": pending_out,
                "a2u": a2u_out,
                "nonces": nonces_out,
            }, set(self.m.seen), self.m.steps

        if kind == "approve_primary":
            self.build_map(
                TRACKER_VA + PRIMARY_OFF,
                "primary",
                [self.encode_opt_ts(v) + bytes.fromhex(a) + bytes(0x20) for _, a, v in case["primary"]],
                [bytes.fromhex(o) for o, _, _ in case["primary"]],
                spare=case.get("spare", 0),
            )
            self.build_map(
                TRACKER_VA + A2U_OFF,
                "a2u",
                [bytes(0x1C) + bytes.fromhex(u) for _, u in case["a2u"]],
                [bytes.fromhex(a) for a, _ in case["a2u"]],
                spare=case.get("a2u_spare", 0),
            )
            self.build_pending_map(case["pending"], spare=case.get("pending_spare", 0))
            untouched_before = (
                self.get(TRACKER_VA + NAMED_OFF, A2U_OFF - NAMED_OFF)
                + self.get(TRACKER_VA + NONCES_OFF, PENDING_OFF - NONCES_OFF)
            )
            self.put(OWNER_VA, bytes.fromhex(case["owner"]))
            self.put(AGENT_VA, self.encode_opt_ts(case["next_valid_until"]) + bytes.fromhex(case["next_address"]))

            self.m.seen.clear()
            self.m.steps = 0
            ret = self.call(FN_PRIMARY, {
                x.RDI: STATUS_VA,
                x.RSI: TRACKER_VA,
                x.RDX: OWNER_VA,
                x.RCX: NOW_VA,
                x.R8: AGENT_VA,
            })
            if self.check_invariants:
                require(ret == STATUS_VA, "0x3be8990 sret pointer mismatch")
                require(self.get(STATUS_VA + 2, 14) == bytes([self.poison]) * 14,
                        "0x3be8990 overwrote status padding bytes")
                untouched_after = (
                    self.get(TRACKER_VA + NAMED_OFF, A2U_OFF - NAMED_OFF)
                    + self.get(TRACKER_VA + NONCES_OFF, PENDING_OFF - NONCES_OFF)
                )
                require(untouched_after == untouched_before, "0x3be8990 touched named/nonces maps")
            code = self.rd(STATUS_VA, 2)
            primary_map = self.read_map(TRACKER_VA + PRIMARY_OFF, "primary")
            a2u_map = self.read_map(TRACKER_VA + A2U_OFF, "a2u")
            pending_out = self.read_pending_map(reach)
            primary_out = [
                [r[0x28:0x3C].hex(), r[0x0C:0x20].hex(), self.decode_opt_ts(r[0x00:0x0C])]
                for r in primary_map["rows"]
            ]
            a2u_out = [[r[0x08:0x1C].hex(), r[0x1C:0x30].hex()] for r in a2u_map["rows"]]
            for mp in (primary_map, a2u_map):
                if mp["cap"]:
                    reach.add(mp["ptr"])
                if mp["table"] is not None:
                    reach.add(mp["table"])
            if self.check_invariants:
                require(set(self.live.keys()) == reach,
                        "0x3be8990 live allocation leak/mismatch: extra=%s missing=%s"
                        % (set(self.live.keys()) - reach, reach - set(self.live.keys())))
            return {
                "status": "ok",
                "code": code,
                "primary": primary_out,
                "a2u": a2u_out,
                "pending": pending_out,
            }, set(self.m.seen), self.m.steps

        if kind == "approve_named":
            self.m.memory.statics[ONCE_VA] = case.get("once_state", 3)
            named_bodies = []
            named_keys = []
            for owner_hex, rows in case["named"]:
                cap = len(rows) + case.get("vec_spare", 0)
                vbuf = self.alloc(cap * EXTRA_SIZE) if cap else 8
                for i, (rname_hex, raddr_hex, rvu) in enumerate(rows):
                    rb = bytes.fromhex(rname_hex)
                    rcap = len(rb)
                    rptr = self.alloc(rcap) if rcap else 1
                    if rcap:
                        self.put(rptr, rb)
                    row_bytes = (
                        struct.pack("<QQQ", rcap, rptr, len(rb))
                        + self.encode_opt_ts(rvu)
                        + bytes.fromhex(raddr_hex)
                    )
                    self.put(vbuf + i * EXTRA_SIZE, row_bytes)
                named_bodies.append(struct.pack("<QQQ", cap, vbuf, len(rows)) + bytes(0x20))
                named_keys.append(bytes.fromhex(owner_hex))
            self.build_map(TRACKER_VA + NAMED_OFF, "named", named_bodies, named_keys, spare=case.get("spare", 0))
            self.build_map(
                TRACKER_VA + A2U_OFF,
                "a2u",
                [bytes(0x1C) + bytes.fromhex(u) for _, u in case["a2u"]],
                [bytes.fromhex(a) for a, _ in case["a2u"]],
                spare=case.get("a2u_spare", 0),
            )
            self.build_pending_map(case["pending"], spare=case.get("pending_spare", 0))
            untouched_before = (
                self.get(TRACKER_VA + PRIMARY_OFF, NAMED_OFF - PRIMARY_OFF)
                + self.get(TRACKER_VA + NONCES_OFF, PENDING_OFF - NONCES_OFF)
            )
            self.put(OWNER_VA, bytes.fromhex(case["owner"]))
            nb = bytes.fromhex(case["name_hex"])
            ncap = len(nb)
            nptr = self.alloc(ncap) if ncap else 1
            if ncap:
                self.put(nptr, nb)
            self.put(
                AGENT_VA,
                struct.pack("<QQQ", ncap, nptr, len(nb))
                + self.encode_opt_ts(case["next_valid_until"])
                + bytes.fromhex(case["next_address"]),
            )

            self.m.seen.clear()
            self.m.steps = 0
            ret = self.call(FN_NAMED, {
                x.RDI: STATUS_VA,
                x.RSI: TRACKER_VA,
                x.RDX: OWNER_VA,
                x.RCX: NOW_VA,
                x.R8: AGENT_VA,
                x.R9: case["bonus"],
            })
            code = self.rd(STATUS_VA, 2)
            max_allowed = self.rd(STATUS_VA + 8, 8) if code == 0x005A else None
            if self.check_invariants:
                require(ret == STATUS_VA, "0x3be7200 sret pointer mismatch")
                require(self.get(STATUS_VA + 2, 6) == bytes([self.poison]) * 6,
                        "0x3be7200 overwrote sret +2..+8 padding")
                if code != 0x005A:
                    require(self.get(STATUS_VA + 8, 8) == bytes([self.poison]) * 8,
                            "0x3be7200 wrote +8 payload on non-0x5a status %#x" % code)
                untouched_after = (
                    self.get(TRACKER_VA + PRIMARY_OFF, NAMED_OFF - PRIMARY_OFF)
                    + self.get(TRACKER_VA + NONCES_OFF, PENDING_OFF - NONCES_OFF)
                )
                require(untouched_after == untouched_before, "0x3be7200 touched primary/nonces maps")

            named_map = self.read_map(TRACKER_VA + NAMED_OFF, "named")
            a2u_map = self.read_map(TRACKER_VA + A2U_OFF, "a2u")
            pending_out = self.read_pending_map(reach)
            named_out = []
            for row in named_map["rows"]:
                vcap, vptr, vlen = struct.unpack_from("<QQQ", row)
                if vcap:
                    reach.add(vptr)
                erows = []
                for i in range(vlen):
                    e = self.get(vptr + i * EXTRA_SIZE, EXTRA_SIZE)
                    rcap, rptr, rlen = struct.unpack_from("<QQQ", e)
                    if rcap:
                        reach.add(rptr)
                    rname = self.get(rptr, rlen).hex() if rlen else ""
                    rvu = self.decode_opt_ts(e[0x18:0x24])
                    raddr = e[0x24:0x38].hex()
                    erows.append([rname, raddr, rvu])
                named_out.append([row[0x20:0x34].hex(), erows])
            a2u_out = [[r[0x08:0x1C].hex(), r[0x1C:0x30].hex()] for r in a2u_map["rows"]]
            for mp in (named_map, a2u_map):
                if mp["cap"]:
                    reach.add(mp["ptr"])
                if mp["table"] is not None:
                    reach.add(mp["table"])
            if self.check_invariants:
                require(set(self.live.keys()) == reach,
                        "0x3be7200 live allocation leak/mismatch: extra=%s missing=%s"
                        % (set(self.live.keys()) - reach, reach - set(self.live.keys())))
            return {
                "status": "ok",
                "code": code,
                "max_allowed": max_allowed,
                "named": named_out,
                "a2u": a2u_out,
                "pending": pending_out,
            }, set(self.m.seen), self.m.steps

        raise ValueError("unknown case kind: %r" % (kind,))


def emulate_case(image, case, patches=None, poison_byte=x.STACK_MARK, check_invariants=True):
    h = TrackerHarness(image, patches=patches, poison_byte=poison_byte, check_invariants=check_invariants)
    return h.run_case(case)


# ---------------------------------------------------------------------------
# Deterministic vector suite covering 100% of reachable non-pad/non-unwind insns
# ---------------------------------------------------------------------------

def addr(seed):
    return hashlib.sha256(("agent-tracker-addr-%d" % seed).encode()).digest()[:20].hex()


def build_cases():
    ZERO = "00" * 20
    O1, O2, O3, O4 = addr(1), addr(2), addr(3), addr(4)
    A = [addr(100 + i) for i in range(25)]
    # Sort A so lexicographic order is explicit in tests.
    A.sort(key=bytes.fromhex)
    U1, U2, U3 = (u.hex() for u in UNLIMITED_OWNERS)

    H_EXP = {"a2u": [11, 22], "nonces": [33, 44], "pending": [55, 66], "protected": [77, 88]}
    H_PRI = {"primary": [101, 202], "a2u": [303, 404], "pending": [505, 606]}
    H_NAM = {"named": [707, 808], "a2u": [909, 1010], "pending": [1111, 1212]}

    T_BASE = make_ts(2025, 1, 2, 12, 0, 0, 500_000_000)
    T_MINUS_1NS = make_ts(2025, 1, 2, 12, 0, 0, 499_999_999)
    T_PLUS_1NS = make_ts(2025, 1, 2, 12, 0, 0, 500_000_001)
    T_MINUS_1S = make_ts(2025, 1, 2, 11, 59, 59, 500_000_000)
    T_PLUS_1S = make_ts(2025, 1, 2, 12, 0, 1, 500_000_000)
    T_PREV_DAY = make_ts(2025, 1, 1, 23, 59, 59, 999_999_999)
    T_NEXT_DAY = make_ts(2025, 1, 3, 0, 0, 0, 0)
    T_NEG_1 = make_ts(-1, 12, 31, 23, 59, 54, 0)
    T_NEG_100 = make_ts(-100, 6, 15, 0, 0, 0, 0)
    T_YEAR_0 = make_ts(0, 1, 1, 0, 0, 0, 0)
    T_LEAP_DAY_ROLL = make_ts(2024, 2, 28, 23, 59, 55, 123_456)
    T_YEAR_ROLL = make_ts(2024, 12, 31, 23, 59, 59, 0)
    T_LEAP_SEC_MID = make_ts(2025, 1, 2, 12, 34, 59, 1_234_567_890)
    T_LEAP_SEC_ROLL = make_ts(2016, 12, 31, 23, 59, 59, 1_500_000_000)
    T_MAX_NO_OVF = make_ts(262142, 12, 31, 23, 59, 53, 999_999_999)
    T_MAX_OVF = make_ts(262142, 12, 31, 23, 59, 54, 0)
    T_MAX_LEAP_OVF = make_ts(262142, 12, 31, 23, 59, 59, 1_500_000_000)
    T_FUTURE = make_ts(2026, 6, 1, 0, 0, 0, 0)
    T_FUTURE_2 = make_ts(2027, 7, 2, 8, 9, 10, 250_000_000)

    def exp(cid, now, pending, a2u, nonces, protected, **kw):
        c = {
            "id": cid, "kind": "expire_pending", "now": now,
            "pending": pending, "a2u": a2u, "nonces": nonces,
            "protected": protected, "hashers": H_EXP,
        }
        c.update(kw)
        return c

    def pri(cid, owner, now, next_addr, next_vu, primary, a2u, pending, **kw):
        c = {
            "id": cid, "kind": "approve_primary", "owner": owner, "now": now,
            "next_address": next_addr, "next_valid_until": next_vu,
            "primary": primary, "a2u": a2u, "pending": pending, "hashers": H_PRI,
        }
        c.update(kw)
        return c

    def nam(cid, owner, now, name_bytes, next_addr, next_vu, bonus, named, a2u, pending, **kw):
        c = {
            "id": cid, "kind": "approve_named", "owner": owner, "now": now,
            "name_hex": name_bytes.hex(), "next_address": next_addr,
            "next_valid_until": next_vu, "bonus": bonus,
            "named": named, "a2u": a2u, "pending": pending, "hashers": H_NAM,
            "once_state": kw.pop("once_state", 3),
        }
        c.update(kw)
        return c

    cases = [
        # ==================== 0x3be8660: expire_pending (22 vectors) ====================
        exp("exp_empty_all", T_BASE, [], [], [], []),
        exp("exp_none_due_strict_future", T_BASE,
            [[O1, [[A[0], T_PLUS_1NS], [A[1], T_PLUS_1S], [A[2], T_NEXT_DAY]]]],
            [[A[0], O1], [A[1], O1]], [[A[0], [1, 2]]], []),
        exp("exp_exact_cutoff_equal_is_due", T_BASE,
            [[O1, [[A[0], T_BASE], [A[1], T_PLUS_1NS]]]],
            [[A[0], O1], [A[1], O1]], [[A[0], [10, 20]], [A[1], [30]]], []),
        exp("exp_nanos_secs_date_boundaries", T_BASE,
            [[O1, [[A[0], T_MINUS_1NS], [A[1], T_MINUS_1S], [A[2], T_PREV_DAY], [A[3], T_PLUS_1NS]]]],
            [[A[0], O1], [A[1], O1], [A[2], O1], [A[3], O1]],
            [[A[0], [1]], [A[1], [2]], [A[2], [3]], [A[3], [4]]], []),
        exp("exp_signed_negative_date_due_vs_pos_now", T_YEAR_0,
            [[O1, [[A[0], T_NEG_100], [A[1], T_NEG_1], [A[2], T_BASE]]]],
            [[A[0], O1], [A[1], O1], [A[2], O1]],
            [[A[0], [7]], [A[1], [8]], [A[2], [9]]], []),
        exp("exp_signed_positive_date_kept_vs_neg_now", T_NEG_1,
            [[O1, [[A[0], T_NEG_100], [A[1], T_YEAR_0]]]],
            [[A[0], O1], [A[1], O1]], [[A[0], [1]], [A[1], [2]]], []),
        exp("exp_a2u_len0_skip", T_BASE,
            [[O1, [[A[0], T_BASE]]]], [], [[A[0], [42]]], []),
        exp("exp_a2u_len1_inline_hit", T_BASE,
            [[O1, [[A[0], T_BASE]]]], [[A[0], O1]], [[A[0], [1, 2, 3]]], []),
        exp("exp_a2u_len1_inline_miss", T_BASE,
            [[O1, [[A[0], T_BASE]]]], [[A[1], O1]], [[A[1], [9]]], []),
        exp("exp_a2u_swap_remove_order", T_BASE,
            [[O1, [[A[0], T_BASE]]]],
            [[A[0], O1], [A[1], O2], [A[2], O3], [A[3], O4]],
            [[A[0], [100]], [A[1], [200]], [A[2], [300]], [A[3], [400]]], []),
        exp("exp_protected_len1_inline_hit", T_BASE,
            [[O1, [[A[0], T_BASE]]]], [[A[0], O1], [A[1], O2]],
            [[A[0], [11, 22]], [A[1], [33]]], [A[0]], nonce_head=2),
        exp("exp_protected_len1_inline_miss", T_BASE,
            [[O1, [[A[0], T_BASE]]]], [[A[0], O1], [A[1], O2]],
            [[A[0], [11, 22]], [A[1], [33]]], [A[1]], nonce_head=3),
        exp("exp_protected_multi_hash_hit_and_miss", T_BASE,
            [[O1, [[A[0], T_BASE], [A[1], T_BASE], [A[2], T_BASE]]]],
            [[A[0], O1], [A[1], O1], [A[2], O1], [A[3], O2]],
            [[A[0], [1, 2]], [A[1], [3, 4]], [A[2], [5, 6]], [A[3], [7, 8]]],
            [A[1], A[4], A[5]], nonce_head=3),
        exp("exp_nonce_zero_cap_no_free", T_BASE,
            [[O1, [[A[0], T_BASE]]]], [[A[0], O1]], [[A[0], []]], [], empty_nonce_cap=0),
        exp("exp_nonce_wrapped_ring_kept_and_freed", T_BASE,
            [[O1, [[A[0], T_BASE], [A[1], T_PLUS_1S]]]],
            [[A[0], O1], [A[1], O1]],
            [[A[0], [10, 20, 30]], [A[1], [40, 50, 60]]], [], nonce_cap=4, nonce_head=3),
        exp("exp_empty_owner_shift_remove_order", T_BASE,
            [[O1, [[A[0], T_PLUS_1S]]], [O2, [[A[1], T_BASE]]], [O3, [[A[2], T_PLUS_1S]]], [O4, [[A[3], T_BASE]]]],
            [[A[1], O2], [A[3], O4]], [[A[1], [1]], [A[3], [2]]], []),
        exp("exp_duplicate_due_key_two_owners", T_BASE,
            [[O1, [[A[0], T_BASE]]], [O2, [[A[0], T_MINUS_1S], [A[1], T_PLUS_1S]]]],
            [[A[0], O1], [A[1], O2]], [[A[0], [5]], [A[1], [6]]], []),
        exp("exp_key_order_determines_swap_remove", T_BASE,
            # Pending inserts A[3] before A[1]; expiry walks sorted BTreeSet -> A[1] then A[3]!
            [[O1, [[A[3], T_BASE]]], [O2, [[A[1], T_BASE]]]],
            [[A[0], O1], [A[1], O2], [A[2], O3], [A[3], O1], [A[4], O4]],
            [[A[0], [1]], [A[1], [2]], [A[2], [3]], [A[3], [4]], [A[4], [5]]], []),
        exp("exp_tall_btreeset_partial_extract", T_BASE,
            [[O1, [[A[i], T_MINUS_1S if i % 2 == 0 else T_PLUS_1S] for i in range(18)]]],
            [[A[i], O1] for i in range(18)],
            [[A[i], [i, i + 100]] for i in range(18)],
            [A[0], A[4], A[8]]),
        exp("exp_tall_btreeset_full_drop", T_BASE,
            [[O1, [[A[i], T_BASE] for i in range(16)]], [O2, [[A[17], T_PLUS_1S]]]],
            [[A[i], O1] for i in range(16)],
            [[A[i], [i]] for i in range(16)], [A[2], A[10]]),
        exp("exp_due_vec_growth_and_tall_due_set", T_BASE,
            [[O1, [[A[i], T_MINUS_1NS] for i in range(15)]]],
            [[A[i], O1] for i in range(15)],
            [[A[i], [i + 1]] for i in range(15)], [A[14]]),
        exp("exp_leap_second_cutoff", T_LEAP_SEC_MID,
            [[O1, [[A[0], T_LEAP_SEC_MID], [A[1], make_ts(2025, 1, 2, 12, 34, 59, 1_234_567_891)]]]],
            [[A[0], O1], [A[1], O1]], [[A[0], [99]], [A[1], [100]]], []),

        # ==================== 0x3be8990: approve_primary (22 vectors) ====================
        pri("pri_clear_absent_owner", O1, T_BASE, ZERO, None,
            [[O2, A[0], T_FUTURE]], [[A[0], O2]], []),
        pri("pri_clear_existing_swap_remove_and_schedule", O1, T_BASE, ZERO, None,
            [[O1, A[0], T_FUTURE], [O2, A[1], None], [O3, A[2], T_FUTURE_2]],
            [[A[0], O1], [A[1], O2], [A[2], O3]], []),
        pri("pri_clear_replaces_existing_pending_set", O1, T_BASE, ZERO, None,
            [[O1, A[0], None]], [[A[0], O1]],
            [[O1, [[A[5], T_FUTURE], [A[6], T_FUTURE_2]]]]),
        pri("pri_clear_replaces_tall_pending_set", O1, T_BASE, ZERO, None,
            [[O1, A[0], None]], [[A[0], O1]],
            [[O1, [[A[i], T_FUTURE] for i in range(1, 15)]]]),
        pri("pri_first_primary_none_valid_until", O1, T_BASE, A[0], None, [], [], []),
        pri("pri_first_primary_some_valid_until_with_growth", O1, T_BASE, A[4], T_FUTURE,
            [[O2, A[0], None], [O3, A[1], T_FUTURE], [O4, A[2], None]],
            [[A[0], O2], [A[1], O3], [A[2], O4]], []),
        pri("pri_replace_existing_schedules_new_pending", O1, T_BASE, A[5], T_FUTURE_2,
            [[O1, A[0], T_FUTURE], [O2, A[1], None]],
            [[A[0], O1], [A[1], O2]], []),
        pri("pri_replace_existing_replaces_pending_and_grows", O2, T_BASE, A[6], None,
            [[O1, A[0], None], [O2, A[1], T_FUTURE]],
            [[A[0], O1], [A[1], O2]],
            [[O1, [[A[7], T_FUTURE]]], [O2, [[A[8], T_FUTURE], [A[9], T_FUTURE_2]]], [O3, [[A[10], T_FUTURE]]]]),
        pri("pri_reapprove_same_agent_updates_valid_until_some", O1, T_BASE, A[0], T_FUTURE_2,
            [[O1, A[0], T_FUTURE]], [[A[0], O1]], [[O1, [[A[5], T_FUTURE]]]]),
        pri("pri_reapprove_same_agent_clears_valid_until_none", O1, T_BASE, A[0], None,
            [[O1, A[0], T_FUTURE]], [[A[0], O1]], []),
        pri("pri_reject_bound_to_other_user", O1, T_BASE, A[1], T_FUTURE,
            [[O1, A[0], None], [O2, A[1], None]],
            [[A[0], O1], [A[1], O2]], []),
        pri("pri_reject_bound_to_self_without_primary", O1, T_BASE, A[0], T_FUTURE,
            [], [[A[0], O1]], []),
        pri("pri_reject_bound_to_self_as_non_primary", O1, T_BASE, A[1], T_FUTURE,
            [[O1, A[0], None]], [[A[0], O1], [A[1], O1]], []),
        pri("pri_deadline_leap_day_rollover", O1, T_LEAP_DAY_ROLL, A[1], None,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_deadline_year_rollover", O1, T_YEAR_ROLL, A[1], T_FUTURE,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_deadline_neg_year_to_zero", O1, T_NEG_1, A[1], None,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_deadline_leap_second_mid_day", O1, T_LEAP_SEC_MID, A[1], None,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_deadline_leap_second_year_rollover", O1, T_LEAP_SEC_ROLL, A[1], None,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_deadline_max_no_overflow", O1, T_MAX_NO_OVF, A[1], None,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_deadline_max_overflow_fallback", O1, T_MAX_OVF, A[1], None,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_deadline_max_leap_overflow_fallback", O1, T_MAX_LEAP_OVF, A[1], None,
            [[O1, A[0], None]], [[A[0], O1]], []),
        pri("pri_pending_map_table_growth", O4, T_BASE, ZERO, None,
            [[O4, A[4], None]], [[A[4], O4]],
            [[O1, [[A[1], T_FUTURE]]], [O2, [[A[2], T_FUTURE]]], [O3, [[A[3], T_FUTURE]]]]),

        # ==================== 0x3be7200: approve_named (28 vectors) ====================
        nam("nam_reject_empty_name", O1, T_BASE, b"", A[0], None, 0, [], [], []),
        nam("nam_reject_empty_name_before_bound_agent", O1, T_BASE, b"", A[0], None, 0,
            [], [[A[0], O2]], []),
        nam("nam_reject_len_17_ascii", O1, T_BASE, b"0123456789abcdefg", A[0], T_FUTURE, 0,
            [], [], []),
        nam("nam_reject_len_17_utf8", O1, T_BASE, "ééééééééa".encode("utf-8"), A[0], None, 0,
            [], [], []),
        nam("nam_accept_len_1_min", O1, T_BASE, b"a", A[0], None, 0, [], [], []),
        nam("nam_accept_len_16_max_ascii", O1, T_BASE, b"0123456789abcdef", A[0], T_FUTURE, 0,
            [], [], []),
        nam("nam_accept_len_16_max_utf8", O1, T_BASE, "éééééééé".encode("utf-8"), A[0], None, 0,
            [], [], []),
        nam("nam_reject_agent_bound_other_user", O1, T_BASE, b"bot1", A[0], None, 0,
            [], [[A[0], O2]], []),
        nam("nam_reject_agent_bound_same_user", O1, T_BASE, b"bot1", A[0], T_FUTURE, 0,
            [[O1, [[b"bot1".hex(), A[0], None]]]], [[A[0], O1]], []),
        nam("nam_append_at_limit_minus_1", O1, T_BASE, b"b3", A[2], T_FUTURE, 0,
            [[O1, [[b"b1".hex(), A[0], None], [b"b2".hex(), A[1], T_FUTURE]]]],
            [[A[0], O1], [A[1], O1]], []),
        nam("nam_reject_at_limit_once_3", O1, T_BASE, b"b4", A[3], None, 0,
            [[O1, [[b"b1".hex(), A[0], None], [b"b2".hex(), A[1], None], [b"b3".hex(), A[2], None]]]],
            [[A[0], O1], [A[1], O1], [A[2], O1]], [], once_state=3),
        nam("nam_reject_at_limit_once_0", O1, T_BASE, b"b4", A[3], None, 0,
            [[O1, [[b"b1".hex(), A[0], None], [b"b2".hex(), A[1], None], [b"b3".hex(), A[2], None]]]],
            [[A[0], O1], [A[1], O1], [A[2], O1]], [], once_state=0),
        nam("nam_bonus_1_accept_5th_and_reject_6th_accept", O1, T_BASE, b"r5", A[4], None, 1,
            [[O1, [[f"r{i}".encode().hex(), A[i], None] for i in range(4)]]],
            [[A[i], O1] for i in range(4)], []),
        nam("nam_bonus_1_reject_at_5", O1, T_BASE, b"r6", A[5], None, 1,
            [[O1, [[f"r{i}".encode().hex(), A[i], None] for i in range(5)]]],
            [[A[i], O1] for i in range(5)], [], once_state=0),
        nam("nam_bonus_saturating_high_bit_set", O1, T_BASE, b"sat1", A[4], None, 1 << 63,
            [[O1, [[f"r{i}".encode().hex(), A[i], None] for i in range(4)]]],
            [[A[i], O1] for i in range(4)], []),
        nam("nam_bonus_saturating_add3_carry", O1, T_BASE, b"sat2", A[4], None, (1 << 63) - 1,
            [[O1, [[f"r{i}".encode().hex(), A[i], None] for i in range(4)]]],
            [[A[i], O1] for i in range(4)], []),
        nam("nam_bonus_max_u64", O1, T_BASE, b"sat3", A[4], None, M64,
            [[O1, [[f"r{i}".encode().hex(), A[i], None] for i in range(4)]]],
            [[A[i], O1] for i in range(4)], []),
        nam("nam_unlimited_owner_1_over_limit", U1, T_BASE, b"over1", A[3], None, 0,
            [[U1, [[b"x1".hex(), A[0], None], [b"x2".hex(), A[1], None], [b"x3".hex(), A[2], None]]]],
            [[A[0], U1], [A[1], U1], [A[2], U1]], []),
        nam("nam_unlimited_owner_2_over_limit", U2, T_BASE, b"over2", A[3], T_FUTURE, 0,
            [[U2, [[b"x1".hex(), A[0], None], [b"x2".hex(), A[1], None], [b"x3".hex(), A[2], None]]]],
            [[A[0], U2], [A[1], U2], [A[2], U2]], []),
        nam("nam_unlimited_owner_3_over_limit", U3, T_BASE, b"over3", A[3], None, 0,
            [[U3, [[b"x1".hex(), A[0], None], [b"x2".hex(), A[1], None], [b"x3".hex(), A[2], None]]]],
            [[A[0], U3], [A[1], U3], [A[2], U3]], []),
        nam("nam_replace_existing_at_limit_succeeds", O1, T_BASE, b"b2", A[5], T_FUTURE_2, 0,
            [[O1, [[b"b1".hex(), A[0], None], [b"b2".hex(), A[1], T_FUTURE], [b"b3".hex(), A[2], None]]]],
            [[A[0], O1], [A[1], O1], [A[2], O1]], []),
        nam("nam_replace_same_len_diff_bytes_bcmp", O1, T_BASE, b"bb", A[5], None, 0,
            [[O1, [[b"aa".hex(), A[0], None], [b"bb".hex(), A[1], None]]]],
            [[A[0], O1], [A[1], O1]], []),
        nam("nam_replace_replaces_tall_pending_set", O1, T_BASE, b"bot", A[15], T_FUTURE, 0,
            [[O1, [[b"bot".hex(), A[0], None]]]], [[A[0], O1]],
            [[O1, [[A[i], T_FUTURE] for i in range(1, 14)]]]),
        nam("nam_replace_deadline_leap_day", O1, T_LEAP_DAY_ROLL, b"bot", A[2], None, 0,
            [[O1, [[b"bot".hex(), A[0], None]]]], [[A[0], O1]], []),
        nam("nam_replace_deadline_leap_sec_rollover", O1, T_LEAP_SEC_ROLL, b"bot", A[2], None, 0,
            [[O1, [[b"bot".hex(), A[0], None]]]], [[A[0], O1]], []),
        nam("nam_replace_deadline_max_overflow", O1, T_MAX_OVF, b"bot", A[2], None, 0,
            [[O1, [[b"bot".hex(), A[0], None]]]], [[A[0], O1]], []),
        nam("nam_zero_addr_not_special_in_3be7200", O1, T_BASE, b"zero", ZERO, None, 0,
            [], [], []),
        nam("nam_table_and_pending_growth", O4, T_BASE, b"grow", A[10], T_FUTURE, 0,
            [[O1, [[b"a".hex(), A[0], None]]], [O2, [[b"b".hex(), A[1], None]]], [O3, [[b"c".hex(), A[2], None]]]],
            [[A[0], O1], [A[1], O2], [A[2], O3]],
            [[O1, [[A[3], T_FUTURE]]], [O2, [[A[4], T_FUTURE]]], [O3, [[A[5], T_FUTURE]]]]),
    ]
    return cases


# ---------------------------------------------------------------------------
# Static ELF + GNU readelf + GNU objdump verification
# ---------------------------------------------------------------------------

def verify_static(image):
    # 1. Exact .eh_frame FDE intervals via tools/x86_115.py + linear decode where supported.
    insn_counts = {}
    for entry, (start, end, name) in ALL_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        if entry not in NON_LINEAR_FDES:
            insn_counts[entry] = len(x.decode_range(image, start, end))

    # 2. Cross-check ALL 59 FDEs against GNU readelf -wf.
    readelf_bin = shutil.which("readelf")
    require(readelf_bin is not None, "GNU readelf not found on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    out = subprocess.check_output(
        [readelf_bin, "-wf", str(x.BINARY)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    fde_re = re.compile(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)")
    readelf_fdes = {}
    for m in fde_re.finditer(out):
        s_va = int(m.group(1), 16)
        e_va = int(m.group(2), 16)
        readelf_fdes[s_va] = max(readelf_fdes.get(s_va, 0), e_va)
    readelf_checked = 0
    for entry, (start, end, name) in ALL_FDES.items():
        require(
            readelf_fdes.get(start) == end,
            "GNU readelf -wf mismatch for %s (%#x): expected %#x, got %r"
            % (name, start, end, readelf_fdes.get(start)),
        )
        readelf_checked += 1

    # 3. Verify all 19 R_X86_64_RELATIVE GOT slots.
    rel = image.relative()
    all_rel = dict(CALLER_RELATIVE_SLOTS)
    all_rel.update(INTERNAL_RELATIVE_SLOTS)
    for slot, dest in all_rel.items():
        require(rel.get(slot) == dest,
                "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))

    # 4. Scan entire .text for FF 15 indirect GOT callers of the 3 target slots.
    text_va, text = image.text_bytes()
    got_callers = {slot: [] for slot in CALLER_RELATIVE_SLOTS}
    pos = 0
    while True:
        idx = text.find(b"\xff\x15", pos)
        if idx == -1:
            break
        if idx + 6 <= len(text):
            disp = struct.unpack_from("<i", text, idx + 2)[0]
            va = text_va + idx
            slot = va + 6 + disp
            if slot in got_callers:
                got_callers[slot].append((va, image.fde(va)))
        pos = idx + 1
    for slot, expected_sites in EXPECTED_GOT_CALLERS.items():
        require(got_callers[slot] == expected_sites,
                "GOT callers of %#x changed: %r" % (slot, got_callers[slot]))

    # 5. Verify .rodata / .data constants, Location record, and error-tag instruction anchors.
    for va, expected in PINNED_RODATA.items():
        got = raw_bytes(image, va, len(expected))
        require(got == expected, "rodata/data %#x mismatch" % va)
    for loc_va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(loc_va, rel)
        require(got_loc == expected_loc, "Location %#x mismatch: %r" % (loc_va, got_loc))
    for va, hex_bytes, desc in PINNED_ERROR_TAGS:
        exp_b = bytes.fromhex(hex_bytes)
        got_b = raw_bytes(image, va, len(exp_b))
        require(got_b == exp_b, "error-tag insn mismatch at %#x (%s): got %s" % (va, desc, got_b.hex()))

    # 6. Verify every surgical ELF mutant against raw ELF bytes AND GNU objdump.
    objdump_bin = shutil.which("objdump")
    require(objdump_bin is not None, "GNU objdump not found on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    objdump_verified = 0
    for patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant insn mismatch at %#x (%s): got %s" % (insn_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        out = subprocess.check_output(
            [
                objdump_bin, "-d", "-Mintel", "--insn-width=16",
                "--start-address=%#x" % insn_va,
                "--stop-address=%#x" % (insn_va + len(expected_bytes)),
                str(x.BINARY),
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        prefix = "%x:" % insn_va
        matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
        require(len(matched) == 1, "GNU objdump did not anchor insn at %#x" % insn_va)
        hex_tokens = " ".join("%02x" % b for b in expected_bytes)
        require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (insn_va, matched[0]))
        objdump_verified += 1

    return insn_counts, readelf_checked, objdump_verified


# ---------------------------------------------------------------------------
# Isolated temp-copy Rust mutant runner
# ---------------------------------------------------------------------------

def run_rust_mutants():
    with tempfile.TemporaryDirectory(prefix="re010-agent-tracker-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in sorted((ROOT / "src").iterdir()):
            if entry.name == "l1-shared":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_crate = tmp_src / "l1-shared"
        shutil.copytree(
            ROOT / "src" / "l1-shared",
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
                    "--test", "agent_tracker_emulation_115",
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

        src_file = dst_crate / "src" / "agent_tracker.rs"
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


# ---------------------------------------------------------------------------
# Main entrypoint
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF & Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, readelf_checked, objdump_verified = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        expected = model_case(case)
        require(
            actual == expected,
            "model mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], actual, expected),
        )
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Verify 100% reachable non-pad/non-unwind coverage across ALL 3 target FDEs!
    # Unvisited instructions are strictly alignment NOPs, unreachable bounds-check panic,
    # and _Unwind_Resume landing pads.
    expected_dead_sets = {
        FN_EXPIRY: (
            {0x3BE87E1, 0x3BE887E, 0x3BE895D}  # unreachable alignment NOPs (3)
            | {0x3BE8938, 0x3BE893B, 0x3BE8940, 0x3BE8945, 0x3BE8947,
               0x3BE894D, 0x3BE8950, 0x3BE8958, 0x3BE8960, 0x3BE8963,
               0x3BE8966, 0x3BE896B, 0x3BE8974, 0x3BE8976, 0x3BE8979,
               0x3BE897E}  # unwind landing pads -> 0x3935f50 / _Unwind_Resume / panic_in_cleanup
        ),
        FN_PRIMARY: {
            0x3BE8DA6, 0x3BE8DA9, 0x3BE8DAE, 0x3BE8DB3, 0x3BE8DB6, 0x3BE8DBB,
        },  # unwind landing pad -> 0x392ffe0 / _Unwind_Resume / panic_in_cleanup
        FN_NAMED: (
            {0x3BE73EA}  # alignment NOP (1)
            | {0x3BE7920, 0x3BE7927, 0x3BE792D}  # unreachable indexmap bounds-check panic + ud2
            | {0x3BE792F, 0x3BE7932, 0x3BE7935, 0x3BE7937, 0x3BE793A, 0x3BE793D,
               0x3BE793F, 0x3BE7945, 0x3BE7948, 0x3BE794D, 0x3BE7950, 0x3BE7958,
               0x3BE795D, 0x3BE795F, 0x3BE7965, 0x3BE7968, 0x3BE796D, 0x3BE7970,
               0x3BE7973, 0x3BE7975, 0x3BE7978, 0x3BE797D, 0x3BE7982, 0x3BE7986,
               0x3BE7988, 0x3BE798E, 0x3BE7991}  # unwind landing pads
        ),
    }
    target_cov = {}
    for fn in (FN_EXPIRY, FN_PRIMARY, FN_NAMED):
        s_va, e_va, fn_name = ALL_FDES[fn]
        rows = x.decode_range(image, s_va, e_va)
        unvisited = {r.va for r in rows if r.va not in seen_all}
        if unvisited != expected_dead_sets[fn]:
            extra = sorted(unvisited - expected_dead_sets[fn])
            missing = sorted(expected_dead_sets[fn] - unvisited)
            raise SystemExit(
                "FAIL: coverage mismatch in %#x (%s): extra_unvisited=%s unexpectedly_visited=%s"
                % (fn, fn_name, [hex(v) for v in extra], [hex(v) for v in missing])
            )
        hit = len(rows) - len(unvisited)
        target_cov[fn] = (hit, len(rows), len(unvisited))

    # Caller-buffer / stack / heap / untouched-tracker poison independence across ALL vectors.
    for poison in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], poison_byte=poison)
            require(
                got == row["expected"],
                "poison 0x%02x altered result on %s" % (poison, row["case"]["id"]),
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

    # Surgical ELF mutants: MUST be 100% killed PURELY SEMANTICALLY (ZERO fault catches!).
    elf_killed = []
    for patch_va, old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            # No fault fallback: any Halt / EvidenceError / Panicked / memory error fails loudly!
            got, _, _ = emulate_case(image, case, patches=patch, check_invariants=False)
            require(got.get("status") == "ok",
                    "ELF mutant %#x (%s) did not terminate cleanly on %s: %r"
                    % (patch_va, desc, case["id"], got))
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic verification report.
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (readelf_verified=%d/%d)"
          % (len(ALL_FDES), len(ALL_FDES), readelf_checked, len(ALL_FDES)))
    print("got_callers: 0x64e7900->0x3be8660=[0x2be3ecd,0x54ae4f8,0x54bad84], "
          "0x64e7ed0->0x3be8990=[0x2c75ba8,0x560c00a,0x560cd8a], "
          "0x64e7ee0->0x3be7200=[0x2c76087,0x560c47c,0x560d1fc]")
    print("relative_slots: %d/%d verified; rodata: %d/%d verified; locations: %d/%d verified; error_tags: %d/%d verified"
          % (len(CALLER_RELATIVE_SLOTS) + len(INTERNAL_RELATIVE_SLOTS),
             len(CALLER_RELATIVE_SLOTS) + len(INTERNAL_RELATIVE_SLOTS),
             len(PINNED_RODATA), len(PINNED_RODATA),
             len(PINNED_LOCATIONS), len(PINNED_LOCATIONS),
             len(PINNED_ERROR_TAGS), len(PINNED_ERROR_TAGS)))
    print("vectors: %d (%d expire_pending, %d approve_primary, %d approve_named), total_steps=%d, sha256=%s"
          % (len(results),
             sum(1 for r in results if r["case"]["kind"] == "expire_pending"),
             sum(1 for r in results if r["case"]["kind"] == "approve_primary"),
             sum(1 for r in results if r["case"]["kind"] == "approve_named"),
             total_steps,
             vectors_sha))
    print("poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for fn in (FN_EXPIRY, FN_PRIMARY, FN_NAMED):
        s_va, e_va, fn_name = ALL_FDES[fn]
        hit, total, dead = target_cov[fn]
        print("target_coverage: %#x %s %d/%d insns (100%% of %d reachable; %d pad/unwind/dead; %d B)"
              % (fn, fn_name, hit, total, hit, dead, e_va - s_va))
    target_fdes = (FN_EXPIRY, FN_PRIMARY, FN_NAMED)
    helper_fdes_hit = sum(
        1
        for entry, (s_va, e_va, _) in ALL_FDES.items()
        if entry not in target_fdes and any(s_va <= va < e_va for va in seen_all)
    )
    helper_hit = sum(
        1 for va in seen_all
        if not any(ALL_FDES[t][0] <= va < ALL_FDES[t][1] for t in target_fdes)
    )
    print("helper_coverage: %d native #115 helper instructions executed across %d/%d helper FDEs"
          % (helper_hit, helper_fdes_hit, len(ALL_FDES) - len(target_fdes)))
    print("elf_mutants: %d/%d KILLED (semantically_killed=%d/%d, fault_kills=0, objdump_verified=%d/%d)"
          % (len(elf_killed), len(ELF_MUTANTS), len(elf_killed), len(ELF_MUTANTS),
             objdump_verified, len(ELF_MUTANTS)))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED semantically by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)"
          % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
