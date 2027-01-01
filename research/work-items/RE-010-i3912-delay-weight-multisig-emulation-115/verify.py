#!/usr/bin/env python3
"""RE-010 #3912: Offline #115 emulation and parity closure for Action Delay,
Weight Dispatch & MultiSig Prechecks in src/action-wire:
  - 0x36c3030..0x36c30f0 (192 B)  92-arm DelayConfig::seconds + recursive MultiSig
  - 0x36c5b00..0x36c5b50 (80 B)   92-arm is_cancel predicate + recursive MultiSig
  - 0x41d5c40..0x41d5ca4 (100 B)  BatchModify 10k-row 0x158 / ALO cap
  - 0x36c5a80..0x36c5af8 (120 B)  92-arm ActionWeight dispatcher
  - 0x3d38680..0x3d386bf (63 B)   recursive MultiSig weight saturation
  - 0x4d90ee0..0x4d915b7 (1751 B) 11-step MultiSig precheck (copy A)
  - 0x4d915c0..0x4d91c97 (1751 B) 11-step MultiSig precheck (copy B)
via tools/x86_115.py.

Never executes the captured ELF binary; interprets pinned #115 bytes offline only.
All domain helpers (Modify/Order delay, Hip3Deploy weight, admission class table,
L1Map VecDeque binary search, HashSet SipHash + SwissTable probe, resolve_known_user
twins, BTreeSet contains/insert/drop) execute natively as real #115 machine code.
Only libc/allocator GOT slots (memcmp, memcpy, memmove, __rust_alloc, __rust_dealloc)
and the documented inner payload recovery leaf 0x36c3180 (GOT 0x64e8120, covered by
RE-010-node115-action-wire-behavior-emulation) are hooked.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-010-i3912-delay-weight-multisig-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import math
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

# 7 target FDE entry points.
FN_DELAY_SECONDS = 0x36C3030
FN_IS_CANCEL = 0x36C5B00
FN_BATCH_MODIFY_DELAY = 0x41D5C40
FN_ACTION_WEIGHT = 0x36C5A80
FN_MULTISIG_WEIGHT = 0x3D38680
FN_MULTISIG_PRECHECK_A = 0x4D90EE0
FN_MULTISIG_PRECHECK_B = 0x4D915C0

# Native helper FDE entry points (100% real #115 machine code executed).
FN_MODIFY_DELAY = 0x3D29510
FN_MODIFY_BTREE_INSERT = 0x370F320
FN_MODIFY_BTREE_INSERT_INNER = 0x351CBB0
FN_MODIFY_BTREE_ITER = 0x3909C40
FN_ORDER_DELAY_ENTRY = 0x37B9BA0
FN_ORDER_DELAY_IMPL = 0x3BF0630
FN_HIP3_WEIGHT = 0x37BDEC0
FN_ADMISSION_CLASS = 0x36C2030
FN_L1MAP_VEC_BSEARCH = 0x4554610
FN_SIPHASH_ADDR = 0x4717440
FN_SIPHASH_WRITE = 0x45927A0
FN_HASHSET_CONTAINS = 0x3ED26E0
FN_RESOLVE_OUTER_A = 0x4D907C0
FN_RESOLVE_OUTER_B = 0x4D909B0
FN_RESOLVE_KNOWN_A = 0x55FEDB0
FN_RESOLVE_KNOWN_B = 0x55FEB90
FN_ALIAS_LOOKUP = 0x4716B00
FN_BTREESET_CONTAINS = 0x51D19B0
FN_BTREESET_INSERT = 0x51D3200
FN_BTREESET_INSERT_INNER = 0x4C39500
FN_BTREESET_DROP = 0x5242510
FN_BTREESET_DROP_INNER = 0x51DC470

# Documented leaf stub (FDE + GOT verified statically; ABI arguments checked at every call).
FN_PAYLOAD_RECOVERY = 0x36C3180

TARGET_FDES = {
    FN_DELAY_SECONDS: (0x36C3030, 0x36C30F0, "delay_seconds"),
    FN_IS_CANCEL: (0x36C5B00, 0x36C5B50, "is_cancel"),
    FN_BATCH_MODIFY_DELAY: (0x41D5C40, 0x41D5CA4, "batch_modify_delay"),
    FN_ACTION_WEIGHT: (0x36C5A80, 0x36C5AF8, "action_weight"),
    FN_MULTISIG_WEIGHT: (0x3D38680, 0x3D386BF, "multisig_weight"),
    FN_MULTISIG_PRECHECK_A: (0x4D90EE0, 0x4D915B7, "multisig_precheck_a"),
    FN_MULTISIG_PRECHECK_B: (0x4D915C0, 0x4D91C97, "multisig_precheck_b"),
}

HELPER_DECODED_FDES = {
    FN_MODIFY_DELAY: (0x3D29510, 0x3D29791, "modify_delay"),
    FN_MODIFY_BTREE_INSERT: (0x370F320, 0x370F437, "modify_btree_insert"),
    FN_MODIFY_BTREE_INSERT_INNER: (0x351CBB0, 0x351D718, "modify_btree_insert_inner"),
    FN_MODIFY_BTREE_ITER: (0x3909C40, 0x3909FEA, "modify_btree_iter"),
    FN_ORDER_DELAY_ENTRY: (0x37B9BA0, 0x37B9BC1, "order_delay_entry"),
    FN_HIP3_WEIGHT: (0x37BDEC0, 0x37BDF60, "hip3_deploy_weight"),
    FN_ADMISSION_CLASS: (0x36C2030, 0x36C204E, "admission_class"),
    FN_L1MAP_VEC_BSEARCH: (0x4554610, 0x45547D7, "l1map_vec_bsearch"),
    FN_SIPHASH_ADDR: (0x4717440, 0x47175AB, "siphash_addr"),
    FN_SIPHASH_WRITE: (0x45927A0, 0x4592977, "siphash_write"),
    FN_HASHSET_CONTAINS: (0x3ED26E0, 0x3ED2802, "hashset_contains"),
    FN_RESOLVE_OUTER_A: (0x4D907C0, 0x4D909A3, "resolve_outer_a"),
    FN_RESOLVE_OUTER_B: (0x4D909B0, 0x4D90B93, "resolve_outer_b"),
    FN_RESOLVE_KNOWN_A: (0x55FEDB0, 0x55FEFC4, "resolve_known_a"),
    FN_RESOLVE_KNOWN_B: (0x55FEB90, 0x55FEDA4, "resolve_known_b"),
    FN_ALIAS_LOOKUP: (0x4716B00, 0x4716BD5, "alias_lookup"),
    FN_BTREESET_CONTAINS: (0x51D19B0, 0x51D1A7F, "btreeset_contains"),
    FN_BTREESET_INSERT: (0x51D3200, 0x51D3423, "btreeset_insert"),
    FN_BTREESET_INSERT_INNER: (0x4C39500, 0x4C39E9A, "btreeset_insert_inner"),
    FN_BTREESET_DROP: (0x5242510, 0x524259B, "btreeset_drop"),
    FN_BTREESET_DROP_INNER: (0x51DC470, 0x51DC81A, "btreeset_drop_inner"),
}

ALL_FDES = {}
ALL_FDES.update(TARGET_FDES)
ALL_FDES.update(HELPER_DECODED_FDES)
ALL_FDES[FN_ORDER_DELAY_IMPL] = (0x3BF0630, 0x3BF09B3, "order_delay_impl")
ALL_FDES[FN_PAYLOAD_RECOVERY] = (0x36C3180, 0x36C5348, "payload_recovery_leaf")

NATIVE_REAL_FDES = frozenset(ALL_FDES.keys()) - {FN_PAYLOAD_RECOVERY}

# Pinned R_X86_64_RELATIVE GOT slots.
RELATIVE_SLOTS = {
    0x64E8E10: FN_MODIFY_DELAY,
    0x64E8E18: FN_BATCH_MODIFY_DELAY,
    0x64E8E20: FN_ORDER_DELAY_ENTRY,
    0x64E8F98: FN_MULTISIG_WEIGHT,
    0x64E8FA0: FN_HIP3_WEIGHT,
    0x64E4F20: FN_ACTION_WEIGHT,
    0x64E7860: FN_ADMISSION_CLASS,
    0x64E8120: FN_PAYLOAD_RECOVERY,
    0x64DF480: 0x6355830,  # __rust_alloc
    0x64DF4A0: 0x635DE30,  # __rust_dealloc
}

# Pinned R_X86_64_GLOB_DAT libc symbols.
GLOB_DAT_SLOTS = {
    0x64DFB50: "memcmp",
    0x64DF508: "memcpy",
    0x64DF568: "memmove",
}

SLOT_ALLOC = 0x64DF480
SLOT_DEALLOC = 0x64DF4A0
SLOT_MEMCPY = 0x64DF508
SLOT_MEMMOVE = 0x64DF568
SLOT_MEMCMP = 0x64DFB50
SLOT_PAYLOAD_RECOVERY = 0x64E8120

MARK_ALLOC = x.MARK_BASE + 0x10
MARK_DEALLOC = x.MARK_BASE + 0x20
MARK_MEMCPY = x.MARK_BASE + 0x30
MARK_MEMMOVE = x.MARK_BASE + 0x40
MARK_MEMCMP = x.MARK_BASE + 0x50
MARK_PAYLOAD_RECOVERY = x.MARK_BASE + 0x60

# Pinned .rodata float constants used by 0x3bf0630.
PINNED_RODATA_F64 = {
    0x458CD0: 100_000_000.0,
    0x4592B0: 1.0,
    0x459090: float(1 << 64),
}

# Exact 5-byte cmpunordsd xmm2, xmm2 at 0x3bf073a (verified against ELF + GNU objdump).
CMPUNORDSD_VA = 0x3BF073A
CMPUNORDSD_HEX = "f20fc2d203"

# MultiSig precheck twin state offsets: (entry_va, chain, accounts, l1_users_len, aliases)
MSIG_TWINS = (
    ("A", FN_MULTISIG_PRECHECK_A, 0x0B9A, 0x4018, 0x0978, 0x3B80),
    ("B", FN_MULTISIG_PRECHECK_B, 0x170A, 0x4B88, 0x14E8, 0x46F0),
)

# Admission class table (92 entries at 0x79dd60):
# class 0: [25]; class 1: [20]; class 4: [56,57,59,70,71];
# class 2 (AnySigner): 38 entries; class 3 (ResolveKnownUser): 47 entries.
ADMISSION_CLASS_0 = frozenset({25})
ADMISSION_CLASS_1 = frozenset({20})
ADMISSION_CLASS_4 = frozenset({56, 57, 59, 70, 71})
ADMISSION_CLASS_2 = frozenset({
    1, 9, 11, 16, 17, 21, 29, 30, 34, 40, 41, 45, 46, 47, 48, 49, 50, 51, 53,
    54, 58, 60, 61, 62, 63, 66, 67, 69, 73, 75, 76, 77, 82, 84, 85, 86, 87, 88,
})

# Surgical 1-byte ELF mutants across ALL 7 target FDEs (GNU objdump-verified).
# Tuple: (patch_va, old_byte, new_byte, insn_va, expected_insn_hex, description)
ELF_MUTANTS = [
    # 0x36c3030: DelayConfig::seconds
    (0x36C3037, 0x86, 0x87, 0x36C3034, "4981e886000000", "0x36c3030 tag base sub r8,0x86 -> 0x87"),
    (0x36C308C, 0x74, 0x75, 0x36C308C, "74e3", "0x36c3030 cancel immediate je -> jne"),
    (0x36C30CF, 0x40, 0x41, 0x36C30C6, "48b80000000000001040", "0x36c3030 VaultTransfer constant 4.0 -> 262144.0"),
    (0x36C305F, 0x86, 0x87, 0x36C305C, "4981e886000000", "0x36c3030 MultiSig inner tag base sub r8,0x86 -> 0x87"),
    # 0x36c5b00: is_cancel
    (0x36C5B06, 0x86, 0x87, 0x36C5B03, "4881ee86000000", "0x36c5b00 tag base sub rsi,0x86 -> 0x87"),
    (0x36C5B4E, 0x01, 0x00, 0x36C5B4D, "b001", "0x36c5b00 cancel return mov al,1 -> 0"),
    (0x36C5B3A, 0x86, 0x87, 0x36C5B37, "4881ee86000000", "0x36c5b00 MultiSig inner tag base sub rsi,0x86 -> 0x87"),
    # 0x41d5c40: BatchModify 10k-row 0x158 / ALO cap
    (0x41D5C4A, 0x11, 0x10, 0x41D5C47, "4881ff11270000", "0x41d5c40 row cap cmp rdi,0x2711 -> 0x2710"),
    (0x41D5C53, 0x58, 0x59, 0x41D5C50, "66c7005801", "0x41d5c40 overflow error tag 0x158 -> 0x159"),
    (0x41D5C5E, 0x75, 0x74, 0x41D5C5E, "7534", "0x41d5c40 use_default branch jne -> je"),
    (0x41D5C7B, 0x02, 0x01, 0x41D5C78, "80792102", "0x41d5c40 ALO kind byte 2 -> 1"),
    # 0x36c5a80: ActionWeight dispatcher
    (0x36C5A85, 0x86, 0x87, 0x36C5A83, "482d86000000", "0x36c5a80 tag base sub rax,0x86 -> 0x87"),
    (0x36C5A93, 0x01, 0x02, 0x36C5A92, "b801000000", "0x36c5a80 default weight mov eax,1 -> 2"),
    (0x36C5AAF, 0x01, 0x02, 0x36C5AAC, "4883f801", "0x36c5a80 batch/order count floor cmp rax,1 -> 2"),
    (0x36C5AE9, 0x04, 0x05, 0x36C5AE6, "48c1e804", "0x36c5a80 oracle div-20 shift shr rax,4 -> 5"),
    # 0x3d38680: MultiSig weight saturation
    (0x3D38695, 0x01, 0x02, 0x3D38692, "4883f901", "0x3d38680 sig count floor cmp rcx,1 -> 2"),
    (0x3D386AE, 0x75, 0x74, 0x3D386AE, "7504", "0x3d38680 overflow guard jne -> je"),
    (0x3D386B9, 0xFF, 0xFE, 0x3D386B6, "48c7c0ffffffff", "0x3d38680 saturation value u64::MAX -> u64::MAX-1"),
    # 0x4d90ee0: MultiSig precheck copy A
    (0x4D90F13, 0xBA, 0xBB, 0x4D90F10, "41813eba000000", "0x4d90ee0 nested MultiSig guard 0xba -> 0xbb"),
    (0x4D90F54, 0x74, 0x75, 0x4D90F54, "741a", "0x4d90ee0 outer signer compare je -> jne"),
    (0x4D90FA5, 0x02, 0x00, 0x4D90FA4, "3c02", "0x4d90ee0 admission class cmp al,2 -> 0"),
    (0x4D910FE, 0x23, 0x24, 0x4D910FB, "66c7032301", "0x4d90ee0 InvalidAccount tag 0x123 -> 0x124"),
    (0x4D91213, 0x0A, 0x09, 0x4D91210, "4883f90a", "0x4d90ee0 max sigs cmp rcx,10 -> 9"),
    (0x4D914FE, 0x73, 0x72, 0x4D914FE, "7311", "0x4d90ee0 threshold jae -> jb"),
    # 0x4d915c0: MultiSig precheck copy B
    (0x4D915F3, 0xBA, 0xBB, 0x4D915F0, "41813eba000000", "0x4d915c0 nested MultiSig guard 0xba -> 0xbb"),
    (0x4D91634, 0x74, 0x75, 0x4D91634, "741a", "0x4d915c0 outer signer compare je -> jne"),
    (0x4D918F3, 0x0A, 0x09, 0x4D918F0, "4883f90a", "0x4d915c0 max sigs cmp rcx,10 -> 9"),
    (0x4D91BDE, 0x73, 0x72, 0x4D91BDE, "7311", "0x4d915c0 threshold jae -> jb"),
]

# Isolated Rust mutants across all 4 production modules under src/action-wire/src/.
# Tuple: (name, rel_path, target, replacement)
RUST_MUTANTS = [
    # src/delay.rs
    (
        "delay_order_wire_alo_tif_check",
        "src/delay.rs",
        "        self.0[9] == 2 && self.0[0] == 0",
        "        self.0[9] == 2 && self.0[0] == 1",
    ),
    (
        "delay_classify_is_cancel_drops_cloid",
        "src/delay.rs",
        "        is_cancel: matches!(index, 3 | 4),",
        "        is_cancel: matches!(index, 3),",
    ),
    # src/delay/seconds.rs
    (
        "delay_seconds_vault_transfer_const",
        "src/delay/seconds.rs",
        "            (44, Timing::Plain) => Ok(4.0),",
        "            (44, Timing::Plain) => Ok(2.0),",
    ),
    (
        "delay_seconds_cancel_immediate_inverted",
        "src/delay/seconds.rs",
        "            (3 | 4, Timing::Cancel { immediate }) => Ok(if immediate { 0.0 } else { default }),",
        "            (3 | 4, Timing::Cancel { immediate }) => Ok(if immediate { default } else { 0.0 }),",
    ),
    (
        "delay_seconds_batch_cap_off_by_one",
        "src/delay/seconds.rs",
        "                if rows.len() > 10_000 {",
        "                if rows.len() >= 10_000 {",
    ),
    (
        "delay_seconds_modify_empty_sentinel_ignored",
        "src/delay/seconds.rs",
        "                let empty = row.order.0[9] == 3;",
        "                let empty = false;",
    ),
    (
        "delay_seconds_order_asset_mod_check",
        "src/delay/seconds.rs",
        "            if asset >= 100_000_000 && (asset - 100_000_000) % 10 < 2 {",
        "            if asset >= 100_000_000 && (asset - 100_000_000) % 10 < 1 {",
    ),
    (
        "delay_seconds_order_mixed_types_skipped",
        "src/delay/seconds.rs",
        "        if alo && ioc {",
        "        if false && alo && ioc {",
    ),
    # src/replay.rs
    (
        "weight_from_count_zero_floor_removed",
        "src/replay.rs",
        "        Self(NonZeroU64::new(n).unwrap_or(NonZeroU64::MIN))",
        "        Self(NonZeroU64::new(n).unwrap_or(NonZeroU64::new(2).unwrap()))",
    ),
    (
        "weight_multisig_empty_sigs_not_floored",
        "src/replay.rs",
        "        Self::from_count(self.get().saturating_mul(signatures.max(1)))",
        "        Self::from_count(self.get().saturating_mul(signatures.max(2)))",
    ),
    (
        "weight_oracle_divisor_wrong",
        "src/replay.rs",
        "            24 => 1 + word(0x40)?.saturating_add(word(0x20)?) / 20,",
        "            24 => 1 + word(0x40)?.saturating_add(word(0x20)?) / 10,",
    ),
    (
        "weight_hip3_tag17_niche4_wrong",
        "src/replay.rs",
        "                    0x8000_0000_0000_0004 => 20,",
        "                    0x8000_0000_0000_0004 => 10,",
    ),
    # src/user/named/multi_sig.rs
    (
        "msig_nested_multisig_allowed",
        "src/user/named/multi_sig.rs",
        "        if index == 52 {\n            return Err(UnsupportedAction);\n        }",
        "        if index == 999 {\n            return Err(UnsupportedAction);\n        }",
    ),
    (
        "msig_outer_signer_check_skipped",
        "src/user/named/multi_sig.rs",
        "        if payload.outer_signer != authenticated_signer {\n            return Err(InvalidOuterSigner);\n        }",
        "        if false && payload.outer_signer != authenticated_signer {\n            return Err(InvalidOuterSigner);\n        }",
    ),
    (
        "msig_l1_user_check_skipped",
        "src/user/named/multi_sig.rs",
        "        if !state.is_l1_user(authenticated_signer) {\n            return Err(OuterSignerNotL1);\n        }",
        "        if false && !state.is_l1_user(authenticated_signer) {\n            return Err(OuterSignerNotL1);\n        }",
    ),
    (
        "msig_resolve_known_user_bypassed",
        "src/user/named/multi_sig.rs",
        "            AdmissionClass::ResolveKnownUser => state\n                .resolve_known_user(authenticated_signer)\n                .ok_or(UnknownUser)?,",
        "            AdmissionClass::ResolveKnownUser => authenticated_signer,",
    ),
    (
        "msig_sig_count_cap_off_by_one",
        "src/user/named/multi_sig.rs",
        "        if count > 10 {",
        "        if count >= 10 {",
    ),
    (
        "msig_inner_authorized_check_skipped",
        "src/user/named/multi_sig.rs",
        "                if !account.authorized.contains(&signer) {\n                    return Err(InvalidInnerSigner);\n                }",
        "                if false && !account.authorized.contains(&signer) {\n                    return Err(InvalidInnerSigner);\n                }",
    ),
    (
        "msig_threshold_strict_gt",
        "src/user/named/multi_sig.rs",
        "        if (unique.len() as u64) < account.threshold {",
        "        if (unique.len() as u64) <= account.threshold {",
    ),
]


def require(cond, msg):
    if not cond:
        raise SystemExit("FAIL: " + msg)


def raw_bytes(image, va, count):
    off = image.offset(va)
    return bytes(image.blob[off:off + count])


# Pure-Python Keccak-256 (Ethereum / Hyperliquid padding 0x01) matching action_wire::keccak256.
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_ROT = (
    (0, 36, 3, 41, 18), (1, 44, 10, 45, 2), (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56), (27, 20, 39, 8, 14),
)


def keccak256(data):
    rate = 136
    buf = bytearray(data)
    buf.append(0x01)
    while len(buf) % rate != 0:
        buf.append(0x00)
    buf[-1] ^= 0x80
    st = [0] * 25
    mask = U64_MAX
    for off in range(0, len(buf), rate):
        for i in range(rate // 8):
            st[i] ^= struct.unpack_from("<Q", buf, off + 8 * i)[0]
        for rc in _KECCAK_RC:
            c = [st[xi] ^ st[xi + 5] ^ st[xi + 10] ^ st[xi + 15] ^ st[xi + 20] for xi in range(5)]
            d = [c[(xi - 1) % 5] ^ (((c[(xi + 1) % 5] << 1) | (c[(xi + 1) % 5] >> 63)) & mask) for xi in range(5)]
            for xi in range(5):
                for yi in range(5):
                    st[xi + 5 * yi] ^= d[xi]
            b = [0] * 25
            for xi in range(5):
                for yi in range(5):
                    v = st[xi + 5 * yi]
                    r = _KECCAK_ROT[xi][yi]
                    b[yi + 5 * ((2 * xi + 3 * yi) % 5)] = ((v << r) | (v >> (64 - r))) & mask if r else v
            for xi in range(5):
                for yi in range(5):
                    st[xi + 5 * yi] = b[xi + 5 * yi] ^ ((~b[(xi + 1) % 5 + 5 * yi] & mask) & b[(xi + 2) % 5 + 5 * yi])
            st[0] ^= rc
    return b"".join(struct.pack("<Q", st[i]) for i in range(4))


_ADDR_CACHE = {}


def key_addr(k):
    if k not in _ADDR_CACHE:
        _ADDR_CACHE[k] = keccak256(bytes([k]) * 64)[12:]
    return _ADDR_CACHE[k]


USER_ADDR = bytes([33]) * 20
CHAIN_ID_LE = bytes(range(1, 33))


def make_machine(image, patches=None, poison_byte=x.STACK_MARK, step_limit=300000):
    m = x.Machine(image, patches=patches)
    m.memory.fresh = (bytes([poison_byte]) * x.STACK_SIZE, bytes([poison_byte]) * x.HEAP_SIZE)
    m.memory.reset()
    m.step_limit = step_limit
    m.real = NATIVE_REAL_FDES

    for slot, target in RELATIVE_SLOTS.items():
        m.memory.statics[slot] = target

    # Runtime / leaf GOT overrides.
    m.memory.statics[SLOT_ALLOC] = MARK_ALLOC
    m.memory.statics[SLOT_DEALLOC] = MARK_DEALLOC
    m.memory.statics[SLOT_MEMCPY] = MARK_MEMCPY
    m.memory.statics[SLOT_MEMMOVE] = MARK_MEMMOVE
    m.memory.statics[SLOT_MEMCMP] = MARK_MEMCMP
    m.memory.statics[SLOT_PAYLOAD_RECOVERY] = MARK_PAYLOAD_RECOVERY

    # Verified 5-byte cmpunordsd xmm2, xmm2 at 0x3bf073a (stock x86_115 only decodes predicate 0).
    cmp_bytes = bytes(m.read_code(CMPUNORDSD_VA, 5))
    if cmp_bytes == bytes.fromhex(CMPUNORDSD_HEX):
        m.cache[CMPUNORDSD_VA] = x.Insn(CMPUNORDSD_VA, 5, "cmpunordsd")
        base_step = m.step

        def step_with_cmpunordsd(row):
            if row.op != "cmpunordsd":
                return base_step(row)
            val = x.to_float(m.xmm[2] & x.MASK[8])
            m.set_low(2, x.MASK[8] if math.isnan(val) else 0)
            return row.next

        m.step = step_with_cmpunordsd

    # Reserve [HEAP_BASE .. HEAP_BASE + 0x200000) for test fixtures; bump allocator starts at +0x200000.
    heap_cursor = [x.HEAP_BASE + 0x200000]

    def bump_alloc(size, align=8):
        align = max(align, 8)
        addr = (heap_cursor[0] + align - 1) & ~(align - 1)
        end = addr + max(size, 1)
        require(end <= x.HEAP_BASE + x.HEAP_SIZE, "emulator heap exhausted")
        heap_cursor[0] = end
        return addr

    def hook_alloc(mach):
        # 0x64df480 -> 0x6355830 (jemalloc malloc(size)): single argument in RDI, 16-byte aligned.
        mach.regs[x.RAX] = bump_alloc(mach.regs[x.RDI], 16)

    def hook_dealloc(mach):
        pass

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
        mach.regs[x.RAX] = ((a > b) - (a < b)) & x.MASK[8]

    m.slots = {
        MARK_ALLOC: hook_alloc,
        MARK_DEALLOC: hook_dealloc,
        MARK_MEMCPY: hook_memcpy,
        MARK_MEMMOVE: hook_memmove,
        MARK_MEMCMP: hook_memcmp,
    }
    return m


# ---------------- Reference Models ----------------

def tag_to_index(tag):
    return 20 if tag < 0x86 else tag - 0x86


def row_is_alo(row):
    return row[0] == 2 and row[1] == 0


def expand_rows(case):
    if "alo_repeat" in case:
        rows = [[2, 0, 42]] * case["alo_repeat"]
        if case.get("last_non_alo", False):
            rows[-1] = [2, 1, 42]
        return rows
    return case["rows"]


def model_order_seconds(rows, priority, cap, low, high, maximum):
    if priority == 0:
        val = 0.0 if all(row_is_alo(r) for r in rows) else high
        return {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(val):016x}"}
    alo = False
    ioc = False
    for kind, tif, asset in rows:
        if kind == 3:
            break
        if kind == 2 and tif == 0:
            alo = True
        elif kind == 2 and tif == 1:
            ioc = True
        else:
            return {"tag": 0xB7, "seconds_bits": None}
        if asset >= 100_000_000 and (asset - 100_000_000) % 10 < 2:
            return {"tag": 0xB9, "seconds_bits": None}
    if alo and ioc:
        return {"tag": 0xBA, "seconds_bits": None}
    if alo:
        return {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(0.0):016x}"}
    bid = float(priority) / 100_000_000.0
    if cap:
        bid = min(maximum, bid)
    if maximum == 0.0:
        return {"tag": 0xB6, "seconds_bits": None}
    frac = 1.0 - bid / maximum
    if not (0.0 <= frac <= 1.0):
        return {"tag": 0xB6, "seconds_bits": None}
    span = max(high - low, 0.0)
    secs = low + frac * span
    if math.isinf(secs):
        secs = float(1 << 64)
    return {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(secs):016x}"}


def model_delay_cancel(case):
    idx = tag_to_index(case["tag"])
    flag = case["flag"]
    rows = expand_rows(case)
    is_cancel = idx in (3, 4)
    if idx == 0:
        res = {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(0.0):016x}"}
    elif idx == 44:
        res = {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(4.0):016x}"}
    elif idx in (3, 4):
        val = 0.0 if flag else case["high"]
        res = {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(val):016x}"}
    elif idx == 2:
        if len(rows) > 10_000:
            res = {"tag": 0x158, "seconds_bits": None}
        elif flag or any(not row_is_alo(r) for r in rows):
            res = {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(case['high']):016x}"}
        else:
            res = {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(0.0):016x}"}
    elif idx == 12:
        r = rows[0]
        empty = r[0] == 3
        val = case["high"] if (flag or (not empty and not row_is_alo(r))) else 0.0
        res = {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(val):016x}"}
    elif idx == 14:
        prio = case["priority"] if case["group"] == 3 else 0
        res = model_order_seconds(rows, prio, case["cap"], case["low"], case["high"], case["maximum"])
    else:
        res = {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(case['high']):016x}"}
    return {"is_cancel": is_cancel, "tag": res["tag"], "seconds_bits": res["seconds_bits"]}


def model_batch_modify_direct(case):
    rows = expand_rows(case)
    if len(rows) > 10_000:
        return {"tag": 0x158, "seconds_bits": None, "err_ref_ok": True}
    if case["flag"] or any(not row_is_alo(r) for r in rows):
        val = case["high"]
    else:
        val = 0.0
    return {"tag": ACTION_OK_TAG, "seconds_bits": f"{x.to_bits(val):016x}", "err_ref_ok": False}


def model_action_weight(case):
    idx = tag_to_index(case["tag"])
    if idx in (2, 3, 4, 14):
        w = max(case["w18"], 1)
    elif idx == 24:
        s = min(case["w40"] + case["w20"], U64_MAX)
        w = 1 + (s // 20)
    elif idx == 68:
        hip = case["hip_tag"]
        if hip == 2:
            w = 1 + (case["w28"] // 20)
        elif hip == 17:
            niche = case["hip_niche"]
            if niche < (1 << 63):
                w = max(case["w20"], 1)
            elif niche in ((1 << 63) + 0, (1 << 63) + 1, (1 << 63) + 2, (1 << 63) + 6):
                w = 1
            elif niche == (1 << 63) + 3:
                w = max(case["w28"], 1)
            elif niche == (1 << 63) + 4:
                w = 20
            elif niche == (1 << 63) + 5:
                w = max(case["w20"], 1)
            elif niche == (1 << 63) + 7:
                w = 1 + (case["w30"] // 20)
            else:
                raise ValueError(f"invalid hip niche {niche:#x}")
        else:
            w = 1
    else:
        w = 1
    for sigs in case.get("wrappers", ()):
        w = min(w * max(sigs, 1), U64_MAX)
    return {"weight": w}


def admission_class_of(index):
    if index in ADMISSION_CLASS_0:
        return 0
    if index in ADMISSION_CLASS_1:
        return 1
    if index in ADMISSION_CLASS_2:
        return 2
    if index in ADMISSION_CLASS_4:
        return 4
    return 3


def model_multisig_precheck(case):
    idx = tag_to_index(case["inner_tag"])
    if idx == 52:
        return {"status": 0x121, "calls": 0, "user_hex": None, "err_payload_sha256": None}
    if case["flip_byte"] >= 0:
        return {"status": 0x12B, "calls": 0, "user_hex": None, "err_payload_sha256": None}
    cls = admission_class_of(idx)
    if (cls & 6) != 2:
        return {"status": 0x121, "calls": 0, "user_hex": None, "err_payload_sha256": None}
    if not case["has_account"]:
        return {"status": 0x123, "calls": 0, "user_hex": None, "err_payload_sha256": None}
    if not case["is_l1_user"]:
        return {"status": 0x12C, "calls": 0, "user_hex": None, "err_payload_sha256": None}
    outer_key = case["outer_key"]
    if cls == 3:
        if not case["has_alias"]:
            return {"status": 0x5B, "calls": 0, "user_hex": None, "err_payload_sha256": None}
        resolved_key = case["alias_target"]
    else:
        resolved_key = outer_key
    auth = set(case["authorized_keys"])
    if resolved_key not in auth:
        return {"status": 0x12B, "calls": 0, "user_hex": None, "err_payload_sha256": None}
    sigs = case["sig_keys"]
    if len(sigs) > 10:
        return {"status": 0x158, "calls": 0, "user_hex": None, "err_payload_sha256": None}
    unique = set()
    calls = 0
    for k in sigs:
        calls += 1
        if k == 0 or k == 0xFE:
            # k == 0 => bad recovery (0x7e); k == 0xfe => bad recovery byte v=34 (0x7e)
            pay = bytes([(0x30 + i) & 0xFF for i in range(0x6E)])
            return {
                "status": 0x7E,
                "calls": calls,
                "user_hex": None,
                "err_payload_sha256": hashlib.sha256(pay).hexdigest(),
            }
        if k not in auth:
            return {"status": 0x12D, "calls": calls, "user_hex": None, "err_payload_sha256": None}
        unique.add(k)
    if len(unique) < case["threshold"]:
        return {"status": 0x125, "calls": calls, "user_hex": None, "err_payload_sha256": None}
    return {"status": ACTION_OK_TAG, "calls": calls, "user_hex": USER_ADDR.hex(), "err_payload_sha256": None}


# ---------------- Emulation Runners ----------------

def emulate_delay_cancel(image, case, patches=None, poison_byte=x.STACK_MARK):
    rows = expand_rows(case)
    limit = 400000 if len(rows) > 1000 else 200000
    m = make_machine(image, patches=patches, poison_byte=poison_byte, step_limit=limit)
    mem = m.memory

    OUT = x.HEAP_BASE + 0x000
    CFG = x.HEAP_BASE + 0x100
    ACT = x.HEAP_BASE + 0x200
    ROWS = x.HEAP_BASE + 0x1000

    mem.put_bytes(CFG, struct.pack("<Q24xddd", int(case["cap"]), case["low"], case["high"], case["maximum"]))
    p = ACT
    for _ in range(case["wrappers"]):
        mem.write(p, 8, 0xBA)
        mem.write(p + 0x20, 8, p + 0x100)
        p += 0x100

    tag = case["tag"]
    idx = tag_to_index(tag)
    mem.write(p, 8, tag)
    if idx in (2, 14):
        rows_ptr = ROWS if rows else 8
        mem.put_bytes(p + 8, struct.pack("<QQQ", len(rows), rows_ptr, len(rows)))
        mem.write(p + 0x20, 1, int(case["flag"]))
        if idx == 14:
            mem.write(p + 0x58, 4, case["group"])
            mem.write(p + 0x5C, 4, case["priority"])
    elif idx in (3, 4):
        mem.write(p + 0x20, 1, int(case["flag"]))
    elif idx == 12:
        mem.write(p + 0x58, 1, int(case["flag"]))

    for i, (kind, tif, asset) in enumerate(rows):
        row_buf = bytearray(56)
        row_buf[0] = tif
        row_buf[9] = kind
        struct.pack_into("<I", row_buf, 32, asset)
        if idx == 12:
            mem.put_bytes(p + 0x20, row_buf)
        elif idx == 2:
            mem.put_bytes(ROWS + 80 * i + 24, row_buf)
        else:
            mem.put_bytes(ROWS + 56 * i, row_buf)

    cancel = bool(m.run(FN_IS_CANCEL, {x.RDI: ACT}) & 0xFF)
    ret = m.run(FN_DELAY_SECONDS, {x.RDI: OUT, x.RSI: ACT, x.RDX: CFG})
    require(ret == OUT, "0x36c3030 sret mismatch: %#x" % ret)
    out_tag = mem.read(OUT, 2)
    out_val = mem.read(OUT + 8, 8)
    if out_tag == 0x158:
        require(out_val == p + 8, "0x36c3030 batch overflow ref mismatch")
    res = {
        "is_cancel": cancel,
        "tag": out_tag,
        "seconds_bits": f"{out_val:016x}" if out_tag == ACTION_OK_TAG else None,
    }
    return res, m.seen, m.steps


def emulate_batch_modify_direct(image, case, patches=None, poison_byte=x.STACK_MARK):
    rows = expand_rows(case)
    limit = 400000 if len(rows) > 1000 else 200000
    m = make_machine(image, patches=patches, poison_byte=poison_byte, step_limit=limit)
    mem = m.memory

    OUT = x.HEAP_BASE + 0x000
    CFG = x.HEAP_BASE + 0x100
    BATCH = x.HEAP_BASE + 0x200
    ROWS = x.HEAP_BASE + 0x1000

    mem.put_bytes(CFG, struct.pack("<Q24xddd", 0, 0.1, case["high"], 1.0))
    rows_ptr = ROWS if rows else 8
    mem.put_bytes(BATCH, struct.pack("<QQQ", len(rows), rows_ptr, len(rows)))
    mem.write(BATCH + 0x18, 1, int(case["flag"]))
    for i, (kind, tif, asset) in enumerate(rows):
        row_buf = bytearray(56)
        row_buf[0] = tif
        row_buf[9] = kind
        struct.pack_into("<I", row_buf, 32, asset)
        mem.put_bytes(ROWS + 80 * i + 24, row_buf)

    ret = m.run(FN_BATCH_MODIFY_DELAY, {x.RDI: OUT, x.RSI: BATCH, x.RDX: CFG})
    require(ret == OUT, "0x41d5c40 sret mismatch: %#x" % ret)
    out_tag = mem.read(OUT, 2)
    out_val = mem.read(OUT + 8, 8)
    res = {
        "tag": out_tag,
        "seconds_bits": f"{out_val:016x}" if out_tag == ACTION_OK_TAG else None,
        "err_ref_ok": out_tag == 0x158 and out_val == BATCH,
    }
    return res, m.seen, m.steps


def write_weight_action(mem, base, case):
    mem.write(base, 8, case["tag"])
    idx = tag_to_index(case["tag"])
    if idx in (2, 3, 4, 14):
        mem.write(base + 0x18, 8, case["w18"])
    elif idx == 24:
        mem.write(base + 0x20, 8, case["w20"])
        mem.write(base + 0x40, 8, case["w40"])
    elif idx == 68:
        mem.write(base + 0x08, 1, case["hip_tag"])
        mem.write(base + 0x10, 8, case.get("hip_niche", 0))
        mem.write(base + 0x20, 8, case.get("w20", 0))
        mem.write(base + 0x28, 8, case.get("w28", 0))
        mem.write(base + 0x30, 8, case.get("w30", 0))


def emulate_action_weight(image, case, patches=None, poison_byte=x.STACK_MARK):
    m = make_machine(image, patches=patches, poison_byte=poison_byte)
    mem = m.memory

    ACT = x.HEAP_BASE + 0x100
    wrappers = case.get("wrappers", [])
    p = ACT
    for sigs in reversed(wrappers):
        mem.write(p, 8, 0xBA)
        mem.write(p + 0x18, 8, sigs)
        mem.write(p + 0x20, 8, p + 0x100)
        p += 0x100
    write_weight_action(mem, p, case)

    w = m.run(FN_ACTION_WEIGHT, {x.RDI: ACT})
    return {"weight": w}, m.seen, m.steps


def emulate_multisig_weight_direct(image, case, patches=None, poison_byte=x.STACK_MARK):
    m = make_machine(image, patches=patches, poison_byte=poison_byte)
    mem = m.memory

    # 0x3d38680 takes &MultiSigPayload (= &Action + 8): +0x10 = sig count, +0x18 = inner *const Action.
    MSIG_PAYLOAD = x.HEAP_BASE + 0x100
    INNER = x.HEAP_BASE + 0x200
    wrappers = case["wrappers"]
    require(len(wrappers) >= 1, "direct multisig_weight requires >=1 wrapper")
    outer_sigs = wrappers[-1]
    mem.write(MSIG_PAYLOAD + 0x10, 8, outer_sigs)
    mem.write(MSIG_PAYLOAD + 0x18, 8, INNER)
    p = INNER
    for sigs in reversed(wrappers[:-1]):
        mem.write(p, 8, 0xBA)
        mem.write(p + 0x18, 8, sigs)
        mem.write(p + 0x20, 8, p + 0x100)
        p += 0x100
    write_weight_action(mem, p, case)

    w = m.run(FN_MULTISIG_WEIGHT, {x.RDI: MSIG_PAYLOAD})
    return {"weight": w}, m.seen, m.steps


def compute_siphash(image, addr_bytes, k0=0, k1=0):
    """Run native 0x4717440 once to place SwissTable entries in exact #115 buckets."""
    m = make_machine(image)
    ptr = x.HEAP_BASE + 0x100
    m.memory.put_bytes(ptr, addr_bytes)
    return m.run(FN_SIPHASH_ADDR, {x.RDI: k0, x.RSI: k1, x.RDX: ptr})


_SIPHASH_CACHE = {}


def cached_siphash(image, addr_bytes):
    if addr_bytes not in _SIPHASH_CACHE:
        _SIPHASH_CACHE[addr_bytes] = compute_siphash(image, addr_bytes, 0, 0)
    return _SIPHASH_CACHE[addr_bytes]


def build_auth_btreeset(mem, base_addr, sorted_addrs, multi_level=False):
    """Build a native Rust BTreeSet<Address> (root, height, len).
    Node layout: +0x08 keys[0..len] (20 B each), +0xe6 len (u16), +0xe8 children[0..=len] (u64).
    """
    if not sorted_addrs:
        return 0, 0, 0
    if not multi_level or len(sorted_addrs) < 3:
        leaf = base_addr
        mem.put_bytes(leaf, bytes(0x100))
        mem.put_bytes(leaf + 0x08, b"".join(sorted_addrs))
        mem.write(leaf + 0xE6, 2, len(sorted_addrs))
        return leaf, 0, len(sorted_addrs)
    # 2-level BTreeSet (height=1): split at median key to exercise internal node descent in 0x4d91480..0x4d914a2.
    mid = len(sorted_addrs) // 2
    root = base_addr
    left = base_addr + 0x200
    right = base_addr + 0x400
    for nd in (root, left, right):
        mem.put_bytes(nd, bytes(0x180))
    # Root holds 1 separator key [mid] and 2 child pointers [left, right].
    mem.put_bytes(root + 0x08, sorted_addrs[mid])
    mem.write(root + 0xE6, 2, 1)
    mem.write(root + 0xE8, 8, left)
    mem.write(root + 0xF0, 8, right)
    # Left leaf holds sorted_addrs[:mid].
    mem.put_bytes(left + 0x08, b"".join(sorted_addrs[:mid]))
    mem.write(left + 0xE6, 2, mid)
    # Right leaf holds sorted_addrs[mid+1:].
    right_items = sorted_addrs[mid + 1:]
    mem.put_bytes(right + 0x08, b"".join(right_items))
    mem.write(right + 0xE6, 2, len(right_items))
    return root, 1, len(sorted_addrs)


def emulate_multisig_twin(image, twin, case, patches=None, poison_byte=x.STACK_MARK):
    _twin_name, entry_va, off_chain, off_accounts, off_l1_len, off_aliases = twin
    m = make_machine(image, patches=patches, poison_byte=poison_byte)
    mem = m.memory

    OUT = x.HEAP_BASE + 0x000
    ACT = x.HEAP_BASE + 0x100
    INNER = x.HEAP_BASE + 0x200
    SIGNER_BUF = x.HEAP_BASE + 0x300
    VAULT_BUF = x.HEAP_BASE + 0x340
    SIGS = x.HEAP_BASE + 0x1000
    STATE = x.HEAP_BASE + 0x10000
    ACCTS = STATE + 0x6000
    AUTH_TREE = STATE + 0x7000
    L1_BUF = STATE + 0x8000
    KNOWN_BUF = STATE + 0x9000

    # Zero synthetic state region so unpopulated auxiliary tables have len=0.
    mem.put_bytes(STATE, bytes(0x6000))
    mem.write(STATE + off_chain, 1, 3 if case["chain"] == "mainnet" else 2)

    # 1. Build authorized BTreeSet for the MultiSigAccount.
    sorted_auth = sorted(key_addr(k) for k in case["authorized_keys"])
    auth_root, auth_height, auth_len = build_auth_btreeset(
        mem, AUTH_TREE, sorted_auth, multi_level=case.get("auth_multilevel", False)
    )
    acct_val_bytes = struct.pack("<4Q", auth_root, auth_height, auth_len, case["threshold"])

    # 2. Populate accounts L1Map at STATE + off_accounts (supports btree_leaf, btree_empty, btree_2level, vec, vec_wrap).
    acct_mode = case.get("account_mode", "btree_leaf")
    has_account = case["has_account"]
    low_user = bytes([0x10]) * 20
    mid_user = USER_ADDR  # 0x21 * 20
    high_user = bytes([0x40]) * 20
    other_acct = struct.pack("<4Q", 0, 0, 0, 99)

    if acct_mode == "btree_empty":
        mem.put_bytes(STATE + off_accounts, struct.pack("<3Q", 1 << 63, 0, 0))
    elif acct_mode == "btree_leaf":
        node = ACCTS
        mem.put_bytes(node, bytes(0x300))
        if has_account:
            mem.put_bytes(node, acct_val_bytes)
            mem.put_bytes(node + 0x168, mid_user)
            mem.write(node + 0x246, 2, 1)
        else:
            mem.put_bytes(node, other_acct)
            mem.put_bytes(node + 0x168, high_user)
            mem.write(node + 0x246, 2, 1)
        mem.put_bytes(STATE + off_accounts, struct.pack("<3Q", 1 << 63, node, 0))
    elif acct_mode == "btree_2level":
        # 2-level BTreeMap (height=1) exercising internal node descent at 0x4d91084..0x4d910a6!
        root = ACCTS
        left = ACCTS + 0x400
        right = ACCTS + 0x800
        for nd in (root, left, right):
            mem.put_bytes(nd, bytes(0x300))
        # Root separator key = high_user (0x40..), so mid_user (0x21..) descends into child 0 (left)
        # or if separator = low_user (0x10..), mid_user descends into child 1 (right) hitting 0x4d91084!
        mem.put_bytes(root, other_acct)
        mem.put_bytes(root + 0x168, low_user)
        mem.write(root + 0x246, 2, 1)
        mem.write(root + 0x248, 8, left)
        mem.write(root + 0x250, 8, right)
        if has_account:
            mem.put_bytes(right, acct_val_bytes)
            mem.put_bytes(right + 0x168, mid_user)
            mem.write(right + 0x246, 2, 1)
        else:
            mem.put_bytes(right, other_acct)
            mem.put_bytes(right + 0x168, high_user)
            mem.write(right + 0x246, 2, 1)
        mem.put_bytes(STATE + off_accounts, struct.pack("<3Q", 1 << 63, root, 1))
    elif acct_mode in ("vec", "vec_wrap"):
        # L1Map::VecDeque at STATE + off_accounts: +0 cap, +8 buf, +10 head, +18 len; entry stride 0x38 (20B key, 4B pad, 32B val).
        buf = ACCTS
        cap = 4
        entries = [(low_user, other_acct), (mid_user, acct_val_bytes), (high_user, other_acct)] if has_account else [
            (low_user, other_acct), (high_user, other_acct)
        ]
        head = 3 if acct_mode == "vec_wrap" else 0
        mem.put_bytes(buf, bytes(cap * 0x38))
        for logical_i, (k_bytes, v_bytes) in enumerate(entries):
            phys_i = (head + logical_i) % cap
            mem.put_bytes(buf + phys_i * 0x38, k_bytes)
            mem.put_bytes(buf + phys_i * 0x38 + 0x18, v_bytes)
        mem.put_bytes(STATE + off_accounts, struct.pack("<4Q", cap, buf, head, len(entries)))
    else:
        raise ValueError("unknown account_mode: " + acct_mode)

    # 3. Populate L1 user set at STATE + (off_l1_len - 0x10):
    #    +0x08 entries ptr (stride 0x60, addr at +0x48), +0x10 len, +0x18 ctrl ptr, +0x20 bucket_mask, +0x38 k0, +0x40 k1.
    outer_addr = key_addr(case["outer_key"])
    l1_mode = case.get("l1_mode", "singleton")
    l1_base = STATE + off_l1_len - 0x10
    if l1_mode == "empty":
        mem.write(l1_base + 0x10, 8, 0)
    elif l1_mode == "singleton":
        mem.put_bytes(L1_BUF, bytes(0x60))
        stored = outer_addr if case["is_l1_user"] else key_addr(12)
        mem.put_bytes(L1_BUF + 0x48, stored)
        mem.write(l1_base + 0x08, 8, L1_BUF)
        mem.write(l1_base + 0x10, 8, 1)
    elif l1_mode == "hashset":
        # SwissTable with mask=15 (16 buckets), 2 entries; exercises native 0x4717440 + 0x45927a0 + 0x3ed26e0!
        mask = 15
        entries_addr = L1_BUF
        buckets_base = L1_BUF + 0x200  # 16 * 8 = 128 B before ctrl
        ctrl_addr = buckets_base + 0x80
        mem.put_bytes(entries_addr, bytes(2 * 0x60))
        mem.put_bytes(buckets_base, bytes(0x80))
        mem.put_bytes(ctrl_addr, bytes([0xFF]) * 32)  # 16 ctrl + 16 mirror
        addrs = [outer_addr, key_addr(12)] if case["is_l1_user"] else [key_addr(12), key_addr(13)]
        used_slots = set()
        for idx_e, ab in enumerate(addrs):
            mem.put_bytes(entries_addr + idx_e * 0x60 + 0x48, ab)
            h = cached_siphash(image, ab)
            h2 = (h >> 57) & 0x7F
            slot = h & mask
            while slot in used_slots:
                slot = (slot + 1) & mask
            used_slots.add(slot)
            mem.write(ctrl_addr + slot, 1, h2)
            mem.write(ctrl_addr + 16 + slot, 1, h2)
            # 0x3ed2745: bucket index for slot s is stored at ctrl_addr - 8*(s+1).
            mem.write(ctrl_addr - 8 * (slot + 1), 8, idx_e)
        mem.write(l1_base + 0x08, 8, entries_addr)
        mem.write(l1_base + 0x10, 8, len(addrs))
        mem.write(l1_base + 0x18, 8, ctrl_addr)
        mem.write(l1_base + 0x20, 8, mask)
        mem.write(l1_base + 0x38, 8, 0)
        mem.write(l1_base + 0x40, 8, 0)
    else:
        raise ValueError("unknown l1_mode: " + l1_mode)

    # 4. Populate alias map at STATE + off_aliases: +0x08 entries ptr, +0x10 len (0 or 1).
    mem.put_bytes(KNOWN_BUF, bytes(0x40))
    if case["has_alias"]:
        mem.put_bytes(KNOWN_BUF + 0x08, outer_addr)
        mem.put_bytes(KNOWN_BUF + 0x1C, key_addr(case["alias_target"]))
        mem.put_bytes(STATE + off_aliases + 0x08, struct.pack("<QQ", KNOWN_BUF, 1))
    else:
        mem.put_bytes(STATE + off_aliases + 0x08, struct.pack("<QQ", KNOWN_BUF, 0))

    # 5. Populate MultiSig wrapper action at ACT, inner action at INNER, signatures at SIGS.
    sig_keys = case["sig_keys"]
    mem.put_bytes(
        ACT,
        struct.pack("<4Q", len(sig_keys), SIGS if sig_keys else 8, len(sig_keys), INNER)
        + USER_ADDR + outer_addr + CHAIN_ID_LE,
    )
    mem.write(INNER, 8, case["inner_tag"])

    auth_signer = bytearray(outer_addr)
    if case["flip_byte"] >= 0:
        auth_signer[case["flip_byte"]] ^= 1
    mem.put_bytes(SIGNER_BUF, auth_signer)

    has_vault = case["has_vault"]
    vault_addr = bytes([3]) * 20
    mem.put_bytes(VAULT_BUF, bytes([int(has_vault)]) + (vault_addr if has_vault else bytes(20)))

    for i, k in enumerate(sig_keys):
        v_byte = 34 if k == 0xFE else 27
        sig_row = bytes([k]) + bytes(31) + b"\x34\x12" + bytes(30) + bytes([v_byte]) + bytes(7)
        mem.put_bytes(SIGS + 72 * i, sig_row)

    # 6. Documented leaf stub at GOT 0x64e8120 (0x36c3180): verifies every marshalled ABI argument!
    expected_chain = 3 if case["chain"] == "mainnet" else 2
    expected_nonce = case["nonce"]
    has_exp = case["expires_after"] is not None
    exp_val = case["expires_after"] if has_exp else 0
    recovery_calls = []

    def hook_payload_recovery(mach):
        out_ptr = mach.regs[x.RDI]
        inner_ptr = mach.regs[x.RSI]
        chain_arg = mach.regs[x.RDX] & 0xFF
        user_ptr = mach.regs[x.RCX]
        outer_ptr = mach.regs[x.R8]
        ctx_ptr = mach.regs[x.R9]
        sig_ptr = mach.memory.read(mach.regs[x.RSP], 8)

        idx_call = len(recovery_calls)
        require(inner_ptr == INNER, "0x36c3180 inner_ptr mismatch")
        require(chain_arg == expected_chain, "0x36c3180 chain mismatch: %d != %d" % (chain_arg, expected_chain))
        require(mach.memory.bytes_at(user_ptr, 20) == USER_ADDR, "0x36c3180 user mismatch")
        require(mach.memory.bytes_at(outer_ptr, 20) == outer_addr, "0x36c3180 outer_signer mismatch")
        require(mach.memory.read(ctx_ptr, 8) == int(has_exp), "0x36c3180 has_expires mismatch")
        if has_exp:
            require(mach.memory.read(ctx_ptr + 8, 8) == exp_val, "0x36c3180 expires_after mismatch")
        require(mach.memory.read(ctx_ptr + 0x10, 8) == expected_nonce, "0x36c3180 nonce mismatch")
        require(mach.memory.read(ctx_ptr + 0x18, 1) == int(has_vault), "0x36c3180 has_vault mismatch")
        if has_vault:
            require(mach.memory.bytes_at(ctx_ptr + 0x19, 20) == vault_addr, "0x36c3180 vault_addr mismatch")
        require(sig_ptr == SIGS + 72 * idx_call, "0x36c3180 sig_ptr stride mismatch")

        sig_bytes = mach.memory.bytes_at(sig_ptr, 72)
        k = sig_bytes[0]
        v_byte = sig_bytes[64]
        recovery_calls.append(k)
        if k == 0 or v_byte not in (27, 28):
            # Return error tag 0x7e + deterministic 0x6e-byte payload to verify 0x70-byte propagation.
            pay = bytes([(0x30 + i) & 0xFF for i in range(0x6E)])
            mach.memory.write(out_ptr, 2, 0x7E)
            mach.memory.put_bytes(out_ptr + 2, pay)
        else:
            mach.memory.write(out_ptr, 2, ACTION_OK_TAG)
            mach.memory.put_bytes(out_ptr + 2, key_addr(k))
        mach.regs[x.RAX] = out_ptr

    m.slots[MARK_PAYLOAD_RECOVERY] = hook_payload_recovery

    args = {
        x.RDI: OUT,
        x.RSI: ACT,
        x.RDX: STATE,
        x.RCX: VAULT_BUF,
        x.R8: expected_nonce,
        x.R9: int(has_exp),
    }
    ret = m.run(entry_va, args, (exp_val, SIGNER_BUF))
    require(ret == OUT, "multisig precheck sret mismatch: %#x" % ret)

    status = mem.read(OUT, 2)
    user_hex = None
    err_sha = None
    if status == ACTION_OK_TAG:
        user_hex = mem.bytes_at(OUT + 2, 20).hex()
    elif status == 0x158:
        require(mem.read(OUT + 8, 8) == ACT, "0x158 wrapper pointer mismatch")
    elif status == 0x7E:
        err_sha = hashlib.sha256(mem.bytes_at(OUT + 2, 0x6E)).hexdigest()

    res = {
        "status": status,
        "calls": len(recovery_calls),
        "user_hex": user_hex,
        "err_payload_sha256": err_sha,
    }
    return res, m.seen, m.steps


def emulate_multisig_precheck(image, case, patches=None, poison_byte=x.STACK_MARK):
    res_a, seen_a, steps_a = emulate_multisig_twin(image, MSIG_TWINS[0], case, patches=patches, poison_byte=poison_byte)
    res_b, seen_b, steps_b = emulate_multisig_twin(image, MSIG_TWINS[1], case, patches=patches, poison_byte=poison_byte)
    if patches is None:
        require(res_a == res_b, "MultiSig twin divergence on %s: A=%r B=%r" % (case["id"], res_a, res_b))
    return {"A": res_a, "B": res_b} if patches is not None else res_a, seen_a | seen_b, steps_a + steps_b


# ---------------- Test Corpus Construction ----------------

def build_cases():
    alo, ioc, gtc, stop, sentinel = [2, 0, 42], [2, 1, 42], [2, 2, 42], [1, 0, 42], [3, 0, 42]
    cases = []

    def add_dc(cid, tag, rows=(), *, wrappers=0, flag=False, group=0, priority=0,
               cap=False, low=0.1, high=0.4, maximum=1.0, alo_repeat=None, last_non_alo=False):
        c = {
            "id": cid,
            "suite": "delay_cancel",
            "tag": tag,
            "wrappers": wrappers,
            "flag": flag,
            "group": group,
            "priority": priority,
            "cap": cap,
            "low": low,
            "high": high,
            "maximum": maximum,
            "rows": [list(r) for r in rows],
        }
        if alo_repeat is not None:
            c["alo_repeat"] = alo_repeat
            c["last_non_alo"] = last_non_alo
        cases.append(c)

    # 1. All 92 action indices (0..=91) + niche tags 0 and 0x85.
    for idx in range(92):
        if idx == 52:
            # MultiSig wrapping Cancel (depth 1 & immediate=true)
            add_dc(f"dc_idx52_wrap_cancel", 0x86 + 3, wrappers=1, flag=True)
        else:
            r = [alo] if idx in (2, 12, 14) else []
            add_dc(f"dc_idx{idx:02d}", 0x86 + idx, r)
    add_dc("dc_niche_tag_0", 0)
    add_dc("dc_niche_tag_85", 0x85)

    # Recursive MultiSig depth 1 & depth 2 across delay/cancel kinds + error propagation.
    add_dc("dc_wrap1_noop", 0x86 + 0, wrappers=1)
    add_dc("dc_wrap1_cancel_default", 0x86 + 3, wrappers=1, flag=False)
    add_dc("dc_wrap1_cancel_cloid_imm", 0x86 + 4, wrappers=1, flag=True)
    add_dc("dc_wrap1_vault_transfer", 0x86 + 44, wrappers=1)
    add_dc("dc_wrap2_cancel_imm", 0x86 + 3, wrappers=2, flag=True)
    add_dc("dc_wrap2_plain", 0x86 + 1, wrappers=2)
    add_dc("dc_wrap2_batch_10001_err", 0x86 + 2, wrappers=2, alo_repeat=10001)
    add_dc("dc_wrap1_order_err_b9", 0x86 + 14, [[2, 0, 100_000_000]], wrappers=1, group=3, priority=1)

    # Cancel & CancelByCloid flags.
    add_dc("dc_cancel_imm", 0x86 + 3, flag=True)
    add_dc("dc_cancel_cloid_imm", 0x86 + 4, flag=True)

    # Modify (index 12): all 5 row kinds x flag {False, True}.
    for flag in (False, True):
        for rname, row in (("alo", alo), ("ioc", ioc), ("gtc", gtc), ("stop", stop), ("sentinel", sentinel)):
            add_dc(f"dc_modify_{rname}_f{int(flag)}", 0x86 + 12, [row], flag=flag)

    # BatchModify (index 2) via 0x36c3030 -> 0x41d5c40: empty, ALO, mixed, sentinel, 10k & 10001 boundaries.
    for flag in (False, True):
        add_dc(f"dc_batch_empty_f{int(flag)}", 0x86 + 2, [], flag=flag)
        add_dc(f"dc_batch_alo_ioc_f{int(flag)}", 0x86 + 2, [alo, ioc], flag=flag)
        add_dc(f"dc_batch_sentinel_f{int(flag)}", 0x86 + 2, [sentinel], flag=flag)
    add_dc("dc_batch_10000_alo", 0x86 + 2, alo_repeat=10000, flag=False)
    add_dc("dc_batch_10000_last_non_alo", 0x86 + 2, alo_repeat=10000, last_non_alo=True, flag=False)
    add_dc("dc_batch_10001_cap_f0", 0x86 + 2, alo_repeat=10001, flag=False)
    add_dc("dc_batch_10001_cap_f1", 0x86 + 2, alo_repeat=10001, flag=True)

    # Order (index 14) via 0x36c3030 -> 0x37b9ba0 -> 0x3bf0630:
    # zero-bid vs priority groups, sentinel behavior, all 4 order error tags (0xb6/0xb7/0xb9/0xba), cap & span boundaries.
    for grp in (0, 1, 2, 3):
        add_dc(f"dc_order_g{grp}_empty", 0x86 + 14, [], group=grp, priority=25_000_000)
        add_dc(f"dc_order_g{grp}_alo", 0x86 + 14, [alo], group=grp, priority=25_000_000)
        add_dc(f"dc_order_g{grp}_ioc", 0x86 + 14, [ioc], group=grp, priority=25_000_000)
        add_dc(f"dc_order_g{grp}_sentinel_stop", 0x86 + 14, [sentinel, stop], group=grp, priority=25_000_000)
    add_dc("dc_order_prio0_alo", 0x86 + 14, [alo], group=3, priority=0)
    add_dc("dc_order_prio0_ioc", 0x86 + 14, [ioc], group=3, priority=0)
    add_dc("dc_order_err_b7_stop", 0x86 + 14, [stop], group=3, priority=1)
    add_dc("dc_order_err_b7_gtc", 0x86 + 14, [gtc], group=3, priority=1)
    add_dc("dc_order_err_ba_alo_ioc", 0x86 + 14, [alo, ioc], group=3, priority=1)
    add_dc("dc_order_err_ba_ioc_alo", 0x86 + 14, [ioc, alo], group=3, priority=1)
    for asset in (99_999_999, 100_000_000, 100_000_001, 100_000_002, 100_000_009, 100_000_010):
        add_dc(f"dc_order_asset_{asset}", 0x86 + 14, [[2, 1, asset]], group=3, priority=1)
    add_dc("dc_order_err_b6_over_max_nocap", 0x86 + 14, [ioc], group=3, priority=100_000_001, cap=False, maximum=1.0)
    add_dc("dc_order_ok_over_max_capped", 0x86 + 14, [ioc], group=3, priority=100_000_001, cap=True, maximum=1.0)
    add_dc("dc_order_ok_u32max_capped", 0x86 + 14, [ioc], group=3, priority=0xFFFFFFFF, cap=True, maximum=1.0)
    add_dc("dc_order_err_b6_max0_nocap", 0x86 + 14, [ioc], group=3, priority=25_000_000, cap=False, maximum=0.0)
    add_dc("dc_order_err_b6_max0_cap", 0x86 + 14, [ioc], group=3, priority=25_000_000, cap=True, maximum=0.0)
    add_dc("dc_order_span_clamped_low_gt_high", 0x86 + 14, [ioc], group=3, priority=25_000_000, low=1.0, high=0.5, maximum=1.0)
    add_dc("dc_order_span_equal", 0x86 + 14, [ioc], group=3, priority=25_000_000, low=0.375, high=0.375, maximum=2.0)

    # 2. Direct 0x41d5c40 BatchModify cap vectors.
    def add_bm(cid, rows=(), *, flag=False, high=0.5, alo_repeat=None, last_non_alo=False):
        c = {"id": cid, "suite": "batch_modify_direct", "flag": flag, "high": high, "rows": [list(r) for r in rows]}
        if alo_repeat is not None:
            c["alo_repeat"] = alo_repeat
            c["last_non_alo"] = last_non_alo
        cases.append(c)

    add_bm("bm_empty_f0", [], flag=False)
    add_bm("bm_empty_f1", [], flag=True)
    add_bm("bm_one_alo_f0", [alo], flag=False)
    add_bm("bm_one_alo_f1", [alo], flag=True)
    add_bm("bm_one_ioc_f0", [ioc], flag=False)
    add_bm("bm_one_stop_f0", [stop], flag=False)
    add_bm("bm_two_alo_ioc", [alo, ioc], flag=False)
    add_bm("bm_10000_alo", alo_repeat=10000, flag=False)
    add_bm("bm_10000_last_non_alo", alo_repeat=10000, last_non_alo=True, flag=False)
    add_bm("bm_10001_f0", alo_repeat=10001, flag=False)
    add_bm("bm_10001_f1", alo_repeat=10001, flag=True)

    # 3. 0x36c5a80 ActionWeight + 0x37bdec0 Hip3Deploy + 0x3d38680 recursive MultiSig saturation.
    def add_w(cid, tag, *, suite="action_weight", w18=0, w20=0, w28=0, w30=0, w40=0,
              hip_tag=0, hip_niche=0, wrappers=()):
        cases.append({
            "id": cid, "suite": suite, "tag": tag,
            "w18": w18, "w20": w20, "w28": w28, "w30": w30, "w40": w40,
            "hip_tag": hip_tag, "hip_niche": hip_niche, "wrappers": list(wrappers),
        })

    for idx in range(92):
        if idx == 52:
            add_w("w_idx52_wrap_noop", 0x86 + 0, wrappers=[3])
        elif idx in (2, 3, 4, 14):
            add_w(f"w_idx{idx:02d}_n5", 0x86 + idx, w18=5)
        elif idx == 24:
            add_w("w_idx24_20_20", 0x86 + 24, w20=20, w40=20)
        elif idx == 68:
            add_w("w_idx68_hip0", 0x86 + 68, hip_tag=0)
        else:
            add_w(f"w_idx{idx:02d}", 0x86 + idx)
    add_w("w_niche_tag_0", 0)
    add_w("w_niche_tag_85", 0x85)

    # Batch/Cancel/Order count edges (0 -> 1 floor, 1, u64::MAX).
    for idx in (2, 3, 4, 14):
        for n in (0, 1, U64_MAX):
            add_w(f"w_idx{idx:02d}_edge_{n}", 0x86 + idx, w18=n)

    # Oracle (index 24) saturating add + div 20 + 1.
    for w20, w40 in ((0, 0), (19, 0), (20, 0), (10, 10), (U64_MAX, 0), (U64_MAX, 1), (U64_MAX, U64_MAX)):
        add_w(f"w_oracle_{w20}_{w40}", 0x86 + 24, w20=w20, w40=w40)

    # Hip3Deploy (index 68): all 18 outer tags + all tag-17 niches.
    for htag in range(18):
        if htag == 2:
            for c in (0, 19, 20, 40, U64_MAX):
                add_w(f"w_hip2_c{c}", 0x86 + 68, hip_tag=2, w28=c)
        elif htag == 17:
            add_w("w_hip17_nonneg_0", 0x86 + 68, hip_tag=17, hip_niche=0, w20=0)
            add_w("w_hip17_nonneg_max", 0x86 + 68, hip_tag=17, hip_niche=(1 << 63) - 1, w20=7)
            for k in range(8):
                niche = (1 << 63) + k
                for val in (0, 19, 20, 41):
                    add_w(f"w_hip17_n{k}_v{val}", 0x86 + 68, hip_tag=17, hip_niche=niche, w20=val, w28=val, w30=val)
        else:
            add_w(f"w_hip{htag}", 0x86 + 68, hip_tag=htag)

    # Recursive MultiSig weight saturation through 0x36c5a80 -> 0x3d38680 -> 0x36c5a80.
    add_w("w_msig_0sigs_order7", 0x86 + 14, w18=7, wrappers=[0])
    add_w("w_msig_1sig_order7", 0x86 + 14, w18=7, wrappers=[1])
    add_w("w_msig_3sigs_order0", 0x86 + 14, w18=0, wrappers=[3])
    add_w("w_msig_exact_max", 0x86 + 14, w18=3, wrappers=[U64_MAX // 3])
    add_w("w_msig_overflow_by1", 0x86 + 14, w18=3, wrappers=[U64_MAX // 3 + 1])
    add_w("w_msig_overflow_pow2", 0x86 + 14, w18=1 << 32, wrappers=[1 << 32])
    add_w("w_msig_nested2_order", 0x86 + 14, w18=5, wrappers=[4, 3])
    add_w("w_msig_nested2_overflow", 0x86 + 14, w18=1 << 30, wrappers=[1 << 20, 1 << 20])

    # 4. Direct 0x3d38680 MultiSig weight vectors.
    add_w("mw_dir_0sigs_noop", 0x86 + 0, suite="multisig_weight_direct", wrappers=[0])
    add_w("mw_dir_1sig_order0", 0x86 + 14, suite="multisig_weight_direct", w18=0, wrappers=[1])
    add_w("mw_dir_5sigs_order7", 0x86 + 14, suite="multisig_weight_direct", w18=7, wrappers=[5])
    add_w("mw_dir_exact_max", 0x86 + 14, suite="multisig_weight_direct", w18=5, wrappers=[U64_MAX // 5])
    add_w("mw_dir_overflow", 0x86 + 14, suite="multisig_weight_direct", w18=1 << 33, wrappers=[1 << 32])
    add_w("mw_dir_nested2", 0x86 + 14, suite="multisig_weight_direct", w18=3, wrappers=[4, 2])

    # 5. MultiSig precheck twins (0x4d90ee0 AND 0x4d915c0).
    STD_AUTH = list(range(1, 11))

    def add_ms(cid, inner_tag, *, sig_keys=(), threshold=1, outer_key=1, flip_byte=-1,
               has_account=True, account_mode="btree_leaf", is_l1_user=True, l1_mode="singleton",
               has_alias=True, alias_target=1, authorized_keys=STD_AUTH, auth_multilevel=False,
               chain="mainnet", nonce=0x0123456789ABCDEF, has_vault=False, expires_after=None):
        cases.append({
            "id": cid, "suite": "multisig_precheck",
            "inner_tag": inner_tag, "sig_keys": list(sig_keys), "threshold": threshold,
            "outer_key": outer_key, "flip_byte": flip_byte,
            "has_account": has_account, "account_mode": account_mode,
            "is_l1_user": is_l1_user, "l1_mode": l1_mode,
            "has_alias": has_alias, "alias_target": alias_target,
            "authorized_keys": list(authorized_keys), "auth_multilevel": auth_multilevel,
            "chain": chain, "nonce": nonce, "has_vault": has_vault, "expires_after": expires_after,
        })

    # All 92 action indices (0..=91) + niche tag 0 with has_alias=False, threshold=1, sigs=():
    # differentially separates disallowed (0x121), class-2 AnySigner (0x125), and class-3 ResolveKnownUser (0x5b).
    for idx in range(92):
        add_ms(f"ms_idx{idx:02d}", 0x86 + idx, sig_keys=[], threshold=1, has_alias=False)
    add_ms("ms_niche_tag_0", 0, sig_keys=[], threshold=1, has_alias=False)

    # All 11 precedence gates & pairwise override checks (on both Noop class 3 and UsdSend class 2).
    # Gate 1 beats Gate 2: inner=MultiSig (0xba) AND flipped outer_signer => 0x121 (not 0x12b).
    add_ms("ms_g1_beats_g2", 0x86 + 52, flip_byte=0, has_account=False, is_l1_user=False)
    # Gate 2 beats Gate 3: inner=SetGlobal (class 0) / VoteGlobal (class 1) / SystemBole (class 4) AND flipped outer => 0x12b!
    add_ms("ms_g2_beats_g3_cls0_lo", 0x86 + 25, flip_byte=0)
    add_ms("ms_g2_beats_g3_cls1_hi", 0x86 + 20, flip_byte=19)
    add_ms("ms_g2_beats_g3_cls4_b16", 0x86 + 56, flip_byte=16)
    # Gate 3 beats Gate 4: unsupported class AND missing account => 0x121.
    add_ms("ms_g3_beats_g4_cls0", 0x86 + 25, has_account=False, is_l1_user=False)
    add_ms("ms_g3_beats_g4_cls1", 0x86 + 20, has_account=False, is_l1_user=False)
    add_ms("ms_g3_beats_g4_cls4", 0x86 + 56, has_account=False, is_l1_user=False)
    # Gate 4 beats Gate 5 across ALL account storage representations (btree_empty, btree_leaf, btree_2level, vec, vec_wrap)!
    for amode in ("btree_empty", "btree_leaf", "btree_2level", "vec", "vec_wrap"):
        add_ms(f"ms_g4_miss_{amode}", 0x86 + 0, has_account=False, account_mode=amode, is_l1_user=False)
        if amode != "btree_empty":
            add_ms(f"ms_g4_hit_{amode}", 0x86 + 0, sig_keys=[1, 2], threshold=2, has_account=True, account_mode=amode)
    # Gate 5 beats Gate 6 across ALL 3 L1-user set paths (empty len=0, singleton len=1, SwissTable hashset len=2)!
    for l1m in ("empty", "singleton", "hashset"):
        add_ms(f"ms_g5_miss_{l1m}", 0x86 + 0, is_l1_user=False, l1_mode=l1m, has_alias=False)
    add_ms("ms_g5_hit_hashset", 0x86 + 0, sig_keys=[1, 2], threshold=2, is_l1_user=True, l1_mode="hashset")
    # Gate 6 beats Gate 7: class 3 unknown user -> 0x5b (even if outer unauthorized & count=11); class 2 skips alias!
    add_ms("ms_g6_cls3_unknown_beats_g7_g8", 0x86 + 0, sig_keys=[1] * 11, has_alias=False, outer_key=11)
    add_ms("ms_g6_cls2_skips_alias", 0x86 + 40, sig_keys=[1, 2], threshold=2, has_alias=False, outer_key=1)
    add_ms("ms_g6_cls3_alias_remaps_to_auth", 0x86 + 0, sig_keys=[1, 2], threshold=2, outer_key=11, alias_target=1)
    add_ms("ms_g6_cls3_alias_remaps_to_unauth", 0x86 + 0, sig_keys=[1] * 11, outer_key=1, alias_target=11)
    # Gate 7 beats Gate 8: unauthorized outer signer -> 0x12b beats count=11 (0x158); empty auth tree also fails Gate 7.
    add_ms("ms_g7_beats_g8_cls2", 0x86 + 40, sig_keys=[0] * 11, outer_key=11)
    add_ms("ms_g7_empty_auth_tree", 0x86 + 40, sig_keys=[1], threshold=1, authorized_keys=[])
    # Gate 8 beats Gate 9/10: count=11 -> 0x158 with 0 recovery calls (even when sigs have key 0 / unauthorized 11)!
    add_ms("ms_g8_cap11_beats_g9_noop", 0x86 + 0, sig_keys=[0] * 11, threshold=1)
    add_ms("ms_g8_cap11_beats_g9_usdsend", 0x86 + 40, sig_keys=[11] * 11, threshold=1)
    # Gate 9 (inner recovery error 0x7e) vs Gate 10 (inner unauthorized 0x12d) exact ordering!
    add_ms("ms_g9_err0_first_noop", 0x86 + 0, sig_keys=[0, 11], threshold=1)
    add_ms("ms_g9_err0_after_ok", 0x86 + 40, sig_keys=[1, 0], threshold=1)
    add_ms("ms_g9_bad_v_byte", 0x86 + 40, sig_keys=[1, 0xFE], threshold=1)
    add_ms("ms_g10_unauth_before_err0", 0x86 + 0, sig_keys=[11, 0], threshold=1)
    add_ms("ms_g10_late_unauth_after_quorum", 0x86 + 40, sig_keys=[1, 2, 11], threshold=2)
    add_ms("ms_g10_multilevel_auth_hit", 0x86 + 0, sig_keys=[1, 6, 10], threshold=3, auth_multilevel=True)
    add_ms("ms_g10_multilevel_auth_miss", 0x86 + 0, sig_keys=[1, 11], threshold=1, auth_multilevel=True)
    # Gate 11 (threshold & dedup & outer-does-not-vote & 0-threshold & 10-unique-sigs & u64::MAX threshold).
    add_ms("ms_g11_zero_sigs_zero_thresh", 0x86 + 0, sig_keys=[], threshold=0)
    add_ms("ms_g11_zero_sigs_thresh1", 0x86 + 40, sig_keys=[], threshold=1)
    add_ms("ms_g11_outer_not_counted", 0x86 + 0, sig_keys=[2], threshold=2, outer_key=1)
    add_ms("ms_g11_dups_deduped", 0x86 + 40, sig_keys=[2, 2, 2], threshold=2)
    add_ms("ms_g11_10_dups_thresh2", 0x86 + 0, sig_keys=[1] * 10, threshold=2)
    add_ms("ms_g11_10_unique_ok", 0x86 + 40, sig_keys=list(range(10, 0, -1)), threshold=10)
    add_ms("ms_g11_u64max_thresh", 0x86 + 0, sig_keys=[1, 2], threshold=U64_MAX)
    # Context forwarding variations (testnet, vault, expires_after, nonce).
    add_ms("ms_ctx_testnet_vault_exp", 0x86 + 0, sig_keys=[1, 2], threshold=2,
           chain="testnet", nonce=0x0123456789ABCDF0, has_vault=True, expires_after=123456)
    add_ms("ms_ctx_mainnet_usdsend_ok", 0x86 + 40, sig_keys=[1, 2], threshold=2,
           chain="mainnet", nonce=0x0123456789ABCDEF, has_vault=False, expires_after=None)
    add_ms("ms_ctx_mainnet_vault_noexp", 0x86 + 0, sig_keys=[3, 2, 3, 1], threshold=3,
           chain="mainnet", nonce=42, has_vault=True, expires_after=None)

    return cases


def emulate_any(image, case, patches=None, poison_byte=x.STACK_MARK):
    suite = case["suite"]
    if suite == "delay_cancel":
        return emulate_delay_cancel(image, case, patches=patches, poison_byte=poison_byte)
    if suite == "batch_modify_direct":
        return emulate_batch_modify_direct(image, case, patches=patches, poison_byte=poison_byte)
    if suite == "action_weight":
        return emulate_action_weight(image, case, patches=patches, poison_byte=poison_byte)
    if suite == "multisig_weight_direct":
        return emulate_multisig_weight_direct(image, case, patches=patches, poison_byte=poison_byte)
    if suite == "multisig_precheck":
        return emulate_multisig_precheck(image, case, patches=patches, poison_byte=poison_byte)
    raise ValueError("unknown suite: " + suite)


def model_any(case):
    suite = case["suite"]
    if suite == "delay_cancel":
        return model_delay_cancel(case)
    if suite == "batch_modify_direct":
        return model_batch_modify_direct(case)
    if suite == "action_weight" or suite == "multisig_weight_direct":
        return model_action_weight(case)
    if suite == "multisig_precheck":
        return model_multisig_precheck(case)
    raise ValueError("unknown suite: " + suite)


# ---------------- Static Verification & Mutants ----------------

def verify_static(image):
    # 1. Exact .eh_frame FDEs + linear decode check.
    insn_counts = {}
    for entry, (start, end, name) in ALL_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        if entry in TARGET_FDES or entry in HELPER_DECODED_FDES:
            rows = x.decode_range(image, start, end)
            insn_counts[entry] = len(rows)

    # 2. Cross-check ALL FDE bounds against GNU readelf --debug-dump=frames.
    require(shutil.which("readelf") is not None, "GNU readelf required in PATH")
    out = subprocess.check_output(
        ["readelf", "--debug-dump=frames", str(x.BINARY)],
        text=True,
        stderr=subprocess.DEVNULL,
    )
    fde_re = re.compile(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)")
    readelf_fdes = {}
    for m in fde_re.finditer(out):
        s_va, e_va = int(m.group(1), 16), int(m.group(2), 16)
        readelf_fdes[s_va] = max(readelf_fdes.get(s_va, 0), e_va)
    for entry, (start, end, name) in ALL_FDES.items():
        require(
            readelf_fdes.get(start) == end,
            "GNU readelf FDE mismatch for %s (%#x): expected %#x, got %r"
            % (name, start, end, readelf_fdes.get(start)),
        )

    # 3. Verify RELATIVE GOT slots, GLOB_DAT dynamic symbols, rodata constants, jump tables, admission table.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))

    symtab, strtab = image.named[".dynsym"], image.named[".dynstr"]
    found_glob = {}
    for slot, kind, _addend, sym in image.relocations():
        if slot in GLOB_DAT_SLOTS:
            name_off = struct.unpack_from("<I", image.blob, symtab["offset"] + sym * 24)[0]
            end_i = image.blob.index(0, strtab["offset"] + name_off)
            found_glob[slot] = image.blob[strtab["offset"] + name_off:end_i].decode()
    for slot, sym_name in GLOB_DAT_SLOTS.items():
        require(found_glob.get(slot) == sym_name, "GLOB_DAT %#x: expected %s, got %r" % (slot, sym_name, found_glob.get(slot)))

    for va, expected_f64 in PINNED_RODATA_F64.items():
        got_f64 = struct.unpack_from("<d", image.blob, image.offset(va))[0]
        require(got_f64 == expected_f64, "rodata f64 at %#x: expected %r, got %r" % (va, expected_f64, got_f64))

    # Verify all 5 jump tables + 92-byte admission class table.
    jt_delay = [0x79AE40 + struct.unpack_from("<i", image.blob, image.offset(0x79AE40) + 4 * i)[0] for i in range(92)]
    require(jt_delay[0] == 0x36C30A2 and jt_delay[2] == 0x36C30B4 and jt_delay[3] == 0x36C3085
            and jt_delay[4] == 0x36C3085 and jt_delay[12] == 0x36C3090 and jt_delay[14] == 0x36C30DE
            and jt_delay[44] == 0x36C30C6 and jt_delay[52] == 0x36C3055
            and sum(1 for t in jt_delay if t == 0x36C3071) == 84,
            "0x79ae40 delay jump table mismatch")

    jt_cancel = [0x79B850 + struct.unpack_from("<i", image.blob, image.offset(0x79B850) + 4 * i)[0] for i in range(92)]
    require(jt_cancel[3] == 0x36C5B4D and jt_cancel[4] == 0x36C5B4D and jt_cancel[52] == 0x36C5B30
            and sum(1 for t in jt_cancel if t == 0x36C5B25) == 89,
            "0x79b850 cancel jump table mismatch")

    jt_weight = [0x79B6E0 + struct.unpack_from("<i", image.blob, image.offset(0x79B6E0) + 4 * i)[0] for i in range(92)]
    require(all(jt_weight[i] == 0x36C5AA8 for i in (2, 3, 4, 14)) and jt_weight[24] == 0x36C5ABF
            and jt_weight[52] == 0x36C5AB5 and jt_weight[68] == 0x36C5AEE
            and sum(1 for t in jt_weight if t == 0x36C5AA7) == 85,
            "0x79b6e0 weight jump table mismatch")

    jt_hip3 = [0x79C3D4 + struct.unpack_from("<i", image.blob, image.offset(0x79C3D4) + 4 * i)[0] for i in range(7)]
    require(jt_hip3 == [0x37BDED0, 0x37BDED0, 0x37BDED0, 0x37BDF40, 0x37BDF4D, 0x37BDF53, 0x37BDED0],
            "0x79c3d4 hip3 jump table mismatch: %r" % (jt_hip3,))

    jt_resolve = [0x914E98 + struct.unpack_from("<i", image.blob, image.offset(0x914E98) + 4 * i)[0] for i in range(4)]
    require(jt_resolve == [0x4D9080E, 0x4D9088A, 0x4D9084C, 0x4D908A4],
            "0x914e98 resolve jump table mismatch: %r" % (jt_resolve,))

    cls_bytes = list(raw_bytes(image, 0x79DD60, 92))
    for i, b in enumerate(cls_bytes):
        require(b == admission_class_of(i), "0x79dd60 admission class mismatch at %d: %d" % (i, b))

    # 4. Verify 0x3bf073a cmpunordsd bytes + ALL ELF mutants against exact ELF bytes AND GNU objdump.
    require(shutil.which("objdump") is not None, "GNU objdump required in PATH")

    def check_objdump(insn_va, expected_hex, label):
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes, "insn bytes mismatch at %#x (%s): got %s" % (insn_va, label, got_bytes.hex()))
        od = subprocess.check_output(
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
        matched = [line for line in od.splitlines() if line.strip().startswith(prefix)]
        require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x (%s)" % (insn_va, label))
        hex_tokens = " ".join("%02x" % b for b in expected_bytes)
        require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (insn_va, matched[0]))
        return matched[0]

    cmp_line = check_objdump(CMPUNORDSD_VA, CMPUNORDSD_HEX, "cmpunordsd")
    require("cmpunordsd" in cmp_line, "expected cmpunordsd at 0x3bf073a, got: " + cmp_line)

    for patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        check_objdump(insn_va, expected_hex, desc)
        require(image.blob[image.offset(patch_va)] == old_b, "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)

    return insn_counts


def run_rust_mutants():
    """Run all surgical Rust mutants in an isolated temp dir (never modifying the worktree)."""
    with tempfile.TemporaryDirectory(prefix="re010-action-wire-mut-") as tmpdir:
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
                    "--test", "delay_weight_multisig_emulation_115",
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
    insn_counts = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_any(image, case)
        expected = model_any(case)
        require(
            actual == expected,
            "model mismatch on %s:\n  actual:   %r\n  expected: %r" % (case["id"], actual, expected),
        )
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Verify 100% reachable-instruction coverage across ALL 7 target FDEs!
    # Unvisited instructions are strictly the alignment-padding NOP at 0x36c5b26 (after ret)
    # and the 6-insn _Unwind_Resume landing pads in 0x4d90ee0 / 0x4d915c0.
    dead_sets = {
        FN_DELAY_SECONDS: set(),
        FN_IS_CANCEL: {0x36C5B26},
        FN_BATCH_MODIFY_DELAY: set(),
        FN_ACTION_WEIGHT: set(),
        FN_MULTISIG_WEIGHT: set(),
        FN_MULTISIG_PRECHECK_A: {0x4D9159C, 0x4D9159F, 0x4D915A4, 0x4D915A9, 0x4D915AC, 0x4D915B1},
        FN_MULTISIG_PRECHECK_B: {0x4D91C7C, 0x4D91C7F, 0x4D91C84, 0x4D91C89, 0x4D91C8C, 0x4D91C91},
    }
    for fn, expected_dead in dead_sets.items():
        s_va, e_va, fn_name = TARGET_FDES[fn]
        rows = x.decode_range(image, s_va, e_va)
        unvisited = {r.va for r in rows if r.va not in seen_all}
        require(
            unvisited == expected_dead,
            "unexpected unvisited instructions in %#x (%s): %s"
            % (fn, fn_name, [hex(v) for v in sorted(unvisited)]),
        )

    # Poison-independence check across ALL vectors (0x00 and 0xCC vs default 0xA5).
    for poison in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_any(image, row["case"], poison_byte=poison)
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

    # Surgical ELF mutants: every mutant must alter at least one vector outcome.
    # For fast targeted killing, try vectors from the mutant's own suite first, then all remaining.
    def suite_priority(patch_va):
        if 0x36C3030 <= patch_va < 0x36C30F0 or 0x36C5B00 <= patch_va < 0x36C5B50:
            return "delay_cancel"
        if 0x41D5C40 <= patch_va < 0x41D5CA4:
            return "batch_modify_direct"
        if 0x36C5A80 <= patch_va < 0x36C5AF8:
            return "action_weight"
        if 0x3D38680 <= patch_va < 0x3D386BF:
            return "multisig_weight_direct"
        return "multisig_precheck"

    elf_killed = []
    for patch_va, old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        pref = suite_priority(patch_va)
        ordered = [r for r in results if r["case"]["suite"] == pref] + [r for r in results if r["case"]["suite"] != pref]
        killed_by = None
        for row in ordered:
            case = row["case"]
            got, _, _ = emulate_any(image, case, patches=patch)
            if case["suite"] == "multisig_precheck" and isinstance(got, dict) and "A" in got and "B" in got:
                changed = (got["A"] != row["expected"]) or (got["B"] != row["expected"])
            else:
                changed = got != row["expected"]
            if changed:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic report.
    suite_counts = {}
    for row in results:
        s = row["case"]["suite"]
        suite_counts[s] = suite_counts.get(s, 0) + 1

    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (target=%d, helper=%d, leaf=1, readelf_verified=%d/%d)"
          % (len(ALL_FDES), len(ALL_FDES), len(TARGET_FDES), len(HELPER_DECODED_FDES) + 1,
             len(ALL_FDES), len(ALL_FDES)))
    print("anchors: relative_slots=%d/%d, glob_dat=%d/%d, rodata_f64=%d/%d, jump_tables=5/5, admission_table=92/92, cmpunordsd=1/1"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS),
             len(GLOB_DAT_SLOTS), len(GLOB_DAT_SLOTS),
             len(PINNED_RODATA_F64), len(PINNED_RODATA_F64)))
    print("vectors: %d (delay_cancel=%d, batch_modify_direct=%d, action_weight=%d, multisig_weight_direct=%d, multisig_precheck=%d [x2 twins]), total_steps=%d, sha256=%s"
          % (len(results),
             suite_counts["delay_cancel"],
             suite_counts["batch_modify_direct"],
             suite_counts["action_weight"],
             suite_counts["multisig_weight_direct"],
             suite_counts["multisig_precheck"],
             total_steps,
             vectors_sha))
    print("poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for entry, (start, end, name) in TARGET_FDES.items():
        hit = sum(1 for va in seen_all if start <= va < end)
        tot = insn_counts[entry]
        reach = tot - len(dead_sets[entry])
        print("coverage: %#x %s %d/%d insns (%d/%d reachable, %d B)"
              % (entry, name, hit, tot, hit, reach, end - start))
    print("elf_mutants: %d/%d KILLED" % (len(elf_killed), len(ELF_MUTANTS)))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
