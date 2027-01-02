#!/usr/bin/env python3
"""RE-004 #3913: Offline #115 emulation & parity verification of the Per-User Fee Rate
Selection Triplets:
  - Triplet A: 0x2beafb0..0x2bec9c8 (6,680 B, 1,339 insns; caller 0x24e626e in 0x24e61b0)
  - Triplet B: 0x54c2af0..0x54c4508 (6,680 B, 1,339 insns; caller 0x5b35b43 in 0x5b359e0)
  - Triplet C: 0x54c4510..0x54c5f28 (6,680 B, 1,339 insns; caller 0x5b3cf53 in 0x5b3cdf0)

Never executes the captured ELF binary; interprets pinned #115 bytes offline only via
tools/x86_115.py across 27 real .eh_frame FDEs (all 3 triplets + all domain lookups,
rolling windows, chrono NaiveDate arithmetic, BTreeMap/VecDeque searches, Vec growth,
and collector error drop). Only runtime/OS boundaries (memcmp, alloc/realloc/dealloc,
Once::call_once, overflow report, panic hooks, and the external Exchange stake collector)
are hooked with argument assertions.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-004-i3913-per-user-fee-rate-triplets-emulation-115/verify.py --write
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
MODE_2_FIXED_SUPPLY = 100_000_000_000_000_000
MODE_2_PERP_DEX_MASK = 0x1CA0_1000_0004_0001
VIP_CUTOFF_DIVISOR = 10_000

# Target Triplets.
FN_TRIPLET_A = 0x2BEAFB0
FN_TRIPLET_B = 0x54C2AF0
FN_TRIPLET_C = 0x54C4510

TRIPLETS = {
    "A": {
        "entry": FN_TRIPLET_A,
        "end": 0x2BEC9C8,
        "shift": 0,
        "caller": (0x24E626E, (0x24E61B0, 0x24E63B8)),
        "jtable": 0x60A4E0,
        "loc_stake": 0x643B3E0,
        "collector": 0x235A050,
        "err_drop": 0x2C94F00,
        "unwind_drop": 0x277E390,
    },
    "B": {
        "entry": FN_TRIPLET_B,
        "end": 0x54C4508,
        "shift": 0,
        "caller": (0x5B35B43, (0x5B359E0, 0x5B35F76)),
        "jtable": 0x926A1C,
        "loc_stake": 0x64B6618,
        "collector": 0x5B7A610,
        "err_drop": 0x5630000,
        "unwind_drop": 0x50F0280,
    },
    "C": {
        "entry": FN_TRIPLET_C,
        "end": 0x54C5F28,
        "shift": 0xB70,
        "caller": (0x5B3CF53, (0x5B3CDF0, 0x5B3D386)),
        "jtable": 0x926A30,
        "loc_stake": 0x64B6618,
        "collector": 0x5B9C890,
        "err_drop": 0x5630000,
        "unwind_drop": 0x50F0280,
    },
}

# Native helper entry points executed as real #115 x86-64 machine code.
FN_READER = 0x3C18260
FN_FEE_USER_GET = 0x4716F00
FN_PROBE_FEE_USER = 0x3EE6280
FN_PROBE_INDEX_GATE = 0x3ED25B0
FN_SUBS_GET = 0x4716880
FN_PROBE_SUBS = 0x3EE6C20
FN_SPOT_VOL_GET = 0x4716CC0
FN_PROBE_SPOT_VOL = 0x3EE69C0
FN_PROBE_PERP_USER = 0x3EE6740
FN_HASH_ADDR = 0x4717440
FN_SIPHASH_ROUND = 0x45927A0
FN_WINDOW = 0x3674670
FN_WINDOW_BSEARCH = 0x4551C20
FN_DATE_SUB = 0x16290D0
FN_LINK_BTREE = 0x35BDC20
FN_LINK_BSEARCH = 0x4559130
FN_FREE_BSEARCH = 0x4556850
FN_DELEGATED = 0x4221A90
FN_DELEGATED_BSEARCH = 0x4551930
FN_DELEGATED_SUM = 0x434F410
FN_GROW_VEC = 0x5963180
FN_GROW_AMORTIZED = 0x5963650
FN_ERR_DROP_A = 0x2C94F00
FN_ERR_DROP_BC = 0x5630000

EXACT_FDES = {
    FN_TRIPLET_A: (0x2BEAFB0, 0x2BEC9C8, "triplet_A_per_user_fee_select"),
    FN_TRIPLET_B: (0x54C2AF0, 0x54C4508, "triplet_B_per_user_fee_select"),
    FN_TRIPLET_C: (0x54C4510, 0x54C5F28, "triplet_C_per_user_fee_select"),
    FN_READER: (0x3C18260, 0x3C18389, "current_fee_state_reader"),
    FN_FEE_USER_GET: (0x4716F00, 0x4716FD3, "fee_tracker_user_get"),
    FN_PROBE_FEE_USER: (0x3EE6280, 0x3EE63BC, "probe_fee_user_rawtable"),
    FN_PROBE_INDEX_GATE: (0x3ED25B0, 0x3ED26D2, "probe_index_gate_rawtable"),
    FN_SUBS_GET: (0x4716880, 0x471694D, "sub_accounts_get"),
    FN_PROBE_SUBS: (0x3EE6C20, 0x3EE6D4C, "probe_sub_accounts_rawtable"),
    FN_SPOT_VOL_GET: (0x4716CC0, 0x4716D8D, "spot_volume_get"),
    FN_PROBE_SPOT_VOL: (0x3EE69C0, 0x3EE6AEC, "probe_spot_volume_rawtable"),
    FN_PROBE_PERP_USER: (0x3EE6740, 0x3EE687C, "probe_perp_dex_user_rawtable"),
    FN_HASH_ADDR: (0x4717440, 0x47175AB, "siphash_address"),
    FN_SIPHASH_ROUND: (0x45927A0, 0x4592977, "siphash_compress"),
    FN_WINDOW: (0x3674670, 0x3674A39, "rolling_window_14d"),
    FN_WINDOW_BSEARCH: (0x4551C20, 0x4551D60, "window_deque_bsearch"),
    FN_DATE_SUB: (0x16290D0, 0x16292FC, "naive_date_checked_sub_days"),
    FN_LINK_BTREE: (0x35BDC20, 0x35BDD13, "stake_link_btree_search"),
    FN_LINK_BSEARCH: (0x4559130, 0x455936B, "stake_link_deque_bsearch"),
    FN_FREE_BSEARCH: (0x4556850, 0x4556A4D, "free_stake_deque_bsearch"),
    FN_DELEGATED: (0x4221A90, 0x4221C9B, "delegated_stake_lookup"),
    FN_DELEGATED_BSEARCH: (0x4551930, 0x4551AF7, "delegated_stake_deque_bsearch"),
    FN_DELEGATED_SUM: (0x434F410, 0x434F57B, "delegated_stake_validator_sum"),
    FN_GROW_VEC: (0x5963180, 0x59631E4, "daily_record_vec_grow_one"),
    FN_GROW_AMORTIZED: (0x5963650, 0x5963739, "raw_vec_grow_amortized"),
    FN_ERR_DROP_A: (0x2C94F00, 0x2C9524A, "collector_error_drop_A"),
    FN_ERR_DROP_BC: (0x5630000, 0x563034A, "collector_error_drop_BC"),
}

# Pinned GOT RELATIVE slots.
RELATIVE_SLOTS = {
    0x64E6A50: FN_READER,
    0x64E0AA0: FN_DATE_SUB,
    0x64E7980: FN_DELEGATED,
    0x64E7988: FN_GROW_VEC,
    0x64E4EA8: 0x4524E40,  # overflow report
    0x64DF9F0: 0x5C87D50,  # std::sync::Once::call_once
    0x64DF480: 0x6355830,  # __rust_alloc
    0x64DF588: 0x635A7A0,  # __rust_realloc
    0x64DF4A0: 0x635DE30,  # __rust_dealloc
    0x64DF498: 0x141E264,  # handle_alloc_error
    0x64DF620: 0x1680CBF,  # panic_bounds_check
    0x64DF770: 0x1680BD0,  # panic_display (NaiveDate overflow)
    0x64DF4C0: 0x1680CAB,  # panic_in_cleanup
}

SLOT_READER = 0x64E6A50
SLOT_DATE_SUB = 0x64E0AA0
SLOT_DELEGATED = 0x64E7980
SLOT_GROW_VEC = 0x64E7988
SLOT_REPORT = 0x64E4EA8
SLOT_ONCE = 0x64DF9F0
SLOT_MEMCMP = 0x64DFB50  # R_X86_64_GLOB_DAT memcmp@GLIBC_2.2.5
SLOT_ALLOC = 0x64DF480
SLOT_REALLOC = 0x64DF588
SLOT_DEALLOC = 0x64DF4A0
SLOT_ALLOC_ERR = 0x64DF498
SLOT_BOUNDS = 0x64DF620
SLOT_PANIC_DATE = 0x64DF770
SLOT_PANIC_CLEANUP = 0x64DF4C0

# Once globals & default empty static rows.
ONCE_SPOT = 0x64FD9A8
DEFAULT_SPOT_ROW = 0x64FD958
ONCE_PERP = 0x64FDAF8
DEFAULT_PERP_ROW = 0x64FDA80

# Pinned Location records.
LOC_VOL_SUM = 0x6493948
LOC_VIP_TOTAL = 0x6492E68
LOC_INDEXMAP_OOB = 0x6493B30
LOC_STAKE_BC = 0x64B6618
LOC_STAKE_A = 0x643B3E0

PINNED_LOCATIONS = {
    LOC_VOL_SUM: ("l1/src/qtys/impl_ntl.rs", 682, 1),
    LOC_VIP_TOTAL: ("l1/src/scaled_vlm.rs", 16, 21),
    LOC_INDEXMAP_OOB: ("/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", 762, 26),
    LOC_STAKE_BC: ("l1/src/qtys/mod.rs", 835, 1),
    LOC_STAKE_A: ("l1/src/qtys/mod.rs", 835, 1),
}

LOC_SITE_NAMES = {
    LOC_VOL_SUM: "VolumeSum",
    LOC_VIP_TOTAL: "VipTotalVolume",
    LOC_STAKE_BC: "StakeRequirementSum",
    LOC_STAKE_A: "StakeRequirementSum",
}

# Pinned .rodata constants.
PINNED_RODATA = {
    0x4592B0: ("<d", (1.0,)),
    0x459360: ("<d", (9223372036854775808.0,)),
    0x458D58: ("<d", (18446744073709549568.0,)),
    0x459090: ("<d", (18446744073709551616.0,)),
    0x459380: ("<d", (10000.0,)),
    0x451210: ("<2I", (0x43300000, 0x45300000)),
    0x450170: ("<2d", (4503599627370496.0, 1.9342813113834067e+25)),
}

# Expected relative jump-table targets (identical across A, B, C).
EXPECTED_JTABLE_RELOFFS = [0x1870, 0x18DA, 0x1944, 0x19AE, 0x8DB]

# Synthetic GOT hook markers (outside file-backed ELF sections).
MARK_REPORT = x.MARK_BASE + 0x10
MARK_ONCE = x.MARK_BASE + 0x20
MARK_MEMCMP = x.MARK_BASE + 0x30
MARK_ALLOC = x.MARK_BASE + 0x40
MARK_REALLOC = x.MARK_BASE + 0x50
MARK_DEALLOC = x.MARK_BASE + 0x60
MARK_ALLOC_ERR = x.MARK_BASE + 0x70
MARK_BOUNDS = x.MARK_BASE + 0x80
MARK_PANIC_DATE = x.MARK_BASE + 0x90
MARK_PANIC_CLEANUP = x.MARK_BASE + 0xA0

# Relative offsets (from triplet entry) of non-reachable / pad / unwind instructions.
# Every other instruction in each 1,339-insn triplet MUST be executed (100% reachable coverage).
PAD_RELOFFS = frozenset({
    0x1C7, 0x1F5, 0x343, 0x3FD, 0x485, 0x5AA, 0x764,
    0x95B, 0xD88, 0xF33, 0x1295, 0x144D, 0x1591, 0x186A,
})
UNWIND_RANGES = (
    (0x877, 0x8A6),    # 12 insns: Vec<DailyRecord> unwind cleanup + _Unwind_Resume
    (0x8D7, 0x8DB),    # 2 insns: landing pad -> 0x87d
    (0x181C, 0x186A),  # 16 insns: Vec<u64> & error-drop landing pads + panic_in_cleanup
)
# IndexMap internal bounds_check panic + ud2 (unreachable for valid RawTables).
OOB_PANIC_RANGE = (0x865, 0x877)  # 4 insns: lea loc; mov len; call panic_bounds_check; ud2
# Provably dead compiler artifacts (5 insns):
#   0x579/0x57c, 0x5a2/0x5a5: dead fallthrough after re-adding operands that already carried
#   0x1744: dead jmp after cmp %ecx,%r13d; je when master user new_end == old_end
DEAD_ARTIFACT_RELOFFS = frozenset({0x579, 0x57C, 0x5A2, 0x5A5, 0x1744})

# Exact GNU-objdump-verified 1-byte surgical ELF mutants across ALL 3 triplets.
# Every single mutant MUST be killed PURELY SEMANTICALLY (fault_kills == 0)!
# (triplet_id, patch_va, old_byte, new_byte, insn_va, expected_insn_hex, description)
ELF_MUTANTS = [
    ("B", 0x54C2BE7, 0x84, 0x85, 0x54C2BE6, "0f84aa070000", "B: index gate len==1 match je -> jne"),
    ("B", 0x54C2BA7, 0x75, 0x74, 0x54C2BA7, "7543", "B: index gate multi-key hit jne -> je"),
    ("B", 0x54C2DC0, 0x74, 0x75, 0x54C2DC0, "7418", "B: weigh_spot_volume_double je -> jne"),
    ("B", 0x54C2E4A, 0x02, 0x03, 0x54C2E44, "80b89a0b000002", "B: mode-2 perp DEX cmpb $2 -> $3"),
    ("B", 0x54C2E60, 0x04, 0x00, 0x54C2E5C, "48b9010004000010a01c", "B: mode-2 perp DEX bitmask drops bit 18"),
    ("B", 0x54C2FEE, 0x94, 0x95, 0x54C2FEB, "4883c094", "B: mode-2 perp DEX high range -108 -> -107"),
    ("B", 0x54C327F, 0x72, 0x73, 0x54C327F, "72df", "B: VIP backward scan jb -> jae"),
    ("B", 0x54C4376, 0x03, 0x01, 0x54C4372, "f20fc2d003", "B: VIP lane 0 cmpunordsd -> cmpltsd"),
    ("B", 0x54C4382, 0xC8, 0xC9, 0x54C437F, "f20f5dc8", "B: VIP lane 0 minsd xmm1,xmm0 -> minsd xmm1,xmm1"),
    ("B", 0x54C3498, 0x73, 0x72, 0x54C3498, "7336", "B: MM backward scan jae -> jb"),
    ("B", 0x54C34E6, 0xD0, 0xD2, 0x54C34E3, "f20f5dd0", "B: MM lane 1 minsd xmm2,xmm0 -> minsd xmm2,xmm2"),
    ("B", 0x54C34EB, 0x03, 0x01, 0x54C34E7, "f20fc2c003", "B: MM lane 1 cmpunordsd -> cmpltsd"),
    ("B", 0x54C35CB, 0x02, 0x03, 0x54C35C9, "803802", "B: stake_link B-tree tag==2 -> tag==3"),
    ("B", 0x54C362D, 0x02, 0x03, 0x54C362B, "803802", "B: stake_link VecDeque tag==2 -> tag==3"),
    ("B", 0x54C36C5, 0x01, 0x03, 0x54C36C3, "803801", "B: stake_link B-tree tag==1 -> tag==3"),
    ("B", 0x54C378C, 0x02, 0x03, 0x54C3786, "80ba9a0b000002", "B: mode-2 fixed supply cmpb $2 -> $3"),
    ("B", 0x54C3A7F, 0x43, 0x42, 0x54C3A7D, "480f43d8", "B: stake deduction saturating_sub cmovae -> cmovb"),
    ("B", 0x54C3CB0, 0x77, 0x73, 0x54C3CB0, "7732", "B: stake discount first-row ja -> jae"),
    ("B", 0x54C3CD8, 0x76, 0x72, 0x54C3CD8, "76e6", "B: stake discount scan jbe -> jb"),
    ("B", 0x54C3E55, 0x74, 0x75, 0x54C3E55, "741c", "B: trial benefit test je -> jne"),
    ("B", 0x54C3E64, 0x7E, 0x7C, 0x54C3E64, "7e1d", "B: trial expiry signed jle -> jl"),
    ("B", 0x54C3E6A, 0x00, 0x01, 0x54C3E66, "c744242000000000", "B: trial expired tag 0 -> 1"),
    ("B", 0x54C407C, 0x84, 0x85, 0x54C407B, "0f84bffeffff", "B: sub-account empty-trial-both je -> jne"),
    ("B", 0x54C4239, 0x84, 0x85, 0x54C4238, "0f8458f1ffff", "B: master user old-trial-zero je -> jne"),
    ("A", 0x2BEB30A, 0x02, 0x03, 0x2BEB304, "80b89a0b000002", "A: mode-2 perp DEX cmpb $2 -> $3"),
    ("A", 0x2BEC324, 0x7E, 0x7C, 0x2BEC324, "7e1d", "A: trial expiry signed jle -> jl"),
    ("C", 0x54C51AC, 0x02, 0x03, 0x54C51A6, "80ba0a17000002", "C: mode-2 fixed supply cmpb $2 -> $3"),
    ("C", 0x54C56D0, 0x77, 0x73, 0x54C56D0, "7732", "C: stake discount first-row ja -> jae"),
]

# Isolated Rust surgical mutants applied to a temporary copy of rate_selection_triplets.rs.
RUST_MUTANTS = [
    ("index_gate_disabled",
     "if self.excluded_index.contains(&req.user) {",
     "if false && self.excluded_index.contains(&req.user) {"),
    ("weigh_spot_disabled",
     "if self.weigh_spot_volume_double {",
     "if false && self.weigh_spot_volume_double {"),
    ("mode2_dex_filter_disabled",
     "if exchange_mode != MODE_2_EXCHANGE_BYTE {",
     "if true || exchange_mode != MODE_2_EXCHANGE_BYTE {"),
    ("mode2_dex_high_range_off_by_one",
     "pub const MODE_2_PERP_DEX_HIGH_START: u64 = 108;",
     "pub const MODE_2_PERP_DEX_HIGH_START: u64 = 109;"),
    ("mode2_fixed_supply_disabled",
     "let effective_supply = if self.exchange_mode == MODE_2_EXCHANGE_BYTE {",
     "let effective_supply = if false && self.exchange_mode == MODE_2_EXCHANGE_BYTE {"),
    ("vip_carry_report_dropped",
     "if !self.vip_rows.is_empty() {\n                    sink.report(\n                        TripletOverflowSite::VipTotalVolume,\n                        OverflowKind::UnsignedAdd,\n                    );\n                }",
     "if false && !self.vip_rows.is_empty() {\n                    sink.report(\n                        TripletOverflowSite::VipTotalVolume,\n                        OverflowKind::UnsignedAdd,\n                    );\n                }"),
    ("vip_blend_replaces_instead_of_min",
     "*rate = native_min(*rate, tier);",
     "*rate = tier;"),
    ("mm_blend_skipped",
     "if let Some(idx) = mm_index(&self.mm_rows, total_l0, req.exchange_lane0) {",
     "if false && mm_index(&self.mm_rows, total_l0, req.exchange_lane0).is_some() { let idx = 0usize;"),
    ("stake_link_excluded_ignored",
     "StakeLink::Excluded => return 0.0,",
     "StakeLink::Excluded => user,"),
    ("stake_link_linked_uses_self",
     "StakeLink::Linked(linked) => linked,",
     "StakeLink::Linked(_) => user,"),
    ("stake_deduction_ignores_free",
     "required.saturating_sub(free)",
     "required"),
    ("stake_discount_applies_to_negative",
     "if 0.0 < *rate {",
     "if *rate != 0.0 {"),
    ("trial_overlay_uses_window_today",
     "let daily = overlay_daily_trial(selected, &user_old, &self.stake_rows, req.trial_today);",
     "let daily = overlay_daily_trial(selected, &user_old, &self.stake_rows, self.window_today);"),
    ("sub_account_emits_after_master",
     "if sub_account_differs(&daily.state, &sub_old) {",
     "if false && sub_account_differs(&daily.state, &sub_old) {"),
    ("master_diff_ignores_old_trial",
     "(_, old_trial) => old_trial.is_some(),",
     "(_, _) => false,"),
    ("packed_date_leap_flag_inverted",
     "let common_bit = if is_leap_year(year) { 0 } else { 0x8 };",
     "let common_bit = if is_leap_year(year) { 0x8 } else { 0 };"),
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


def f64_bits(val):
    return struct.unpack("<Q", struct.pack("<d", float(val)))[0]


def bits_to_hex(b):
    return "0x%016x" % (b & U64_MAX)


# ---------------------------------------------------------------- local SSE extension for x86_115

LOCAL_FORMS = {
    b"\xf2\x0f\xc2": "cmpsd",
    b"\x0f\xc6": "shufps",
    b"\x0f\x50": "movmskps",
    b"\x66\x0f\x5d": "minpd",
}
CMP_PREDICATES = (0, 1, 3, 4)
SHARED_DECODE = x.decode


def decode_local(read, va):
    raw = bytes(read(va, 8))
    for prefix, op in LOCAL_FORMS.items():
        if raw.startswith(prefix):
            modrm = raw[len(prefix)]
            if modrm >> 6 != 3:
                raise x.EvidenceError("local form needs register operands at %#x" % va)
            size = len(prefix) + 1 + (op in ("cmpsd", "shufps"))
            dst = ("r", (modrm >> 3) & 7) if op == "movmskps" else ("x", (modrm >> 3) & 7)
            imm = raw[size - 1] if size > len(prefix) + 1 else None
            row = x.Insn(va, size, op, dst, ("x", modrm & 7), 16, target=imm)
            if op == "cmpsd" and row.target not in CMP_PREDICATES:
                raise x.EvidenceError("unmodeled scalar predicate at %#x" % va)
            return row
    row = SHARED_DECODE(read, va)
    if row.op == "cmppd" and row.target not in (2, 5) and row.target not in CMP_PREDICATES:
        raise x.EvidenceError("unmodeled packed predicate at %#x" % va)
    return row


def sse_predicate(code, one, two):
    unordered = math.isnan(one) or math.isnan(two)
    if code == 0:
        return not unordered and one == two
    if code == 1:
        return not unordered and one < two
    if code == 3:
        return unordered
    if code == 4:
        return unordered or one != two
    raise x.EvidenceError("unsupported predicate %d" % code)


class TripletMachine(x.Machine):
    def step_vector(self, row, op):
        if op == "cmpsd":
            left, right = x.to_float(self.low(row.a)), x.to_float(self.low(row.b))
            self.set_low(row.a[1], x.MASK[8] if sse_predicate(row.target, left, right) else 0)
        elif op == "cmppd" and row.target in CMP_PREDICATES:
            left, right, value = self.xmm[row.a[1]], self.vector(row.b), 0
            for shift in (0, 64):
                one = x.to_float((left >> shift) & x.MASK[8])
                two = x.to_float((right >> shift) & x.MASK[8])
                if sse_predicate(row.target, one, two):
                    value |= x.MASK[8] << shift
            self.xmm[row.a[1]] = value
        elif op == "shufps":
            left, right = self.xmm[row.a[1]], self.xmm[row.b[1]]
            picks = (
                (left >> (32 * (row.target & 3))) & x.MASK[4],
                (left >> (32 * ((row.target >> 2) & 3))) & x.MASK[4],
                (right >> (32 * ((row.target >> 4) & 3))) & x.MASK[4],
                (right >> (32 * ((row.target >> 6) & 3))) & x.MASK[4],
            )
            self.xmm[row.a[1]] = sum(v << (32 * i) for i, v in enumerate(picks))
        elif op == "movmskps":
            value = self.xmm[row.b[1]]
            self.put(row.a, 4, sum(((value >> (32 * i + 31)) & 1) << i for i in range(4)))
        elif op == "minpd":
            left, right, value = self.xmm[row.a[1]], self.xmm[row.b[1]], 0
            for shift in (0, 64):
                one = (left >> shift) & x.MASK[8]
                two = (right >> shift) & x.MASK[8]
                # x86 minpd(dst=one, src=two): dst if dst < src else src
                chosen = one if x.to_float(one) < x.to_float(two) else two
                value |= chosen << shift
            self.xmm[row.a[1]] = value
        else:
            super().step_vector(row, op)


def decode_range_local(image, start, end):
    old = x.decode
    x.decode = decode_local
    try:
        return x.decode_range(image, start, end)
    finally:
        x.decode = old


# ---------------------------------------------------------------- heap fixture builders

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


def build_rawtable(mem, alloc, hashes_and_indices):
    """Build a 16-bucket hashbrown::RawTable<usize>."""
    n_buckets = 16
    mask = n_buckets - 1
    require(len(hashes_and_indices) < n_buckets, "RawTable fixture supports < 16 entries")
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


def put_indexmap_header(mem, alloc, at, entries_ptr, count, hashes_and_indices, k0, k1):
    mem.put_bytes(at, bytes(0x48))
    mem.write(at + 0x00, 8, count)
    mem.write(at + 0x08, 8, entries_ptr if count > 0 else 8)
    mem.write(at + 0x10, 8, count)
    mem.write(at + 0x30, 8, count)
    mem.write(at + 0x38, 8, k0)
    mem.write(at + 0x40, 8, k1)
    if count > 1:
        ctrl_ptr, mask = build_rawtable(mem, alloc, hashes_and_indices)
        mem.write(at + 0x18, 8, ctrl_ptr)
        mem.write(at + 0x20, 8, mask)


def put_daily_volumes(mem, alloc, at, rows_dict, layout):
    """Write 32-byte DailyVolumes<PackedDate, (u64, u64)> as wrapped VecDeque or BTreeMap."""
    items = sorted((int(k), (int(v[0]), int(v[1]))) for k, v in rows_dict.items())
    # Sort by signed i32 key (native B-tree/bsearch uses signed i32 compare).
    items.sort(key=lambda kv: struct.unpack("<i", struct.pack("<I", kv[0] & 0xFFFFFFFF))[0])
    n = len(items)
    if layout == "deque":
        if n == 0:
            mem.put_bytes(at, struct.pack("<4Q", 0, 8, 0, 0))
            return
        cap = max(4, 1 << (n + 1).bit_length())
        buf = alloc.alloc(24 * cap, 8)
        mem.put_bytes(buf, b"\x5a" * (24 * cap))
        head = (cap - max(1, n // 2)) % cap
        for i, (day, (l0, l1)) in enumerate(items):
            slot = (head + i) % cap
            mem.put_bytes(buf + 24 * slot, struct.pack("<IIQQ", day & 0xFFFFFFFF, 0, l0, l1))
        mem.put_bytes(at, struct.pack("<4Q", cap, buf, head, n))
        return

    require(layout == "tree", "unknown daily_volumes layout: %r" % (layout,))
    if n == 0:
        mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, 0, 0, 0))
        return

    def write_leaf(chunk, parent=0, parent_idx=0):
        require(0 < len(chunk) <= 11, "window leaf size %d" % len(chunk))
        node = alloc.alloc(0xF0, 8)
        mem.put_bytes(node, bytes(0xF0))
        for i, (day, (l0, l1)) in enumerate(chunk):
            mem.put_bytes(node + 16 * i, struct.pack("<QQ", l0, l1))
            mem.write(node + 0xB8 + 4 * i, 4, day & 0xFFFFFFFF)
        mem.write(node + 0xB0, 8, parent)
        mem.write(node + 0xE4, 2, parent_idx)
        mem.write(node + 0xE6, 2, len(chunk))
        return node

    if n <= 11:
        root = write_leaf(items)
        height = 0
    else:
        require(n <= 40, "height-1 window fixture supports <= 40 rows")
        root = alloc.alloc(0x150, 8)
        mem.put_bytes(root, bytes(0x150))
        chunks, seps = [], []
        idx = 0
        while idx < n:
            if n - idx <= 11:
                chunks.append(items[idx:])
                break
            chunks.append(items[idx:idx + 5])
            seps.append(items[idx + 5])
            idx += 6
        for i, (day, (l0, l1)) in enumerate(seps):
            mem.put_bytes(root + 16 * i, struct.pack("<QQ", l0, l1))
            mem.write(root + 0xB8 + 4 * i, 4, day & 0xFFFFFFFF)
        mem.write(root + 0xE6, 2, len(seps))
        for i, ch in enumerate(chunks):
            child = write_leaf(ch, parent=root, parent_idx=i)
            mem.write(root + 0xE8 + 8 * i, 8, child)
        height = 1
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, root, height, n))


def put_stake_link_map(mem, alloc, at, links_dict, layout):
    """Write 32-byte hybrid map at +0x40a0 / +0x4c10 (StakeLink: 21-byte tagged enum)."""
    items = sorted((bytes.fromhex(k), v) for k, v in links_dict.items())
    n = len(items)

    def encode_val(v):
        tag = v["tag"]
        if tag == 1:
            return bytes([1]) + bytes.fromhex(v["address"])
        if tag == 2:
            return bytes([2]) + bytes(20)
        return bytes([0]) + bytes(20)

    if layout == "deque":
        if n == 0:
            mem.put_bytes(at, struct.pack("<4Q", 0, 8, 0, 0))
            return
        cap = max(4, 1 << (n + 1).bit_length())
        buf = alloc.alloc(41 * cap, 8)
        mem.put_bytes(buf, b"\x5a" * (41 * cap))
        head = (cap - max(1, n // 2)) % cap
        for i, (key, val) in enumerate(items):
            slot = (head + i) % cap
            mem.put_bytes(buf + 41 * slot, key + encode_val(val))
        mem.put_bytes(at, struct.pack("<4Q", cap, buf, head, n))
        return

    require(layout == "tree", "unknown stake_link layout: %r" % (layout,))
    if n == 0:
        mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, 0, 0, 0))
        return

    def write_leaf(chunk):
        require(0 < len(chunk) <= 11, "stake_link leaf size %d" % len(chunk))
        node = alloc.alloc(0x1D0, 8)
        mem.put_bytes(node, bytes(0x1D0))
        for i, (key, val) in enumerate(chunk):
            mem.put_bytes(node + 0x08 + 20 * i, key)
            mem.put_bytes(node + 0xE8 + 21 * i, encode_val(val))
        mem.write(node + 0xE6, 2, len(chunk))
        return node

    if n <= 11:
        root = write_leaf(items)
        height = 0
    else:
        root = alloc.alloc(0x238, 8)
        mem.put_bytes(root, bytes(0x238))
        mid = n // 2
        left_c = write_leaf(items[:mid])
        right_c = write_leaf(items[mid + 1:])
        sep_k, sep_v = items[mid]
        mem.put_bytes(root + 0x08, sep_k)
        mem.put_bytes(root + 0xE8, encode_val(sep_v))
        mem.write(root + 0xE6, 2, 1)
        mem.write(root + 0x1D0, 8, left_c)
        mem.write(root + 0x1D8, 8, right_c)
        height = 1
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, root, height, n))


def put_free_stake_map(mem, alloc, at, free_dict, layout, force_height1=False):
    """Write 32-byte hybrid map at +0xfb0 / +0x1b20 (UserAddress -> (u64, ..24B))."""
    items = sorted((bytes.fromhex(k), int(v)) for k, v in free_dict.items())
    n = len(items)
    if layout == "deque":
        if n == 0:
            mem.put_bytes(at, struct.pack("<4Q", 0, 8, 0, 0))
            return
        cap = max(4, 1 << (n + 1).bit_length())
        buf = alloc.alloc(48 * cap, 8)
        mem.put_bytes(buf, b"\x5a" * (48 * cap))
        head = (cap - max(1, n // 2)) % cap
        for i, (key, val) in enumerate(items):
            slot = (head + i) % cap
            row = buf + 48 * slot
            mem.put_bytes(row, key + bytes(4))
            mem.write(row + 0x18, 8, val)
            mem.write(row + 0x20, 8, 0)
            mem.write(row + 0x28, 8, 0)
        mem.put_bytes(at, struct.pack("<4Q", cap, buf, head, n))
        return

    require(layout == "tree", "unknown free_stake layout: %r" % (layout,))
    if n == 0:
        mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, 0, 0, 0))
        return

    def write_leaf(chunk):
        require(0 < len(chunk) <= 11, "free_stake leaf size %d" % len(chunk))
        node = alloc.alloc(0x1F0, 8)
        mem.put_bytes(node, bytes(0x1F0))
        for i, (key, val) in enumerate(chunk):
            mem.write(node + 0x08 + 24 * i, 8, val)
            mem.put_bytes(node + 0x110 + 20 * i, key)
        mem.write(node + 0x1EE, 2, len(chunk))
        return node

    if n <= 11 and not (force_height1 and n >= 3):
        root = write_leaf(items)
        height = 0
    else:
        root = alloc.alloc(0x258, 8)
        mem.put_bytes(root, bytes(0x258))
        mid = n // 2
        left_c = write_leaf(items[:mid])
        right_c = write_leaf(items[mid + 1:])
        sep_k, sep_v = items[mid]
        mem.write(root + 0x08, 8, sep_v)
        mem.put_bytes(root + 0x110, sep_k)
        mem.write(root + 0x1EE, 2, 1)
        mem.write(root + 0x1F0, 8, left_c)
        mem.write(root + 0x1F8, 8, right_c)
        height = 1
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, root, height, n))


def put_delegated_map(mem, alloc, at, del_dict, layout):
    """Write 32-byte hybrid map at +0xe78 / +0x19e8 (read natively by 0x4221a90 + 0x434f410)."""
    items = sorted((bytes.fromhex(k), int(v)) for k, v in del_dict.items())
    n = len(items)

    def make_inner_deque(amount):
        if amount == 0:
            return struct.pack("<4Q", 0, 8, 0, 0)
        cap = 4
        buf = alloc.alloc(48 * cap, 8)
        mem.put_bytes(buf, bytes(48 * cap))
        # One validator row at slot 0 with amount at +0x18.
        mem.write(buf + 0x18, 8, amount)
        return struct.pack("<4Q", cap, buf, 0, 1)

    if layout == "deque":
        if n == 0:
            mem.put_bytes(at, struct.pack("<4Q", 0, 8, 0, 0))
            return
        cap = max(4, 1 << (n + 1).bit_length())
        buf = alloc.alloc(56 * cap, 8)
        mem.put_bytes(buf, b"\x5a" * (56 * cap))
        head = (cap - max(1, n // 2)) % cap
        for i, (key, val) in enumerate(items):
            slot = (head + i) % cap
            row = buf + 56 * slot
            mem.put_bytes(row, key + bytes(4) + make_inner_deque(val))
        mem.put_bytes(at, struct.pack("<4Q", cap, buf, head, n))
        return

    require(layout == "tree", "unknown delegated layout: %r" % (layout,))
    if n == 0:
        mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, 0, 0, 0))
        return
    require(n <= 11, "delegated leaf supports <= 11")
    node = alloc.alloc(0x250, 8)
    mem.put_bytes(node, bytes(0x250))
    for i, (key, val) in enumerate(items):
        mem.put_bytes(node + 32 * i, make_inner_deque(val))
        mem.put_bytes(node + 0x168 + 20 * i, key)
    mem.write(node + 0x246, 2, n)
    mem.put_bytes(at, struct.pack("<4Q", I64_MIN_U64, node, 0, n))


# ---------------------------------------------------------------- native emulation runner

def emulate_case_on_triplet(image, case, triplet_id, patches=None, out_fill=0xA5):
    spec = TRIPLETS[triplet_id]
    shift = spec["shift"]
    old_decode = x.decode
    x.decode = decode_local
    try:
        m = TripletMachine(image, patches)
        m.real = frozenset(EXACT_FDES)
        mem = m.memory
        mem.reset()

        # Wire GOT slots: real targets for domain functions, markers for runtime hooks.
        mem.statics.update({
            SLOT_READER: FN_READER,
            SLOT_DATE_SUB: FN_DATE_SUB,
            SLOT_DELEGATED: FN_DELEGATED,
            SLOT_GROW_VEC: FN_GROW_VEC,
            SLOT_REPORT: MARK_REPORT,
            SLOT_ONCE: MARK_ONCE,
            SLOT_MEMCMP: MARK_MEMCMP,
            SLOT_ALLOC: MARK_ALLOC,
            SLOT_REALLOC: MARK_REALLOC,
            SLOT_DEALLOC: MARK_DEALLOC,
            SLOT_ALLOC_ERR: MARK_ALLOC_ERR,
            SLOT_BOUNDS: MARK_BOUNDS,
            SLOT_PANIC_DATE: MARK_PANIC_DATE,
            SLOT_PANIC_CLEANUP: MARK_PANIC_CLEANUP,
        })

        # Initialize Once globals & static empty default rows in mem.statics.
        once_uninit = case.get("once_uninit", False)
        mem.statics[ONCE_SPOT] = 1 if once_uninit else 0
        mem.statics[ONCE_PERP] = 1 if once_uninit else 0
        for i, val in enumerate((0, 8, 0, 0)):
            mem.statics[DEFAULT_SPOT_ROW + 0x20 + 8 * i] = val
            mem.statics[DEFAULT_PERP_ROW + 0x28 + 8 * i] = val

        alloc = BumpAllocator(x.HEAP_BASE + 0x100, x.HEAP_BASE + 0x1E0000)
        dyn_alloc = BumpAllocator(x.HEAP_BASE + 0x200000, x.HEAP_BASE + x.HEAP_SIZE)
        live_allocs = {}
        reports = []
        once_calls = []

        ctx = case["context"]
        req = case["request"]
        layouts = case.get("layouts", {})
        vol_layout = layouts.get("volume", "deque")
        link_layout = layouts.get("stake_link", "tree")
        free_layout = layouts.get("free_stake", "tree")
        del_layout = layouts.get("delegated", "deque")
        free_h1 = layouts.get("free_height1", False)

        # Allocate Exchange struct (0x5000 bytes, covers C's max offset +0x4c28).
        exch = alloc.alloc(0x5000, 16)
        mem.put_bytes(exch, bytes(0x5000))

        # Unshifted fields (+0x60 today, +0x3f0 spot_vol_map).
        mem.write(exch + 0x60, 4, ctx["window_today"] & 0xFFFFFFFF)

        # Spot volume IndexMap at exch + 0x3f0 (0x70-byte entries, key at +0x58, DailyVolumes at +0x20).
        spot_items = sorted(ctx["spot_volumes"].items())
        k0_sv, k1_sv = 0x1010202030304040, 0x5050606070708080
        if spot_items:
            sv_ent = alloc.alloc(0x70 * len(spot_items), 16)
            mem.put_bytes(sv_ent, bytes(0x70 * len(spot_items)))
            sv_hi = []
            for idx, (addr_hex, days_map) in enumerate(spot_items):
                addr = bytes.fromhex(addr_hex)
                row = sv_ent + 0x70 * idx
                put_daily_volumes(mem, alloc, row + 0x20, days_map, vol_layout)
                mem.put_bytes(row + 0x58, addr)
                sv_hi.append((run_native_hash_addr(image, k0_sv, k1_sv, addr), idx))
            put_indexmap_header(mem, alloc, exch + 0x3F0, sv_ent, len(spot_items), sv_hi, k0_sv, k1_sv)
        else:
            put_indexmap_header(mem, alloc, exch + 0x3F0, 8, 0, [], k0_sv, k1_sv)

        # Shifted fields (>= +0x7c8 shifted by `shift` = 0 for A/B, 0xb70 for C).
        # Perp DEX array at +0x7c8 / +0x7d0 (stride 0x510).
        dexes = ctx["perp_dexes"]
        if dexes:
            dex_buf = alloc.alloc(0x510 * len(dexes), 16)
            mem.put_bytes(dex_buf, bytes(0x510 * len(dexes)))
            for di, dex in enumerate(dexes):
                base = dex_buf + 0x510 * di
                mem.write(base + 0x50, 8, dex["dex_word"])
                d_users = sorted(dex["users"].items())
                dk0, dk1 = 0x2211334455667788 ^ di, 0x99AABBCCDDEEFF11 ^ di
                if d_users:
                    du_ent = alloc.alloc(0x98 * len(d_users), 16)
                    mem.put_bytes(du_ent, bytes(0x98 * len(d_users)))
                    du_hi = []
                    for idx, (addr_hex, days_map) in enumerate(d_users):
                        addr = bytes.fromhex(addr_hex)
                        row = du_ent + 0x98 * idx
                        put_daily_volumes(mem, alloc, row + 0x28, days_map, vol_layout)
                        mem.put_bytes(row + 0x80, addr)
                        du_hi.append((run_native_hash_addr(image, dk0, dk1, addr), idx))
                    put_indexmap_header(mem, alloc, base + 0x60, du_ent, len(d_users), du_hi, dk0, dk1)
                else:
                    put_indexmap_header(mem, alloc, base + 0x60, 8, 0, [], dk0, dk1)
            mem.write(exch + shift + 0x7C8, 8, dex_buf)
            mem.write(exch + shift + 0x7D0, 8, len(dexes))
        else:
            mem.write(exch + shift + 0x7C8, 8, 8)
            mem.write(exch + shift + 0x7D0, 8, 0)

        # FeeTracker at exch + shift + 0x7d8.
        tracker = exch + shift + 0x7D8
        # VIP rows (+0x08/+0x10 of tracker -> +0x7e0/+0x7e8 of exch), stride 48.
        vip_rows = ctx["vip_rows"]
        if vip_rows:
            vp = alloc.alloc(48 * len(vip_rows), 8)
            for i, row in enumerate(vip_rows):
                rates_u = [int(h, 16) for h in row["rates"]]
                tail_u = int(row["staking_keep_frac_for_referrer"], 16)
                mem.put_bytes(vp + 48 * i, struct.pack("<6Q", *rates_u, row["ntl_cutoff"], tail_u))
            mem.write(tracker + 0x08, 8, vp)
            mem.write(tracker + 0x10, 8, len(vip_rows))
        # MM rows (+0x20/+0x28 of tracker), stride 16.
        mm_rows = ctx["mm_rows"]
        if mm_rows:
            mp = alloc.alloc(16 * len(mm_rows), 8)
            for i, row in enumerate(mm_rows):
                mem.put_bytes(mp + 16 * i, struct.pack("<2Q", int(row["maker_fraction_cutoff"], 16), int(row["add"], 16)))
            mem.write(tracker + 0x20, 8, mp)
            mem.write(tracker + 0x28, 8, len(mm_rows))
        # Stake rows (+0x38/+0x40 of tracker), stride 16.
        stake_rows = ctx["stake_rows"]
        if stake_rows:
            sp = alloc.alloc(16 * len(stake_rows), 8)
            for i, row in enumerate(stake_rows):
                mem.put_bytes(sp + 16 * i, struct.pack("<2Q", int(row["bps_of_max_supply_staked"], 16), int(row["discount"], 16)))
            mem.write(tracker + 0x38, 8, sp)
            mem.write(tracker + 0x40, 8, len(stake_rows))
        # Base rates (+0x68..+0x88 of tracker -> +0x840..+0x860 of exch).
        for k, h in enumerate(ctx["base_rates"]):
            mem.write(tracker + 0x68 + 8 * k, 8, int(h, 16))
        # weigh_spot_volume_double (+0xac of tracker -> +0x884 of exch).
        mem.write(tracker + 0xAC, 1, 1 if ctx["weigh_spot_volume_double"] else 0)

        # Tracker user IndexMap at tracker + 0xb0 (0x100-byte entries, key at +0xe8).
        fee_states = sorted(ctx["fee_states"].items())
        fk0, fk1 = 0x33445566778899AA, 0xBBCCDDEEFF001122
        if fee_states:
            fs_ent = alloc.alloc(0x100 * len(fee_states), 16)
            mem.put_bytes(fs_ent, bytes(0x100 * len(fee_states)))
            fs_hi = []
            for idx, (addr_hex, st) in enumerate(fee_states):
                addr = bytes.fromhex(addr_hex)
                row = fs_ent + 0x100 * idx
                if st is not None:
                    mem.write(row + 0x00, 1, 1)
                    for k, h in enumerate(st["rates"]):
                        mem.write(row + 0x08 + 8 * k, 8, int(h, 16))
                    mem.write(row + 0x28, 8, int(st["level"], 16))
                    if st["trial"] is not None:
                        t_end, t_words = st["trial"]["end"], st["trial"]["words"]
                        for k, h in enumerate(t_words):
                            mem.write(row + 0x30 + 8 * k, 8, int(h, 16))
                        mem.write(row + 0x70, 4, t_end & 0xFFFFFFFF)
                    mem.write(row + 0x78, 8, int(st["factor"], 16))
                mem.put_bytes(row + 0xE8, addr)
                fs_hi.append((run_native_hash_addr(image, fk0, fk1, addr), idx))
            put_indexmap_header(mem, alloc, tracker + 0xB0, fs_ent, len(fee_states), fs_hi, fk0, fk1)
        else:
            put_indexmap_header(mem, alloc, tracker + 0xB0, 8, 0, [], fk0, fk1)

        # Exchange mode byte (+0xb9a / +0x170a).
        mem.write(exch + shift + 0xB9A, 1, ctx["exchange_mode"] & 0xFF)

        # Delegated stake map (+0xe78 / +0x19e8).
        put_delegated_map(mem, alloc, exch + shift + 0xE78, ctx["delegated_stakes"], del_layout)

        # Free stake map (+0xfb0 / +0x1b20).
        put_free_stake_map(mem, alloc, exch + shift + 0xFB0, ctx["free_stakes"], free_layout, force_height1=free_h1)

        # Sub-accounts IndexMap at +0x3c58 / +0x47c8 (0x38-byte entries, key at +0x20, Vec<SubRow> at +0x00).
        sub_items = sorted(ctx["sub_accounts"].items())
        sk0, sk1 = 0x445566778899AABB, 0xCCDDEEFF00112233
        if sub_items:
            sa_ent = alloc.alloc(0x38 * len(sub_items), 8)
            mem.put_bytes(sa_ent, bytes(0x38 * len(sub_items)))
            sa_hi = []
            for idx, (master_hex, sub_list) in enumerate(sub_items):
                master = bytes.fromhex(master_hex)
                row = sa_ent + 0x38 * idx
                if sub_list:
                    rows_ptr = alloc.alloc(0x40 * len(sub_list), 8)
                    mem.put_bytes(rows_ptr, bytes(0x40 * len(sub_list)))
                    for si, sub_hex in enumerate(sub_list):
                        mem.put_bytes(rows_ptr + 0x40 * si + 0x18, bytes.fromhex(sub_hex))
                    mem.put_bytes(row, struct.pack("<3Q", len(sub_list), rows_ptr, len(sub_list)))
                else:
                    mem.put_bytes(row, struct.pack("<3Q", 0, 8, 0))
                mem.put_bytes(row + 0x20, master)
                sa_hi.append((run_native_hash_addr(image, sk0, sk1, master), idx))
            put_indexmap_header(mem, alloc, exch + shift + 0x3C58, sa_ent, len(sub_items), sa_hi, sk0, sk1)
        else:
            put_indexmap_header(mem, alloc, exch + shift + 0x3C58, 8, 0, [], sk0, sk1)

        # Excluded index gate at +0x3ca0 / +0x4810 (48-byte entries: hash +0x00, key +0x08, val +0x1c).
        excl_keys = [bytes.fromhex(h) for h in ctx["excluded_index"]]
        ek0, ek1 = 0x0123456789ABCDEF, 0x0FEDCBA987654321
        if excl_keys:
            ex_ent = alloc.alloc(48 * len(excl_keys), 8)
            ex_hi = []
            for idx, key in enumerate(excl_keys):
                hv = run_native_hash_addr(image, ek0, ek1, key)
                mem.put_bytes(ex_ent + 48 * idx, struct.pack("<Q", hv) + key + b"\x99" * 20)
                ex_hi.append((hv, idx))
            put_indexmap_header(mem, alloc, exch + shift + 0x3CA0, ex_ent, len(excl_keys), ex_hi, ek0, ek1)
        else:
            put_indexmap_header(mem, alloc, exch + shift + 0x3CA0, 8, 0, [], ek0, ek1)

        # Stake-link map at +0x40a0 / +0x4c10.
        put_stake_link_map(mem, alloc, exch + shift + 0x40A0, ctx["stake_links"], link_layout)

        # Request buffers.
        user_ptr = alloc.alloc(0x20, 8)
        mem.put_bytes(user_ptr, bytes.fromhex(req["user"]))
        out_ptr = alloc.alloc(0x20, 8)
        mem.put_bytes(out_ptr, bytes([out_fill]) * 0x20)

        # Runtime hooks.
        def on_memcmp(mach):
            p1, p2, n = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
            b1 = mach.memory.bytes_at(p1, n)
            b2 = mach.memory.bytes_at(p2, n)
            if b1 < b2:
                mach.regs[x.RAX] = 0xFFFFFFFFFFFFFFFF
            elif b1 > b2:
                mach.regs[x.RAX] = 1
            else:
                mach.regs[x.RAX] = 0

        def on_alloc(mach):
            size = mach.regs[x.RDI]
            require(0 < size < 0x100000, "alloc size %#x" % size)
            ptr = dyn_alloc.alloc(size, 16)
            mach.memory.put_bytes(ptr, bytes([0xA5]) * size)
            live_allocs[ptr] = size
            mach.regs[x.RAX] = ptr

        def on_realloc(mach):
            old_ptr, new_size = mach.regs[x.RDI], mach.regs[x.RSI]
            old_size = live_allocs.pop(old_ptr, None)
            require(old_size is not None and 0 < new_size < 0x100000, "realloc %#x -> %#x" % (old_ptr, new_size))
            data = mach.memory.bytes_at(old_ptr, min(old_size, new_size))
            new_ptr = dyn_alloc.alloc(new_size, 16)
            mach.memory.put_bytes(new_ptr, bytes([0xA5]) * new_size)
            mach.memory.put_bytes(new_ptr, data)
            mach.memory.put_bytes(old_ptr, bytes([0x5A]) * old_size)
            live_allocs[new_ptr] = new_size
            mach.regs[x.RAX] = new_ptr

        def on_dealloc(mach):
            ptr, size = mach.regs[x.RDI], mach.regs[x.RSI]
            known = live_allocs.pop(ptr, None)
            require(known is not None and size <= known, "dealloc %#x size %#x (known %r)" % (ptr, size, known))
            mach.memory.put_bytes(ptr, bytes([0x5A]) * size)

        def on_report(mach):
            kind, loc_va = mach.regs[x.RDI], mach.regs[x.RSI]
            require(kind == 0 and loc_va in LOC_SITE_NAMES, "unexpected overflow report (%d, %#x)" % (kind, loc_va))
            reports.append(LOC_SITE_NAMES[loc_va])

        def on_once(mach):
            once_ptr = mach.regs[x.RDI]
            require(once_ptr in (ONCE_SPOT, ONCE_PERP), "unexpected Once ptr %#x" % once_ptr)
            once_calls.append(once_ptr)
            mach.memory.statics[once_ptr] = 0

        def on_collector(mach):
            out_vec, closure = mach.regs[x.RDI], mach.regs[x.RSI]
            flag0_ptr = mach.memory.read(closure + 0x00, 8)
            exch_arg = mach.memory.read(closure + 0x08, 8)
            owner_ptr = mach.memory.read(closure + 0x10, 8)
            flag1_ptr = mach.memory.read(closure + 0x18, 8)
            status_ptr = mach.memory.read(closure + 0x30, 8)
            require(mach.memory.read(flag0_ptr, 1) == 4 and mach.memory.read(flag1_ptr, 1) == 1, "collector flags")
            require(exch_arg == exch, "collector exchange ptr mismatch")
            require(mach.memory.read(status_ptr, 2) == 0x1A2, "collector initial status != 0x1a2")
            owner_hex = mach.memory.bytes_at(owner_ptr, 20).hex()
            entry = ctx["stake_requirements"].get(owner_hex, {"ok": []})
            if "err" in entry:
                # Set non-0x1a2 error status; optionally allocate partial Vec to exercise dealloc on error path.
                err_tag = entry["err"]
                mach.memory.write(status_ptr, 2, err_tag)
                partial_cap = entry.get("partial_cap", 0)
                if partial_cap > 0:
                    pbuf = dyn_alloc.alloc(8 * partial_cap, 8)
                    live_allocs[pbuf] = 8 * partial_cap
                    mach.memory.put_bytes(out_vec, struct.pack("<3Q", partial_cap, pbuf, 0))
                else:
                    mach.memory.put_bytes(out_vec, struct.pack("<3Q", 0, 8, 0))
                return
            amounts = entry["ok"]
            cap = entry.get("cap", len(amounts))
            require(cap >= len(amounts), "collector cap < len")
            if cap > 0:
                pbuf = dyn_alloc.alloc(8 * cap, 8)
                live_allocs[pbuf] = 8 * cap
                for i, val in enumerate(amounts):
                    mach.memory.write(pbuf + 8 * i, 8, val)
                mach.memory.put_bytes(out_vec, struct.pack("<3Q", cap, pbuf, len(amounts)))
            else:
                mach.memory.put_bytes(out_vec, struct.pack("<3Q", 0, 8, 0))

        def on_panic_date(mach):
            raise Diverge("date_overflow", {"loc": hex(mach.regs[x.RDX])})

        def on_bounds(mach):
            raise Diverge("bounds_check", {"idx": mach.regs[x.RDI], "len": mach.regs[x.RSI]})

        def on_alloc_err(mach):
            raise Diverge("alloc_error", {"align": mach.regs[x.RDI], "size": mach.regs[x.RSI]})

        def on_panic_cleanup(mach):
            raise Diverge("panic_in_cleanup", {})

        m.calls[spec["collector"]] = on_collector
        m.slots.update({
            MARK_REPORT: on_report,
            MARK_ONCE: on_once,
            MARK_MEMCMP: on_memcmp,
            MARK_ALLOC: on_alloc,
            MARK_REALLOC: on_realloc,
            MARK_DEALLOC: on_dealloc,
            MARK_ALLOC_ERR: on_alloc_err,
            MARK_BOUNDS: on_bounds,
            MARK_PANIC_DATE: on_panic_date,
            MARK_PANIC_CLEANUP: on_panic_cleanup,
        })

        supply = req["supply"]
        supply_tag = 1 if supply is not None else 0
        supply_val = supply if supply is not None else 0
        args = {
            x.RDI: out_ptr,
            x.RSI: exch,
            x.RDX: user_ptr,
            x.RCX: req["trial_today"] & 0xFFFFFFFF,
            x.R8: req["exchange_lane0"],
            x.R9: supply_tag,
        }
        try:
            ret = m.run(spec["entry"], args, stack=(supply_val,))
            require(ret == out_ptr, "triplet did not return out_ptr")
            cap, ptr, length = (mem.read(out_ptr + 8 * i, 8) for i in range(3))
            if length == 0:
                require((cap, ptr) == (0, 8) or (cap > 0 and ptr in live_allocs), "empty vec shape")
            else:
                require(length <= cap and live_allocs.get(ptr) == 0x98 * cap, "result vec allocation mismatch")
            # Verify no leaked temporary allocations (only the returned Vec buffer stays live).
            expected_live = {ptr} if cap > 0 else set()
            require(set(live_allocs) == expected_live, "leaked allocations: %r vs %r" % (set(live_allocs), expected_live))
            records = []
            for i in range(length):
                at = ptr + 0x98 * i
                tag = mem.read(at + 0x00, 1)
                day = mem.read(at + 0x04, 4)
                rates = [bits_to_hex(mem.read(at + 0x08 + 8 * k, 8)) for k in range(4)]
                level = bits_to_hex(mem.read(at + 0x28, 8))
                trial_end = mem.read(at + 0x70, 4)
                if trial_end != 0:
                    trial = {
                        "end": trial_end,
                        "words": [bits_to_hex(mem.read(at + 0x30 + 8 * k, 8)) for k in range(8)],
                    }
                else:
                    trial = None
                factor = bits_to_hex(mem.read(at + 0x78, 8))
                addr = mem.bytes_at(at + 0x80, 20).hex()
                records.append({
                    "tag": tag,
                    "day": day,
                    "rates": rates,
                    "level": level,
                    "trial": trial,
                    "factor": factor,
                    "user": addr,
                })
            outcome = {"status": "ok", "records": records, "reports": reports}
        except Diverge as d:
            outcome = {"status": "diverge", "diverge_kind": d.kind, "reports": reports}
        return outcome, frozenset(m.seen), m.steps
    finally:
        x.decode = old_decode


# ---------------------------------------------------------------- independent Python reference model

def is_leap_year(year):
    return (year % 4 == 0) and (year % 100 != 0 or year % 400 == 0)


def days_from_ce(year, ordinal):
    prev_y = year - 1
    leap_days = (prev_y // 4) - (prev_y // 100) + (prev_y // 400)
    return year * 365 + leap_days + 1 + (ordinal - 1)


def ce_from_days(days):
    z = days - 60
    era = z // 146097
    doe = z - era * 146097
    yoe = (doe - doe // 1460 + doe // 36524 - doe // 146096) // 365
    y = yoe + era * 400
    doy = doe - (365 * yoe + yoe // 4 - yoe // 100)
    mp = (5 * doy + 2) // 153
    d = doy - (153 * mp + 2) // 5 + 1
    m = mp + 3 if mp < 10 else mp - 9
    year = y + (1 if m <= 2 else 0)
    if not (-262143 <= year <= 262142):
        return None
    cum_common = (0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334)
    cum_leap = (0, 31, 60, 91, 121, 152, 182, 213, 244, 274, 305, 335)
    cum = cum_leap[m - 1] if is_leap_year(year) else cum_common[m - 1]
    return year, cum + d


def pack_date(year, ordinal):
    require(-262143 <= year <= 262142, "year out of range")
    max_ord = 366 if is_leap_year(year) else 365
    require(1 <= ordinal <= max_ord, "ordinal out of range")
    prev_dec31 = days_from_ce(year, 1) - 1
    wd = (prev_dec31 + 5) % 7
    flags = (0 if is_leap_year(year) else 8) | wd
    return (((year & 0x7FFFF) << 13) | (ordinal << 4) | flags) & 0xFFFFFFFF


def packed_date_sub(raw, days):
    if days < 0:
        return None
    if days > 0x80000000:
        return None
    signed = struct.unpack("<i", struct.pack("<I", raw & 0xFFFFFFFF))[0]
    year = signed >> 13
    ordinal = (raw >> 4) & 0x1FF
    max_ord = 365 if (raw & 8) else 366
    new_ord = ordinal - days
    if 1 <= new_ord <= max_ord:
        return ((raw & ~0x1FF0) | (new_ord << 4)) & 0xFFFFFFFF
    res = ce_from_days(days_from_ce(year, ordinal) - days)
    if res is None:
        return None
    return pack_date(res[0], res[1])


def native_min_bits(cur_bits, cand_bits):
    cur = struct.unpack("<d", struct.pack("<Q", cur_bits))[0]
    cand = struct.unpack("<d", struct.pack("<Q", cand_bits))[0]
    if math.isnan(cur) or cand < cur:
        return cand_bits
    return cur_bits


def mm_threshold_py(cutoff_bits, exchange_lane0):
    cutoff = struct.unpack("<d", struct.pack("<Q", cutoff_bits))[0]
    prod = cutoff * float(exchange_lane0)
    if not math.isfinite(prod) or prod <= 0.0:
        return 0
    if prod >= 18446744073709551616.0:
        return U64_MAX
    return int(math.trunc(prod))


def stake_discount_bits(stake_rows, level_bits):
    level = struct.unpack("<d", struct.pack("<Q", level_bits))[0]
    disc_bits = 0
    for row in stake_rows:
        bps = f64_from_hex(row["bps_of_max_supply_staked"])
        if bps > level:
            break
        disc_bits = int(row["discount"], 16)
    return disc_bits


def model_case(case):
    ctx = case["context"]
    req = case["request"]
    reports = []
    user = req["user"]

    # 1. Index gate.
    if user in ctx["excluded_index"]:
        return {"status": "ok", "records": [], "reports": []}

    base_bits = [int(h, 16) for h in ctx["base_rates"]]
    special = {"ff" * 20, "fe" * 20}

    def get_current(addr):
        if addr in special:
            return {"rates": [0, 0, 0, 0], "level": 0, "trial": None, "factor": 0}
        st = ctx["fee_states"].get(addr)
        if st is None:
            return {"rates": list(base_bits), "level": 0, "trial": None, "factor": f64_bits(1.0)}
        trial = None
        if st["trial"] is not None:
            trial = (st["trial"]["end"], [int(h, 16) for h in st["trial"]["words"]])
        return {
            "rates": [int(h, 16) for h in st["rates"]],
            "level": int(st["level"], 16),
            "trial": trial,
            "factor": int(st["factor"], 16),
        }

    user_old = get_current(user)
    subs = ctx["sub_accounts"].get(user, [])

    def sat_add(a, b, site):
        s = a + b
        if s > U64_MAX:
            reports.append(site)
            return U64_MAX
        return s

    def window_14(day_map):
        l0, l1 = 0, 0
        for back in range(1, 15):
            d = packed_date_sub(ctx["window_today"], back)
            if d is None:
                return None
            if day_map is not None:
                pair = day_map.get(str(d))
                if pair is not None:
                    l0 = sat_add(pair[0], l0, "VolumeSum")
                    l1 = sat_add(pair[1], l1, "VolumeSum")
        return l0, l1

    def dex_included(word):
        if ctx["exchange_mode"] != 2:
            return True
        if word <= 60:
            return bool(MODE_2_PERP_DEX_MASK & (1 << word))
        return 108 <= word <= 109

    total_l0, total_l1 = 0, 0
    for acct in [user] + list(subs):
        res = window_14(ctx["spot_volumes"].get(acct))
        if res is None:
            return {"status": "diverge", "diverge_kind": "date_overflow", "reports": reports}
        al0, al1 = res
        if ctx["weigh_spot_volume_double"]:
            al0 = sat_add(al0, al0, "VolumeSum")
            al1 = sat_add(al1, al1, "VolumeSum")
        for dex in ctx["perp_dexes"]:
            if not dex_included(dex["dex_word"]):
                continue
            dres = window_14(dex["users"].get(acct))
            if dres is None:
                return {"status": "diverge", "diverge_kind": "date_overflow", "reports": reports}
            al0 = sat_add(dres[0], al0, "VolumeSum")
            al1 = sat_add(dres[1], al1, "VolumeSum")
        total_l0 = sat_add(al0, total_l0, "VolumeSum")
        total_l1 = sat_add(al1, total_l1, "VolumeSum")

    # VIP scan.
    vip_rows = ctx["vip_rows"]
    vip_sum = total_l1 + total_l0
    if vip_sum > U64_MAX:
        if vip_rows:
            reports.append("VipTotalVolume")
        vip_total = U64_MAX
    else:
        vip_total = vip_sum
    rates = list(base_bits)
    factor = f64_bits(1.0)
    for row in reversed(vip_rows):
        if vip_total >= row["ntl_cutoff"] // VIP_CUTOFF_DIVISOR:
            for k in range(4):
                rates[k] = native_min_bits(rates[k], int(row["rates"][k], 16))
            factor = int(row["staking_keep_frac_for_referrer"], 16)
            break

    # MM scan.
    for row in reversed(ctx["mm_rows"]):
        if total_l0 >= mm_threshold_py(int(row["maker_fraction_cutoff"], 16), req["exchange_lane0"]):
            add_b = int(row["add"], 16)
            rates[1] = native_min_bits(rates[1], add_b)
            rates[3] = native_min_bits(rates[3], add_b)
            break

    # Staked level.
    level = 0
    link = ctx["stake_links"].get(user, {"tag": 0})
    if link["tag"] != 2:
        owner = link["address"] if link["tag"] == 1 else user
        supply = req["supply"]
        if supply is not None:
            eff_supply = MODE_2_FIXED_SUPPLY if ctx["exchange_mode"] == 2 else supply
            delegated = ctx["delegated_stakes"].get(owner, 0)
            if delegated != 0:
                free = ctx["free_stakes"].get(owner, 0)
                req_entry = ctx["stake_requirements"].get(owner, {"ok": []})
                if "err" not in req_entry:
                    amounts = req_entry["ok"]
                    if amounts:
                        req_sum = 0
                        for amt in amounts:
                            req_sum = sat_add(amt, req_sum, "StakeRequirementSum")
                        deduction = max(0, req_sum - free)
                    else:
                        deduction = 0
                    if delegated >= deduction and eff_supply != 0:
                        net = delegated - deduction
                        level = f64_bits((float(net) / float(eff_supply)) * 10000.0)

    # Stake discount.
    disc = struct.unpack("<d", struct.pack("<Q", stake_discount_bits(ctx["stake_rows"], level)))[0]
    keep = 1.0 - disc
    for k in range(4):
        r = struct.unpack("<d", struct.pack("<Q", rates[k]))[0]
        if 0.0 < r:
            rates[k] = f64_bits(r * keep)

    # Active trial overlay.
    tag = 2
    day = 0
    new_trial = None
    if user_old["trial"] is not None:
        end_u, old_words = user_old["trial"]
        disc2 = struct.unpack("<d", struct.pack("<Q", stake_discount_bits(ctx["stake_rows"], level)))[0]
        keep2 = 1.0 - disc2
        adj_bits = []
        for k in range(4):
            w = struct.unpack("<d", struct.pack("<Q", old_words[k]))[0]
            adj_bits.append(f64_bits(w * keep2) if w > 0.0 else old_words[k])
        beneficial = any(
            (struct.unpack("<d", struct.pack("<Q", rates[k]))[0]
             - struct.unpack("<d", struct.pack("<Q", adj_bits[k]))[0]) > 0.0
            for k in range(4)
        )
        t_today_s = struct.unpack("<i", struct.pack("<I", req["trial_today"] & 0xFFFFFFFF))[0]
        end_s = struct.unpack("<i", struct.pack("<I", end_u & 0xFFFFFFFF))[0]
        if not beneficial:
            tag = 1
            day = req["trial_today"] & 0xFFFFFFFF
        elif t_today_s > end_s:
            tag = 0
            day = req["trial_today"] & 0xFFFFFFFF
        else:
            saved = list(rates)
            for k in range(4):
                base_f = struct.unpack("<d", struct.pack("<Q", rates[k]))[0]
                adj_f = struct.unpack("<d", struct.pack("<Q", adj_bits[k]))[0]
                if math.isnan(adj_f) or base_f < adj_f:
                    rates[k] = rates[k]
                else:
                    rates[k] = adj_bits[k]
            new_trial = (end_u, old_words[:4] + saved)

    new_st = {"rates": rates, "level": level, "trial": new_trial, "factor": factor}

    def feq(a_b, b_b):
        a = struct.unpack("<d", struct.pack("<Q", a_b))[0]
        b = struct.unpack("<d", struct.pack("<Q", b_b))[0]
        return a == b

    def core_eq(a, b):
        return (feq(a["factor"], b["factor"])
                and all(feq(x1, y1) for x1, y1 in zip(a["rates"], b["rates"]))
                and feq(a["level"], b["level"]))

    def trial_eq(ta, tb):
        return ta[0] == tb[0] and all(feq(x1, y1) for x1, y1 in zip(ta[1], tb[1]))

    def sub_diff(new, old):
        if not core_eq(new, old):
            return True
        if new["trial"] is not None and old["trial"] is not None:
            return not trial_eq(new["trial"], old["trial"])
        return not (new["trial"] is None and old["trial"] is None)

    def master_diff(new, old):
        if not core_eq(new, old):
            return True
        if new["trial"] is not None and old["trial"] is not None:
            return not trial_eq(new["trial"], old["trial"])
        return old["trial"] is not None

    def fmt_rec(addr):
        tr = None
        if new_st["trial"] is not None:
            tr = {"end": new_st["trial"][0], "words": [bits_to_hex(w) for w in new_st["trial"][1]]}
        return {
            "tag": tag,
            "day": day,
            "rates": [bits_to_hex(w) for w in new_st["rates"]],
            "level": bits_to_hex(new_st["level"]),
            "trial": tr,
            "factor": bits_to_hex(new_st["factor"]),
            "user": addr,
        }

    records = []
    for sub in subs:
        if sub_diff(new_st, get_current(sub)):
            records.append(fmt_rec(sub))
    if master_diff(new_st, user_old):
        records.append(fmt_rec(user))
    return {"status": "ok", "records": records, "reports": reports}


# ---------------------------------------------------------------- test vector suite

ALICE = "11" * 20
BOB = "22" * 20
CAROL = "33" * 20
DAVE = "44" * 20
EVE = "55" * 20
FRANK = "66" * 20
GRACE = "77" * 20
HEIDI = "88" * 20
NEAR_ALICE = "11" * 19 + "12"
SPECIAL_FF = "ff" * 20
SPECIAL_FE = "fe" * 20

BASE_RATES = [f64_hex(0.00045), f64_hex(0.00015), f64_hex(0.0007), f64_hex(0.0004)]
D_2025_06_15 = pack_date(2025, 166)
D_2025_06_14 = pack_date(2025, 165)
D_2025_06_01 = pack_date(2025, 152)  # 14 days before June 15 (included)
D_2025_05_31 = pack_date(2025, 151)  # 15 days before June 15 (excluded)
D_2025_01_05 = pack_date(2025, 5)    # crosses year boundary into leap year 2024!
D_2024_12_25 = pack_date(2024, 360)  # 11 days before 2025-01-05 (leap year!)
D_MIN_DATE = pack_date(-262143, 5)   # triggers NaiveDate - 14 days overflow!


def mk_vip(r0, r1, r2, r3, cutoff, tail):
    return {
        "rates": [f64_hex(r0), f64_hex(r1), f64_hex(r2), f64_hex(r3)],
        "ntl_cutoff": cutoff,
        "staking_keep_frac_for_referrer": f64_hex(tail),
    }


def mk_mm(cutoff, add):
    return {"maker_fraction_cutoff": f64_hex(cutoff), "add": f64_hex(add)}


def mk_stake(bps, disc):
    return {"bps_of_max_supply_staked": f64_hex(bps), "discount": f64_hex(disc)}


def mk_state(rates=None, level=0.0, trial=None, factor=1.0):
    return {
        "rates": [f64_hex(r) for r in (rates if rates is not None else (0.00045, 0.00015, 0.0007, 0.0004))],
        "level": f64_hex(level),
        "trial": trial,
        "factor": f64_hex(factor),
    }


def mk_trial(end, req4, saved4):
    return {"end": end, "words": [f64_hex(x) for x in list(req4) + list(saved4)]}


def mk_ctx(**kw):
    base = {
        "exchange_mode": 1,
        "window_today": D_2025_06_15,
        "weigh_spot_volume_double": False,
        "base_rates": list(BASE_RATES),
        "vip_rows": [],
        "mm_rows": [],
        "stake_rows": [],
        "fee_states": {},
        "excluded_index": [],
        "sub_accounts": {},
        "spot_volumes": {},
        "perp_dexes": [],
        "stake_links": {},
        "delegated_stakes": {},
        "free_stakes": {},
        "stake_requirements": {},
    }
    base.update(kw)
    return base


def mk_req(user=ALICE, trial_today=D_2025_06_15, exchange_lane0=0, supply=None):
    return {
        "user": user,
        "trial_today": trial_today,
        "exchange_lane0": exchange_lane0,
        "supply": supply,
    }


def build_cases():
    vip_two = [
        mk_vip(0.0004, 0.00012, 0.0006, 0.0003, 0, 0.9),
        mk_vip(0.0003, 0.00006, 0.0005, 0.0002, 5_000_000_009_999, 0.5),
    ]
    mm_two = [mk_mm(0.001, -1e-6), mk_mm(0.005, -1e-5)]
    stake_three = [mk_stake(10.0, 0.05), mk_stake(100.0, 0.10), mk_stake(1000.0, 0.20)]
    stake_nan = [mk_stake(10.0, 0.05), mk_stake(math.nan, 0.07), mk_stake(100.0, 0.10), mk_stake(1000.0, 0.20)]

    cases = [
        # --- 1. Index gate (+0x3ca0 / +0x4810) ---
        {
            "id": "gate_single_key_hit_short_circuits",
            "context": mk_ctx(
                excluded_index=[ALICE],
                vip_rows=vip_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [300_000_000, 200_000_000]}},
            ),
            "request": mk_req(),
        },
        {
            "id": "gate_single_key_near_miss_selects",
            "context": mk_ctx(
                excluded_index=[NEAR_ALICE],
                vip_rows=vip_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [300_000_000, 200_000_000]}},
            ),
            "request": mk_req(),
        },
        {
            "id": "gate_hashed_multi_key_hit_short_circuits",
            "context": mk_ctx(
                excluded_index=[BOB, ALICE, CAROL],
                vip_rows=vip_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [300_000_000, 200_000_000]}},
            ),
            "request": mk_req(),
        },
        {
            "id": "gate_hashed_multi_key_miss_selects",
            "context": mk_ctx(
                excluded_index=[BOB, NEAR_ALICE, CAROL],
                vip_rows=vip_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [300_000_000, 200_000_000]}},
            ),
            "request": mk_req(),
        },
        # --- 2. Rolling 14-day windows, Once init, year/leap crossing, B-tree vs Deque ---
        {
            "id": "window_boundaries_and_once_init_spot_perp_hit_miss",
            "once_uninit": True,
            "context": mk_ctx(
                vip_rows=vip_two,
                spot_volumes={
                    ALICE: {
                        str(D_2025_06_15): [999_999_999, 999_999_999],  # today excluded
                        str(D_2025_06_01): [200_000_000, 100_000_000],  # day -14 included
                        str(D_2025_05_31): [999_999_999, 999_999_999],  # day -15 excluded
                    },
                    BOB: {str(D_2025_06_14): [1, 1]},  # forces multi-entry spot RawTable
                },
                perp_dexes=[
                    {"dex_word": 0, "users": {ALICE: {str(D_2025_06_14): [100_000_000, 100_000_000]}}},  # single-entry hit
                    {"dex_word": 1, "users": {}},  # empty DEX map (miss)
                    {"dex_word": 2, "users": {BOB: {str(D_2025_06_14): [5, 5]}}},  # single-entry miss
                    {"dex_word": 3, "users": {BOB: {}, CAROL: {}}},  # multi-entry hashed miss
                ],
            ),
            "request": mk_req(),
            "layouts": {"volume": "deque"},
        },
        {
            "id": "window_once_init_perp_miss_first",
            "once_uninit": True,
            "context": mk_ctx(
                vip_rows=vip_two,
                perp_dexes=[
                    {"dex_word": 0, "users": {}},  # miss first triggers Once at 0x54c2f83 -> 0x54c2ffe
                    {"dex_word": 1, "users": {ALICE: {str(D_2025_06_14): [300_000_000, 200_000_000]}, BOB: {}}},  # hashed hit
                ],
            ),
            "request": mk_req(),
            "layouts": {"volume": "tree"},
        },
        {
            "id": "window_leap_year_boundary_btree_and_spot_double",
            "context": mk_ctx(
                window_today=D_2025_01_05,
                weigh_spot_volume_double=True,
                vip_rows=vip_two,
                spot_volumes={
                    ALICE: {str(D_2024_12_25): [150_000_000, 100_000_000]},  # doubled -> (3e8, 2e8) -> total 5e8 -> VIP tier 1
                },
            ),
            "request": mk_req(trial_today=D_2025_01_05),
            "layouts": {"volume": "tree"},
        },
        {
            "id": "window_date_underflow_diverges",
            "context": mk_ctx(window_today=D_MIN_DATE),
            "request": mk_req(trial_today=D_MIN_DATE),
        },
        # --- 3. Mode-2 perp DEX bitmask (0x1ca0100000040001 + 108..=109) ---
        {
            "id": "mode2_perp_dex_includes_bit18_108_109_to_reach_tier2",
            "context": mk_ctx(
                exchange_mode=2,
                vip_rows=vip_two,
                perp_dexes=[
                    {"dex_word": 18, "users": {ALICE: {str(D_2025_06_14): [100_000_000, 0]}}},   # included (bit 18)
                    {"dex_word": 108, "users": {ALICE: {str(D_2025_06_14): [200_000_000, 0]}}},  # included (high range 108)
                    {"dex_word": 109, "users": {ALICE: {str(D_2025_06_14): [200_000_000, 0]}}},  # included (high range 109) -> sum 500M = tier 2!
                ],
            ),
            "request": mk_req(),
        },
        {
            "id": "mode2_perp_dex_excludes_1_61_110_stays_at_tier0",
            "context": mk_ctx(
                exchange_mode=2,
                vip_rows=vip_two,
                perp_dexes=[
                    {"dex_word": 1, "users": {ALICE: {str(D_2025_06_14): [500_000_000, 0]}}},    # excluded (bit 1 = 0)
                    {"dex_word": 61, "users": {ALICE: {str(D_2025_06_14): [500_000_000, 0]}}},   # excluded (>60, <108)
                    {"dex_word": 110, "users": {ALICE: {str(D_2025_06_14): [500_000_000, 0]}}},  # excluded (>109) -> stays at tier 0!
                ],
            ),
            "request": mk_req(),
        },
        # --- 4. Sub-account volume aggregation + EVERY volume overflow site ---
        {
            "id": "volume_carries_spot_double_dex_and_account_totals",
            "context": mk_ctx(
                weigh_spot_volume_double=True,
                vip_rows=vip_two,
                sub_accounts={
                    ALICE: [BOB, CAROL],
                    DAVE: [EVE],  # forces multi-entry sub_accounts RawTable
                },
                spot_volumes={
                    ALICE: {str(D_2025_06_14): [(1 << 63) + 5, (1 << 63) + 7]},  # both spot-double carries!
                    BOB: {str(D_2025_06_14): [10, 0]},  # triggers total_l0 carry ONLY (0x54c3153 -> 0x54c3180)!
                    CAROL: {str(D_2025_06_14): [5, 5]},  # triggers BOTH total_l0 and total_l1 carries (0x54c3186 -> 0x54c30d7)!
                },
                perp_dexes=[
                    {"dex_word": 0, "users": {
                        ALICE: {str(D_2025_06_14): [1, 1]},  # triggers both perp DEX carries (0x54c304a, 0x54c3071)!
                        BOB: {str(D_2025_06_14): [0, 0]},
                    }},
                ],
            ),
            "request": mk_req(),
        },
        {
            "id": "volume_total_l1_only_carry_and_vip_carry_empty_vs_nonempty",
            "context": mk_ctx(
                vip_rows=[],  # VIP carry with EMPTY vip_rows must emit ZERO VipTotalVolume reports!
                sub_accounts={ALICE: [BOB]},
                spot_volumes={
                    ALICE: {str(D_2025_06_14): [5, U64_MAX - 1]},
                    BOB: {str(D_2025_06_14): [5, 10]},  # total_l1 carry only (0x54c30d7 directly)
                },
            ),
            "request": mk_req(),
        },
        {
            "id": "vip_total_carry_with_nonempty_vip_reports_scaled_vlm_location",
            "context": mk_ctx(
                vip_rows=vip_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [U64_MAX - 10, 100]}},  # lane1 + lane0 carries!
            ),
            "request": mk_req(),
        },
        # --- 5. VIP & MM tier scans, NaN-aware minimum blends, MM clamp boundaries ---
        {
            "id": "vip_floor_exact_cutoff_vs_one_below",
            "context": mk_ctx(
                vip_rows=vip_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [299_999_999, 200_000_000]}},  # 499,999,999 -> tier 0
            ),
            "request": mk_req(),
        },
        {
            "id": "vip_and_mm_blends_preserve_lower_lanes_and_nan_rules",
            "context": mk_ctx(
                base_rates=[f64_hex(0.00045), f64_hex(0.00015), f64_hex(0.0007), f64_hex(0.0004)],
                vip_rows=[mk_vip(0.0005, -0.0002, 0.0008, -0.0002, 0, 0.85)],  # lanes 0,2 > base -> keep base
                mm_rows=[mk_mm(0.005, -0.0001)],  # MM add (-1e-4) > VIP add (-2e-4) -> keep VIP add
                spot_volumes={ALICE: {str(D_2025_06_14): [6_000_000, 0]}},
            ),
            "request": mk_req(exchange_lane0=1_000_000_000),
        },
        {
            "id": "vip_nan_base_takes_vip_and_mm_clamp_edges",
            "context": mk_ctx(
                base_rates=[f64_hex(math.nan)] * 4,
                vip_rows=[mk_vip(0.0004, 0.00012, 0.0006, 0.0003, 0, 0.9)],
                mm_rows=[
                    mk_mm(-0.01, -0.00001),       # negative product -> clamp path 0x54c3450 -> 0 -> matches!
                    mk_mm(math.nan, -0.00002),    # non-finite -> 0 -> matches!
                    mk_mm(1e20, -0.00009),        # > 2^64 -> clamp 0x54c3450 -> u64::MAX -> misses!
                ],
                spot_volumes={ALICE: {str(D_2025_06_14): [5, 0]}},
            ),
            "request": mk_req(exchange_lane0=1_000_000_000),
        },
        {
            "id": "mm_nan_base_odd_takes_mm_add_and_truncation_floor",
            "context": mk_ctx(
                base_rates=[f64_hex(0.00045), f64_hex(math.nan), f64_hex(0.0007), f64_hex(math.nan)],
                mm_rows=mm_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [5_000_000, 0]}},  # 0.005 * 1_000_000_001 = 5_000_000.005 -> 5_000_000
            ),
            "request": mk_req(exchange_lane0=1_000_000_001),
        },
        {
            "id": "mm_two_rows_between_thresholds",
            "context": mk_ctx(
                mm_rows=mm_two,
                spot_volumes={ALICE: {str(D_2025_06_14): [2_000_000, 0]}},
            ),
            "request": mk_req(exchange_lane0=1_000_000_000),
        },
        # --- 6. Staked-amount derivation (B-tree & VecDeque, Tag 0/1/2, Mode 2, Free, Collector) ---
        {
            "id": "stake_link_btree_tag2_excluded_bypasses_supply",
            "context": mk_ctx(
                stake_rows=stake_three,
                stake_links={ALICE: {"tag": 2}, BOB: {"tag": 0}},
                delegated_stakes={ALICE: 1000},
            ),
            "request": mk_req(supply=10_000),
            "layouts": {"stake_link": "tree"},
        },
        {
            "id": "stake_link_deque_tag2_excluded_bypasses_supply",
            "context": mk_ctx(
                stake_rows=stake_three,
                stake_links={ALICE: {"tag": 2}, BOB: {"tag": 1, "address": CAROL}},
                delegated_stakes={ALICE: 1000},
            ),
            "request": mk_req(supply=10_000),
            "layouts": {"stake_link": "deque"},
        },
        {
            "id": "stake_link_btree_tag1_linked_with_free_btree_h1_and_reqs_carry",
            "context": mk_ctx(
                stake_rows=stake_three,
                stake_links={ALICE: {"tag": 1, "address": BOB}, CAROL: {"tag": 0}},
                delegated_stakes={BOB: 500},
                free_stakes={
                    ALICE: 10,
                    BOB: U64_MAX - 400,  # deduction = U64_MAX - (U64_MAX - 400) = 400; net = 500 - 400 = 100 -> 100 bps!
                    CAROL: 20,
                    DAVE: 30,
                },
                stake_requirements={BOB: {"ok": [U64_MAX - 5, 100, 50]}},  # 2 StakeRequirementSum carries!
            ),
            "request": mk_req(supply=10_000),
            "layouts": {"stake_link": "tree", "free_stake": "tree", "free_height1": True, "delegated": "tree"},
        },
        {
            "id": "stake_link_deque_tag1_linked_with_free_deque_and_zero_deduction",
            "context": mk_ctx(
                stake_rows=stake_three,
                stake_links={ALICE: {"tag": 1, "address": BOB}, CAROL: {"tag": 2}},
                delegated_stakes={BOB: 100},
                free_stakes={ALICE: 5, BOB: 500, CAROL: 10},  # free > required -> deduction = 0 -> net 100 -> 100 bps
                stake_requirements={BOB: {"ok": [120, 80]}},
            ),
            "request": mk_req(supply=10_000),
            "layouts": {"stake_link": "deque", "free_stake": "deque", "delegated": "deque"},
        },
        {
            "id": "stake_link_deque_tag0_fallback_and_free_deque_miss",
            "context": mk_ctx(
                stake_rows=stake_nan,
                stake_links={ALICE: {"tag": 0}, BOB: {"tag": 1, "address": CAROL}},
                delegated_stakes={ALICE: 10},
                free_stakes={BOB: 999},  # ALICE misses in free_stake VecDeque -> free = 0
                stake_requirements={ALICE: {"ok": [], "cap": 4}},  # empty Vec WITH nonzero cap -> 0x54c42fc -> 0x54c3a8b dealloc!
            ),
            "request": mk_req(supply=10_000),
            "layouts": {"stake_link": "deque", "free_stake": "deque", "delegated": "deque"},
        },
        {
            "id": "stake_free_btree_h1_miss_and_empty_reqs_cap0",
            "context": mk_ctx(
                stake_rows=stake_three,
                delegated_stakes={ALICE: 1000},
                free_stakes={BOB: 1, CAROL: 2, DAVE: 3},  # ALICE misses in height-1 B-tree (left leaf miss!)
                stake_requirements={ALICE: {"ok": [], "cap": 0}},  # empty Vec cap=0 -> 0x54c42fc -> 0x54c3a9d!
            ),
            "request": mk_req(supply=10_000),
            "layouts": {"stake_link": "tree", "free_stake": "tree", "free_height1": True},
        },
        {
            "id": "stake_free_btree_h1_right_miss_and_trial_rescan_last_stake_row",
            "context": mk_ctx(
                stake_rows=stake_three,
                delegated_stakes={HEIDI: 2000},  # 2000 / 10000 * 1e4 = 2000 bps >= 1000 -> reaches LAST stake row in trial rescan (0x54c3db9)!
                free_stakes={ALICE: 1, BOB: 2, CAROL: 3},  # HEIDI > all keys -> hits 0x54c38c7..0x54c38cc right-child B-tree descent!
                fee_states={
                    HEIDI: mk_state(
                        rates=(0.0002, 0.0001, 0.0005, 0.0002),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, 0.0001, 0.0005, 0.0002), (1.0, 1.0, 1.0, 1.0)),
                        factor=1.0,
                    ),
                },
            ),
            "request": mk_req(user=HEIDI, trial_today=D_2025_06_15, supply=10_000),
            "layouts": {"stake_link": "tree", "free_stake": "tree", "free_height1": True},
        },
        {
            "id": "stake_mode2_fixed_supply_1e17_overrides_even_zero_supply",
            "context": mk_ctx(
                exchange_mode=2,
                stake_rows=stake_three,
                delegated_stakes={ALICE: 1_000_000_000_000_000},  # 1e15 / 1e17 * 1e4 = 100 bps -> 10% discount
                stake_requirements={ALICE: {"ok": []}},
            ),
            "request": mk_req(supply=0),  # present Some(0) overridden to 10^17 in mode 2!
            "layouts": {"free_stake": "tree"},  # empty B-tree null root (0x54c3824 -> 0x54c395d)!
        },
        {
            "id": "stake_mode1_zero_supply_and_borrow_give_zero_level",
            "context": mk_ctx(
                exchange_mode=1,
                stake_rows=stake_three,
                delegated_stakes={ALICE: 50},
                stake_requirements={ALICE: {"ok": [100]}},  # deduction 100 > delegated 50 -> borrow -> level 0.0
            ),
            "request": mk_req(supply=10_000),
        },
        {
            "id": "stake_mode1_zero_supply_without_borrow_gives_zero_level",
            "context": mk_ctx(
                exchange_mode=1,
                stake_rows=stake_three,
                delegated_stakes={ALICE: 500},
                stake_requirements={ALICE: {"ok": []}},
            ),
            "request": mk_req(supply=0),
        },
        {
            "id": "stake_delegated_zero_short_circuits_before_collector",
            "context": mk_ctx(
                stake_rows=stake_three,
                delegated_stakes={},  # delegated == 0 skips free & collector!
                stake_requirements={ALICE: {"ok": [U64_MAX, 10]}},  # would report carry if called!
            ),
            "request": mk_req(supply=10_000),
        },
        {
            "id": "stake_collector_error_with_partial_alloc_frees_and_zeroes_level",
            "context": mk_ctx(
                stake_rows=stake_three,
                delegated_stakes={ALICE: 1000},
                stake_requirements={ALICE: {"err": 0x10, "partial_cap": 4}},  # hits 0x54c3b12..0x54c3c57 WITH dealloc!
            ),
            "request": mk_req(supply=10_000),
        },
        {
            "id": "stake_collector_error_with_zero_cap_skips_dealloc",
            "context": mk_ctx(
                stake_rows=stake_three,
                delegated_stakes={ALICE: 1000},
                stake_requirements={ALICE: {"err": 0x10, "partial_cap": 0}},  # hits 0x54c3ba3 skip!
            ),
            "request": mk_req(supply=10_000),
        },
        {
            "id": "stake_positive_only_discount_preserves_negative_mm_rebate",
            "context": mk_ctx(
                mm_rows=[mk_mm(0.001, -0.00005)],
                stake_rows=stake_three,
                spot_volumes={ALICE: {str(D_2025_06_14): [2_000_000, 0]}},
                delegated_stakes={ALICE: 1000},  # 1000 / 10000 * 1e4 = 1000 bps -> 20% discount on >0 rates only
            ),
            "request": mk_req(exchange_lane0=1_000_000_000, supply=10_000),
        },
        # --- 7. Active-trial branch & change tests (retained, expired, no-longer-beneficial, sub-accounts) ---
        {
            "id": "trial_retained_on_exact_end_date_with_stake_rescan_and_negative_lane",
            "context": mk_ctx(
                stake_rows=stake_three,
                delegated_stakes={ALICE: 100},  # 100 bps -> 10% discount (rescan hits multi-row loop!)
                fee_states={
                    ALICE: mk_state(
                        rates=(0.0004, 0.0001, 0.0006, 0.0003),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, -0.00005, 0.0005, 0.0002), (9.0, 8.0, 7.0, 6.0)),
                        factor=1.0,
                    ),
                },
            ),
            "request": mk_req(trial_today=D_2025_06_15, supply=10_000),  # ecx == end -> Retained!
        },
        {
            "id": "trial_retained_stake_rescan_stops_on_first_row_above_and_empty_table",
            "context": mk_ctx(
                stake_rows=[mk_stake(50.0, 0.25)],  # level 0.0 < 50.0 -> first row > level in BOTH stake scans!
                fee_states={
                    ALICE: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, 0.00015, 0.0007, 0.0004), (0.00045, 0.00015, 0.0007, 0.0004)),
                        factor=1.0,
                    ),
                },
            ),
            "request": mk_req(trial_today=D_2025_06_14),  # unchanged retained master state -> 0 records!
        },
        {
            "id": "trial_retained_stake_rescan_stops_mid_table",
            "context": mk_ctx(
                stake_rows=stake_three,
                delegated_stakes={ALICE: 50},  # 50 bps -> matches row 0 (10.0), stops at row 1 (100.0 > 50.0)!
                fee_states={
                    ALICE: mk_state(
                        rates=(0.0003, 0.0001, 0.0005, 0.0002),
                        level=50.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, 0.0001, 0.0005, 0.0002), (1.0, 1.0, 1.0, 1.0)),
                        factor=1.0,
                    ),
                },
            ),
            "request": mk_req(trial_today=D_2025_06_15, supply=10_000),
        },
        {
            "id": "trial_expired_one_day_after_end_uses_ecx_not_window_today",
            "context": mk_ctx(
                window_today=D_2025_06_14,  # window_today <= end, but trial_today > end -> Expired tag 0!
                fee_states={
                    ALICE: mk_state(
                        rates=(0.0002, 0.0001, 0.0005, 0.0002),
                        trial=mk_trial(D_2025_06_14, (0.0002, 0.0001, 0.0005, 0.0002), (0.00045, 0.00015, 0.0007, 0.0004)),
                    ),
                },
            ),
            "request": mk_req(trial_today=D_2025_06_15),
        },
        {
            "id": "trial_no_longer_beneficial_beats_expiry_gives_tag_1",
            "context": mk_ctx(
                vip_rows=[mk_vip(0.0001, 0.00005, 0.0002, 0.0001, 0, 0.9)],
                fee_states={
                    ALICE: mk_state(
                        rates=(0.0002, 0.0001, 0.0005, 0.0002),
                        trial=mk_trial(D_2025_06_01, (0.0002, 0.0001, 0.0005, 0.0002), (0.00045, 0.00015, 0.0007, 0.0004)),
                    ),
                },
            ),
            "request": mk_req(trial_today=D_2025_06_15),  # past end AND not beneficial -> tag 1!
        },
        {
            "id": "trial_signed_i32_date_compare_negative_vs_positive",
            "context": mk_ctx(
                fee_states={
                    ALICE: mk_state(
                        rates=(0.0002, 0.0001, 0.0005, 0.0002),
                        trial=mk_trial(0x7FFFFFFF, (0.0002, 0.0001, 0.0005, 0.0002), (0.00045, 0.00015, 0.0007, 0.0004)),
                    ),
                },
            ),
            "request": mk_req(trial_today=0x80000005),  # signed negative < 0x7fffffff -> Retained!
        },
        {
            "id": "trial_retained_change_tests_and_vec_realloc_across_six_sub_accounts",
            "context": mk_ctx(
                sub_accounts={ALICE: [BOB, CAROL, DAVE, EVE, FRANK, GRACE, HEIDI]},
                fee_states={
                    # Master has active trial; saved differs so master emits (and triggers Vec realloc if cap==4!).
                    ALICE: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, 0.00015, 0.0007, 0.0004), (9.0, 9.0, 9.0, 9.0)),
                        factor=1.0,
                    ),
                    # BOB: identical state including trial -> skipped! (hits 0x54c4070 je)
                    BOB: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, 0.00015, 0.0007, 0.0004), (0.00045, 0.00015, 0.0007, 0.0004)),
                        factor=1.0,
                    ),
                    # CAROL: same core + trial words, different end date -> emits! (hits 0x54c4076)
                    CAROL: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_14, (0.0002, 0.00015, 0.0007, 0.0004), (0.00045, 0.00015, 0.0007, 0.0004)),
                        factor=1.0,
                    ),
                    # DAVE: same core + request, different saved -> emits! (hits 0x54c406b)
                    DAVE: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, 0.00015, 0.0007, 0.0004), (1.0, 0.00015, 0.0007, 0.0004)),
                        factor=1.0,
                    ),
                    # EVE: same core, different request -> emits! (hits 0x54c4039)
                    EVE: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0001, 0.00015, 0.0007, 0.0004), (0.00045, 0.00015, 0.0007, 0.0004)),
                        factor=1.0,
                    ),
                    # FRANK: same core, NO trial -> emits! (hits 0x54c400d -> 0x54c4078)
                    FRANK: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=None,
                        factor=1.0,
                    ),
                    # GRACE: same factor & rates, different level -> emits! (hits 0x54c3ff3)
                    GRACE: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=5.0,
                        trial=None,
                        factor=1.0,
                    ),
                    # HEIDI: absent -> default base rates differ -> emits! (also forces Vec grow from 4->8!)
                },
            ),
            "request": mk_req(trial_today=D_2025_06_15),
        },
        {
            "id": "no_trial_change_tests_sub_equal_and_master_equal_and_special_user",
            "context": mk_ctx(
                sub_accounts={ALICE: [BOB, SPECIAL_FF]},
                fee_states={
                    # ALICE: absent -> default matches selected -> master skipped (hits 0x54c4236 -> 0x54c3396)
                    # BOB: absent -> default matches selected -> sub skipped (hits 0x54c4078 -> 0x54c3f40)
                    # SPECIAL_FF: current_state returns all-zeros -> differs from base -> emits!
                    CAROL: mk_state(factor=0.5),  # forces multi-entry fee_states RawTable
                    DAVE: None,                   # inactive entry (active byte == 0)
                },
            ),
            "request": mk_req(),
        },
        {
            "id": "master_change_test_nan_request_and_level_diff_and_vec_grow_on_master",
            "context": mk_ctx(
                sub_accounts={ALICE: [BOB, CAROL, DAVE, EVE]},  # 4 changed subs fill cap=4, then master grows 4->8!
                fee_states={
                    ALICE: mk_state(
                        rates=(0.0002, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_15, (0.0002, math.nan, 0.0007, 0.0004), (0.00045, 0.00015, 0.0007, 0.0004)),
                        factor=1.0,
                    ),
                    BOB: mk_state(factor=0.5),
                    CAROL: mk_state(factor=0.5),
                    DAVE: mk_state(factor=0.5),
                    EVE: mk_state(factor=0.5),
                },
            ),
            "request": mk_req(trial_today=D_2025_06_15),
        },
        {
            "id": "master_change_test_same_rates_factor_diff_level_and_expired_trial_same_rates",
            "context": mk_ctx(
                fee_states={
                    ALICE: mk_state(
                        rates=(0.00045, 0.00015, 0.0007, 0.0004),
                        level=5.0,
                        trial=None,
                        factor=1.0,
                    ),
                },
            ),
            "request": mk_req(),
        },
        {
            "id": "master_change_test_expired_trial_with_identical_core_rates_still_emits",
            "context": mk_ctx(
                fee_states={
                    ALICE: mk_state(
                        rates=(0.00045, 0.00015, 0.0007, 0.0004),
                        level=0.0,
                        trial=mk_trial(D_2025_06_01, (0.0002, 0.00015, 0.0007, 0.0004), (0.00045, 0.00015, 0.0007, 0.0004)),
                        factor=1.0,
                    ),
                },
            ),
            "request": mk_req(trial_today=D_2025_06_15),  # expired: core equals old, old trial != None -> hits 0x54c4236 -> emits!
        },
        {
            "id": "special_user_fe_as_master_reads_zero_state_and_emits_base",
            "context": mk_ctx(
                sub_accounts={SPECIAL_FE: []},  # empty sub-account list present in map (hits 0x54c2d13 & 0x54c3f1f!)
                fee_states={SPECIAL_FE: mk_state(factor=0.25)},  # ignored by 0x3c18260 special check!
            ),
            "request": mk_req(user=SPECIAL_FE),
        },
    ]
    return cases


# ---------------------------------------------------------------- static & triplet diff checks

def verify_static(image):
    # 1. Exact .eh_frame FDEs via tools/x86_115.py AND GNU readelf -wf.
    insn_counts = {}
    for entry, (start, end, name) in EXACT_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "x86_115 FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        rows = decode_range_local(image, start, end)
        insn_counts[entry] = len(rows)

    readelf_bin = shutil.which("readelf")
    require(readelf_bin is not None, "GNU readelf is required in PATH")
    wf_out = subprocess.check_output([readelf_bin, "-wf", str(x.BINARY)], text=True, errors="replace")
    wf_fdes = {}
    for line in wf_out.splitlines():
        if "FDE " in line and "pc=" in line:
            part = line.split("pc=", 1)[1].split()[0]
            if ".." in part:
                a_s, b_s = part.split("..", 1)
                wf_fdes[int(a_s, 16)] = int(b_s, 16)
    for entry, (start, end, name) in EXACT_FDES.items():
        require(wf_fdes.get(start) == end, "GNU readelf -wf FDE mismatch for %s (%#x): got %r" % (name, start, wf_fdes.get(start)))

    # 2. Exact triplet instruction/operand diff across all 3 copies via GNU objdump.
    objdump_bin = shutil.which("objdump")
    require(objdump_bin is not None, "GNU objdump is required in PATH")

    def disasm_triplet(tid):
        s, e = TRIPLETS[tid]["entry"], TRIPLETS[tid]["end"]
        txt = subprocess.check_output(
            [objdump_bin, "-d", "--no-show-raw-insn", "--start-address=%#x" % s, "--stop-address=%#x" % e, str(x.BINARY)],
            text=True,
        )
        out = []
        for line in txt.splitlines():
            if ":\t" in line:
                a_s, rest = line.split(":\t", 1)
                va = int(a_s.strip(), 16)
                out.append((va, va - s, rest.strip()))
        return out

    da, db, dc = disasm_triplet("A"), disasm_triplet("B"), disasm_triplet("C")
    require(len(da) == len(db) == len(dc) == 1339, "triplet insn count mismatch: %d/%d/%d" % (len(da), len(db), len(dc)))

    # Compare B vs A (same field displacements, different CGU jump table / Location / 3 callees).
    ba_branch, ba_jtable, ba_loc, ba_callee, ba_same_rip = 0, 0, 0, 0, 0
    for (vb, ob, rb), (va, oa, ra) in zip(db, da):
        require(ob == oa, "B vs A offset mismatch at %#x vs %#x" % (ob, oa))
        if rb == ra:
            continue
        opb, opa = rb.split()[0], ra.split()[0]
        require(opb == opa, "B vs A opcode mismatch at +%#x: %s vs %s" % (ob, rb, ra))
        if opb.startswith("j"):
            ba_branch += 1
        elif "# 926a1c " in rb and "# 60a4e0 " in ra:
            ba_jtable += 1
        elif "# 64b6618 " in rb and "# 643b3e0 " in ra:
            ba_loc += 1
        elif opb == "call" and "(%rip)" not in rb:
            ba_callee += 1
        elif "(%rip)" in rb and "(%rip)" in ra:
            tb = rb.split("# ", 1)[1].split()[0]
            ta = ra.split("# ", 1)[1].split()[0]
            require(tb == ta, "B vs A RIP target mismatch at +%#x: %s vs %s" % (ob, tb, ta))
            ba_same_rip += 1
        else:
            raise AssertionError("unexplained B vs A diff at +%#x: %s | %s" % (ob, rb, ra))
    require((ba_branch, ba_jtable, ba_loc, ba_callee, ba_same_rip) == (163, 6, 2, 3, 54),
            "B vs A diff counts changed: %r" % ((ba_branch, ba_jtable, ba_loc, ba_callee, ba_same_rip),))

    # Compare B vs C (42 field displacements +0xb70, 6 jump-table base LEAs, 1 callee).
    bc_branch, bc_disp, bc_jtable, bc_callee, bc_same_rip = 0, 0, 0, 0, 0
    for (vb, ob, rb), (vc, oc, rc) in zip(db, dc):
        require(ob == oc, "B vs C offset mismatch at %#x vs %#x" % (ob, oc))
        if rb == rc:
            continue
        opb, opc = rb.split()[0], rc.split()[0]
        require(opb == opc, "B vs C opcode mismatch at +%#x: %s vs %s" % (ob, rb, rc))
        if opb.startswith("j"):
            bc_branch += 1
        elif "# 926a1c " in rb and "# 926a30 " in rc:
            bc_jtable += 1
        elif opb == "call" and "(%rip)" not in rb:
            require("5b7a610 " in rb and "5b9c890 " in rc, "unexpected B vs C callee at +%#x" % ob)
            bc_callee += 1
        elif "(%rip)" in rb and "(%rip)" in rc:
            tb = rb.split("# ", 1)[1].split()[0]
            tc = rc.split("# ", 1)[1].split()[0]
            require(tb == tc, "B vs C RIP target mismatch at +%#x: %s vs %s" % (ob, tb, tc))
            bc_same_rip += 1
        else:
            # Verify exact +0xb70 displacement delta!
            import re
            mb = re.search(r"0x([0-9a-f]+)\(%r", rb)
            mc = re.search(r"0x([0-9a-f]+)\(%r", rc)
            require(mb is not None and mc is not None, "unexplained B vs C diff at +%#x: %s | %s" % (ob, rb, rc))
            disp_b, disp_c = int(mb.group(1), 16), int(mc.group(1), 16)
            require(disp_c - disp_b == 0xB70 and disp_b >= 0x7C8,
                    "unexpected B vs C disp delta at +%#x: %#x vs %#x" % (ob, disp_b, disp_c))
            bc_disp += 1
    require((bc_branch, bc_disp, bc_jtable, bc_callee, bc_same_rip) == (163, 42, 6, 1, 56),
            "B vs C diff counts changed: %r" % ((bc_branch, bc_disp, bc_jtable, bc_callee, bc_same_rip),))

    # 3. Direct E8/E9 caller scan across entire .text for all 3 triplets.
    text_va, text = image.text_bytes()
    for tid, spec in TRIPLETS.items():
        target = spec["entry"]
        found = []
        for op_byte in (b"\xe8", b"\xe9"):
            pos = 0
            while True:
                idx = text.find(op_byte, pos)
                if idx == -1:
                    break
                if idx + 5 <= len(text):
                    rel32 = struct.unpack_from("<i", text, idx + 1)[0]
                    va = text_va + idx
                    if va + 5 + rel32 == target:
                        found.append((va, image.fde(va)))
                pos = idx + 1
        require(found == [spec["caller"]], "direct callers of Triplet %s (%#x) changed: %r" % (tid, target, found))

    # 4. RELATIVE GOT slots, Locations, rodata constants, and all 3 jump tables.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))
    for loc_va, expected_loc in PINNED_LOCATIONS.items():
        require(image.location(loc_va, rel) == expected_loc, "Location %#x mismatch" % loc_va)
    for va, (fmt, expected_vals) in PINNED_RODATA.items():
        got_vals = struct.unpack(fmt, raw_bytes(image, va, struct.calcsize(fmt)))
        require(got_vals == expected_vals, "rodata %#x mismatch: %r vs %r" % (va, got_vals, expected_vals))
    for tid, spec in TRIPLETS.items():
        tbl = spec["jtable"]
        entries = struct.unpack("<5i", raw_bytes(image, tbl, 20))
        reloffs = [(tbl + e) - spec["entry"] for e in entries]
        require(reloffs == EXPECTED_JTABLE_RELOFFS, "Triplet %s jump table reloffs mismatch: %r" % (tid, reloffs))

    # 5. GNU objdump verification of every surgical ELF mutant site.
    objdump_verified = 0
    for _tid, patch_va, old_b, new_b, insn_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes, "ELF mutant bytes mismatch at %#x (%s): %s" % (insn_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b, "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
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
        require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x" % insn_va)
        hex_tokens = " ".join("%02x" % b for b in expected_bytes)
        require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (insn_va, matched[0]))
        objdump_verified += 1

    return insn_counts, objdump_verified


def run_rust_mutants():
    """Run all surgical Rust mutants in an isolated temporary directory (never touching worktree)."""
    with tempfile.TemporaryDirectory(prefix="re004-fee-triplets-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name == "node115-fees":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_fees = tmp_src / "node115-fees"
        shutil.copytree(ROOT / "src" / "node115-fees", dst_fees, ignore=shutil.ignore_patterns("target"))
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_fees / "Cargo.toml"

        def run_cargo():
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--test", "fee_rate_triplets_emulation_115",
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

        src_file = dst_fees / "src" / "rate_selection_triplets.rs"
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


def is_excluded_reloff(reloff):
    if reloff in PAD_RELOFFS or reloff in DEAD_ARTIFACT_RELOFFS:
        return True
    if OOB_PANIC_RANGE[0] <= reloff < OOB_PANIC_RANGE[1]:
        return True
    for lo, hi in UNWIND_RANGES:
        if lo <= reloff < hi:
            return True
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify static facts, emulation, ELF & Rust mutants")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, objdump_verified = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        expected = model_case(case)
        outcomes_by_triplet = {}
        for tid in ("A", "B", "C"):
            actual, seen, steps = emulate_case_on_triplet(image, case, tid)
            require(actual == expected,
                    "model mismatch on %s (Triplet %s):\n  actual:   %r\n  expected: %r"
                    % (case["id"], tid, actual, expected))
            outcomes_by_triplet[tid] = actual
            seen_all |= seen
            total_steps += steps
        require(outcomes_by_triplet["A"] == outcomes_by_triplet["B"] == outcomes_by_triplet["C"],
                "triplet divergence on %s" % case["id"])
        results.append({"case": case, "expected": expected})

    # Exact 100% reachable non-pad/non-unwind instruction coverage check across ALL 3 triplets!
    triplet_cov = {}
    for tid in ("A", "B", "C"):
        start, end = TRIPLETS[tid]["entry"], TRIPLETS[tid]["end"]
        insns = decode_range_local(image, start, end)
        n_pad = sum(1 for r in insns if (r.va - start) in PAD_RELOFFS)
        n_unwind = sum(1 for r in insns if any(lo <= (r.va - start) < hi for lo, hi in UNWIND_RANGES))
        n_oob = sum(1 for r in insns if OOB_PANIC_RANGE[0] <= (r.va - start) < OOB_PANIC_RANGE[1])
        n_dead = sum(1 for r in insns if (r.va - start) in DEAD_ARTIFACT_RELOFFS)
        reachable = [r.va for r in insns if not is_excluded_reloff(r.va - start)]
        require(len(reachable) + n_pad + n_unwind + n_oob + n_dead == len(insns),
                "excluded breakdown mismatch in Triplet %s" % tid)
        unvisited = [va for va in reachable if va not in seen_all]
        require(not unvisited,
                "Triplet %s (%#x) missed %d reachable insns: %s"
                % (tid, start, len(unvisited), [hex(v - start) for v in unvisited[:25]]))
        triplet_cov[tid] = (len(reachable), len(insns), n_pad, n_unwind, n_oob, n_dead)

    # Caller OUT-buffer poison independence across 0xA5 / 0x00 / 0xCC on ALL 3 triplets!
    for poison_byte in (0x00, 0xCC):
        for row in results:
            for tid in ("A", "B", "C"):
                got, _, _ = emulate_case_on_triplet(image, row["case"], tid, out_fill=poison_byte)
                require(got == row["expected"],
                        "OUT poison 0x%02x changed Triplet %s result on %s" % (poison_byte, tid, row["case"]["id"]))

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: 100% KILLED purely semantically (fault_kills == 0)!
    elf_killed = []
    fault_kills = 0
    for tid, patch_va, old_b, new_b, _insn_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            try:
                got, _, _ = emulate_case_on_triplet(image, case, tid, patches=patch)
            except (x.Halt, x.EvidenceError, AssertionError, ValueError) as exc:
                fault_kills += 1
                raise AssertionError(
                    "ELF mutant at %#x (%s) caused simulator fault on %s (%s: %s) — must be semantic kill!"
                    % (patch_va, desc, case["id"], type(exc).__name__, exc)
                )
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((tid, patch_va, desc, killed_by))
    require(fault_kills == 0, "expected fault_kills == 0, got %d" % fault_kills)

    # Isolated Rust mutants.
    rust_killed = run_rust_mutants()

    # Deterministic verification report.
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (x86_115 + GNU readelf -wf)" % (len(EXACT_FDES), len(EXACT_FDES)))
    print("triplet_diffs: B_vs_A=(163 branch, 6 jtable, 2 loc, 3 callee, 54 same_rip, 0 disp) "
          "B_vs_C=(163 branch, 42 disp_+0xb70, 6 jtable, 1 callee, 56 same_rip)")
    print("direct_callers: A=0x24e626e(0x24e61b0) B=0x5b35b43(0x5b359e0) C=0x5b3cf53(0x5b3cdf0)")
    print("relative_slots: %d/%d verified; locations: %d/%d verified; rodata: %d/%d verified; jtables: 3/3 identical"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(PINNED_LOCATIONS), len(PINNED_LOCATIONS),
             len(PINNED_RODATA), len(PINNED_RODATA)))
    print("vectors: %d (executed on all 3 triplets = %d runs), total_steps=%d, sha256=%s"
          % (len(results), len(results) * 3, total_steps, vectors_sha))
    print("out_poison_independence: %d/%d runs identical across 0xA5/0x00/0xCC" % (len(results) * 3, len(results) * 3))
    for tid in ("A", "B", "C"):
        r_hit, total_i, n_pad, n_unwind, n_oob, n_dead = triplet_cov[tid]
        print("triplet_coverage: %s %#x %d/%d reachable (100.0%%), %d/%d total insns (6680 B; %d pad, %d unwind, %d oob_panic, %d dead_artifact)"
              % (tid, TRIPLETS[tid]["entry"], r_hit, r_hit, r_hit, total_i, n_pad, n_unwind, n_oob, n_dead))
    for entry, (start, end, name) in EXACT_FDES.items():
        if entry in (FN_TRIPLET_A, FN_TRIPLET_B, FN_TRIPLET_C):
            continue
        hit = sum(1 for va in seen_all if start <= va < end)
        print("helper_coverage: %#x %s %d/%d insns (%d B)" % (entry, name, hit, insn_counts[entry], end - start))
    print("elf_mutants: %d/%d KILLED, fault_kills=%d, objdump_verified=%d/%d"
          % (len(elf_killed), len(ELF_MUTANTS), fault_kills, objdump_verified, len(ELF_MUTANTS)))
    for tid, patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %s %#x KILLED by %s (%s)" % (tid, patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
