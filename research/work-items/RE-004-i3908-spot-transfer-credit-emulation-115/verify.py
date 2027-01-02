#!/usr/bin/env python3
"""RE-004 #3908: Offline #115 emulation & differential verification of the Spot
Token Transfer Credit Execution Body 0x2c01920..0x2c02dc9 (5,289 B, 1,088 insns).

Target binary: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, never executed).
Interprets pinned #115 bytes offline via `tools/x86_115.py` with only allocator/libc/panic/
overflow/Once runtime slots, the L2 book mid-price leaf (`0x38d2790`), and the external L2
orderbook IOC sell engine (`0x2bedf20`) hooked. All domain arithmetic, balance/record/pending/
burn mutations, decimal conversions, tick rounding, and synthetic tx-hash helpers execute
natively from #115 machine code.

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu research/work-items/RE-004-i3908-spot-transfer-credit-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import os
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

# Local packet-only decoder extension for `66 0F 12 /r` (`movlpd m64, xmm` at 0x2c02926),
# leaving `tools/x86_115.py` completely unchanged.
_ORIG_DECODE = x.decode


def _decode_with_movlpd(read, va):
    window = read(va, 4)
    if len(window) >= 3 and window[0] == 0x66 and window[1] == 0x0F and window[2] == 0x12:
        inner = _ORIG_DECODE(read, va + 1)
        return x.Insn(va, inner.size + 1, "movlps", inner.a, inner.b, width=8)
    return _ORIG_DECODE(read, va)


x.decode = _decode_with_movlpd

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_REL = pathlib.Path("artifacts/node/115/hl-node")
CRATE_DIR = ROOT / "src" / "node115-assets"
VECTORS_PATH = HERE / "vectors.jsonl"

U64_MAX = (1 << 64) - 1
I64_MIN_U64 = 1 << 63
I64_MAX = (1 << 63) - 1
I64_MIN = -(1 << 63)

# Entry point & native helper FDEs verified against both tools/x86_115.py and GNU readelf -wf.
FN_TARGET = 0x2C01920
FN_TRANSFER_BETWEEN = 0x2BFD0C0
FN_RELEASE_PENDING = 0x2C01570
FN_EMIT_ACTIVATION_GAS = 0x2C03090
FN_DROP_ERROR = 0x2C94F00
FN_SLIPPAGE_LIMIT_PX = 0x2891CB0
FN_PX_TICK_SIZE = 0x2892150
FN_FIXED_TICK = 0x3D1A200
FN_ROUND_F64 = 0x63EFE40
FN_UDIVTI3 = 0x63EFEC0
FN_USDC_NTL_TO_WEI = 0x4217E60
FN_WEI_TO_USDC_NTL = 0x434F790
FN_WEI_TO_SZ_LOTS = 0x434F580
FN_WEI_TIMES_PX = 0x434F660
FN_QUOTE_UNIT_PX = 0x3C49360
FN_TRY_HOLD = 0x3BF4B00
FN_APPLY_DELTA = 0x3BFA910
FN_TRY_ESCROW = 0x3BFAC10
FN_RATE_LIMITER = 0x420BDC0
FN_BURN_SYSTEM_EE = 0x3BFC100
FN_BURN_USER = 0x3BFA340
FN_SPOT_USER_STATE = 0x3BF4C30
FN_USER_BALANCE = 0x3C00800
FN_RECORD_ACCRUAL = 0x2A8A8E0
FN_DROP_LEDGER = 0x3FBB2A0
FN_TOKEN_NAME = 0x421B2E0
FN_TOKEN_OUTCOME = 0x3C087B0
FN_SYNTH_TX_HASH = 0x421DC00
FN_BURNED_ENTRY = 0x3CD0DA0
FN_BURNED_OR_DEFAULT = 0x3F14F20
FN_DEQUE_BSEARCH_U8 = 0x4556D70
FN_DEQUE_BSEARCH_BAL = 0x45584B0
FN_SPOT_USERS_GET = 0x4716CC0
FN_MARK_PX_NON_USDC = 0x3BF61D0
FN_SPOT_MID_PX = 0x3C11570
FN_NODE_TAG_LAZY = 0x1560A40
FN_IOC_SELL_EXT = 0x2BEDF20
FN_BOOK_MID_LEAF = 0x38D2790

EXACT_FDES = {
    FN_TARGET: (0x2C01920, 0x2C02DC9, "spot_transfer_credit"),
    FN_TRANSFER_BETWEEN: (0x2BFD0C0, 0x2BFD357, "transfer_between_users"),
    FN_RELEASE_PENDING: (0x2C01570, 0x2C01919, "release_pending_balances"),
    FN_EMIT_ACTIVATION_GAS: (0x2C03090, 0x2C032B8, "emit_activation_gas_and_fee_f64"),
    FN_DROP_ERROR: (0x2C94F00, 0x2C9524A, "drop_in_place_error"),
    FN_SLIPPAGE_LIMIT_PX: (0x2891CB0, 0x2891DF6, "spot_slippage_limit_px"),
    FN_PX_TICK_SIZE: (0x2892150, 0x28923F0, "spot_px_tick_size"),
    FN_FIXED_TICK: (0x3D1A200, 0x3D1A2B4, "spot_fixed_tick_override"),
    FN_ROUND_F64: (0x63EFE40, 0x63EFEB1, "round_ties_away_f64"),
    FN_USDC_NTL_TO_WEI: (0x4217E60, 0x4217F8B, "usdc_ntl_x100_to_wei"),
    FN_WEI_TO_USDC_NTL: (0x434F790, 0x434F901, "wei_to_usdc_ntl"),
    FN_WEI_TO_SZ_LOTS: (0x434F580, 0x434F65C, "wei_to_sz_lots"),
    FN_WEI_TIMES_PX: (0x434F660, 0x434F789, "wei_times_px_div_scale"),
    FN_QUOTE_UNIT_PX: (0x3C49360, 0x3C49433, "quote_token_unit_px"),
    FN_TRY_HOLD: (0x3BF4B00, 0x3BF4C25, "spot_try_hold"),
    FN_APPLY_DELTA: (0x3BFA910, 0x3BFAC09, "spot_apply_balance_delta"),
    FN_TRY_ESCROW: (0x3BFAC10, 0x3BFAEBA, "spot_try_escrow_pending"),
    FN_RATE_LIMITER: (0x420BDC0, 0x420BFAB, "pending_rate_limiter_allow"),
    FN_BURN_SYSTEM_EE: (0x3BFC100, 0x3BFC378, "burn_system_ee_balance"),
    FN_BURN_USER: (0x3BFA340, 0x3BFA3F4, "burn_user_balance"),
    FN_SPOT_USER_STATE: (0x3BF4C30, 0x3BF4CA2, "spot_user_state"),
    FN_USER_BALANCE: (0x3C00800, 0x3C008FD, "user_balance_of_token"),
    FN_RECORD_ACCRUAL: (0x2A8A8E0, 0x2A8AA69, "accrue_user_record"),
    FN_DROP_LEDGER: (0x3FBB2A0, 0x3FBB420, "drop_ledger_update"),
    FN_TOKEN_NAME: (0x421B2E0, 0x421B42B, "token_display_name"),
    FN_TOKEN_OUTCOME: (0x3C087B0, 0x3C08902, "token_outcome_lookup"),
    FN_SYNTH_TX_HASH: (0x421DC00, 0x421E171, "synthetic_tx_hash"),
    FN_BURNED_ENTRY: (0x3CD0DA0, 0x3CD1183, "burned_map_entry"),
    FN_BURNED_OR_DEFAULT: (0x3F14F20, 0x3F14FEE, "burned_map_or_default"),
    FN_DEQUE_BSEARCH_U8: (0x4556D70, 0x4556E91, "deque_bsearch_u8"),
    FN_DEQUE_BSEARCH_BAL: (0x45584B0, 0x45585D1, "deque_bsearch_balance"),
    FN_SPOT_USERS_GET: (0x4716CC0, 0x4716D8D, "spot_users_indexmap_get"),
    FN_MARK_PX_NON_USDC: (0x3BF61D0, 0x3BF6514, "spot_mark_px_if_not_usdc"),
    FN_SPOT_MID_PX: (0x3C11570, 0x3C118D7, "spot_mid_px"),
    FN_NODE_TAG_LAZY: (0x1560A40, 0x1560AAB, "node_name_lazy"),
}

# Pinned RELATIVE GOT slots referenced by 0x2c01920 and its native helpers.
RELATIVE_SLOTS = {
    0x64E7168: FN_QUOTE_UNIT_PX,
    0x64E7A58: FN_TRY_ESCROW,
    0x64E5AF8: FN_TRY_HOLD,
    0x64E78D0: FN_MARK_PX_NON_USDC,
    0x64E71B8: FN_WEI_TO_USDC_NTL,
    0x64E78E0: FN_BURN_SYSTEM_EE,
    0x64E7A60: FN_BURN_USER,
    0x64E5050: FN_TOKEN_NAME,
    0x64E6AD0: FN_DROP_LEDGER,
    0x64E4EF0: FN_WEI_TO_SZ_LOTS,
    0x64E0B20: FN_NODE_TAG_LAZY,
    0x64E77F8: FN_SPOT_USER_STATE,
    0x64E7800: FN_USER_BALANCE,
    0x64E5130: FN_RATE_LIMITER,
    0x64E4E90: FN_SPOT_MID_PX,
    0x64E5A60: FN_TOKEN_OUTCOME,
    0x64E6A78: FN_FIXED_TICK,
    0x64E1890: FN_ROUND_F64,
    0x64DFAF8: FN_UDIVTI3,
    0x64E9558: FN_BOOK_MID_LEAF,
    0x64E4EA8: 0x4524E40,  # overflow report
    0x64DF480: 0x6355830,  # __rust_alloc
    0x64DF490: 0x141E251,  # handle_alloc_error
    0x64DF498: 0x141E264,  # handle_alloc_error_2
    0x64DF4A0: 0x635DE30,  # __rust_dealloc
    0x64DF588: 0x635A7A0,  # __rust_realloc
    0x64DF620: 0x1680CBF,  # panic_bounds_check
    0x64DF6A0: 0x1680C30,  # Result::unwrap_failed
    0x64DF830: 0x1680C10,  # Option::unwrap_failed
    0x64DF848: 0x1681E40,  # panic_const_sub_overflow
    0x64DF9F0: 0x5C87D50,  # Once::call
}

PINNED_LOCATIONS = {
    0x644D6C0: ("l1/src/qtys/mod.rs", 847, 1),
    0x6476678: ("l1/src/spot_meta.rs", 590, 25),
    0x64768D8: ("l1/src/spot_meta.rs", 119, 33),
    0x6476A18: ("l1/src/spot_meta.rs", 1074, 69),
    0x6476A30: ("l1/src/spot_meta.rs", 1055, 9),
    0x6476A48: ("l1/src/spot_meta.rs", 1206, 57),
    0x6476B48: ("library/std/src/sync/once.rs", 219, 20),
    0x6487460: ("l1/src/qtys/mod.rs", 835, 1),
    0x6487478: ("l1/src/qtys/impl_wei.rs", 6, 1),
    0x6493A00: ("l1/src/qtys/impl_ntl.rs", 683, 1),
}

def _decimal_divisors_256():
    vals = [1.0] * 256
    for i in range(1, 256):
        vals[i] = vals[i - 1] * 10.0
    return struct.pack("<256d", *vals)


PINNED_RODATA = {
    0x450F10: bytes.fromhex("ee" * 16),
    0x458420: bytes.fromhex("00" * 26 + "dead" + "00" * 4),
    0x4593E0: struct.pack("<d", 0.1),
    0x459F10: b"HYPE",
    0x60E2A0: bytes.fromhex("00" * 18 + "dead"),
    0x451CE0: struct.pack("<2d", 0.0, 1_000_000.0),
    0x7CAB68: _decimal_divisors_256(),
}

LOC_SITE_NAMES = {
    0x6487460: ("WeiAdd", "UnsignedAdd"),
    0x6487478: ("HoldSub", "UnsignedSub"),
    0x6493A00: ("RecordAccrualAdd", "SignedAdd"),
}

LOC_ERR_NAMES = {
    0x64768D8: "OptionUnwrapSpotMeta119",
    0x6476678: "BoundsCheckSpotMeta590",
    0x644D6C0: "ResultUnwrapQtys847",
    0x6476A48: "OptionUnwrapSpotMeta1206",
    0x6476A18: "OptionUnwrapSpotMeta1074",
    0x6476A30: "SubOverflowSpotMeta1055",
    0x6476690: "DebitUnderflow",
}

SYSTEM_EE_HEX = "ee" * 20
BURN_DEAD_HEX = "00" * 18 + "dead"
ALICE_HEX = "aa" * 20
BOB_HEX = "bb" * 20
CAROL_HEX = "cc" * 20

# Synthetic GOT hook marks (outside ELF file-backed sections).
M_ALLOC = x.MARK_BASE + 0x10
M_ALLOC_ERR = x.MARK_BASE + 0x20
M_DEALLOC = x.MARK_BASE + 0x30
M_REALLOC = x.MARK_BASE + 0x40
M_MEMCPY = x.MARK_BASE + 0x50
M_MEMMOVE = x.MARK_BASE + 0x60
M_MEMSET = x.MARK_BASE + 0x70
M_BCMP = x.MARK_BASE + 0x80
M_MEMCMP = x.MARK_BASE + 0x90
M_REPORT = x.MARK_BASE + 0xA0
M_UNWRAP_OPT = x.MARK_BASE + 0xB0
M_UNWRAP_RES = x.MARK_BASE + 0xC0
M_BOUNDS = x.MARK_BASE + 0xD0
M_SUB_OVF = x.MARK_BASE + 0xE0
M_ONCE = x.MARK_BASE + 0xF0
M_BOOK_MID = x.MARK_BASE + 0x100
M_PANIC_STR = x.MARK_BASE + 0x110

SLOT_TO_MARK = {
    0x64DF480: M_ALLOC,
    0x64DF490: M_ALLOC_ERR,
    0x64DF498: M_ALLOC_ERR,
    0x64DF4A0: M_DEALLOC,
    0x64DF588: M_REALLOC,
    0x64DF508: M_MEMCPY,
    0x64DF568: M_MEMMOVE,
    0x64DF510: M_MEMSET,
    0x64DF9F8: M_BCMP,
    0x64DFB50: M_MEMCMP,
    0x64E4EA8: M_REPORT,
    0x64DF830: M_UNWRAP_OPT,
    0x64DF6A0: M_UNWRAP_RES,
    0x64DF620: M_BOUNDS,
    0x64DF848: M_SUB_OVF,
    0x64DF770: M_PANIC_STR,
    0x64DF9F0: M_ONCE,
    0x64E9558: M_BOOK_MID,
}

# Surgical 1-byte GNU-objdump-verified ELF mutants (all killed PURELY SEMANTICALLY — fault_kills=0).
# (name, insn_va, expected_insn_hex, patch_va, old_byte, new_byte, description)
ELF_MUTANTS = [
    ("mut_route_mode_cmp_2_to_3", 0x2C0195E, "807a1002", 0x2C01961, 0x02, 0x03,
     "route_mode == 2 check changed to == 3"),
    ("mut_quote_status_cmp_1_to_0", 0x2C01A93, "803e01", 0x2C01A95, 0x01, 0x00,
     "Phase-1 quote_token_to_status != 1 check changed to != 0"),
    ("mut_fee_scale_100_to_99", 0x2C01B0B, "486bfa64", 0x2C01B0E, 0x64, 0x63,
     "Phase-1 fee_ntl * 100 multiplier changed to * 99"),
    ("mut_fee_vs_amount_ja_to_jae", 0x2C01B33, "0f87cb000000", 0x2C01B34, 0x87, 0x83,
     "Phase-1 fee_wei > amount_wei changed to >="),
    ("mut_mark_flag_store_1_to_0", 0x2C01E00, "c6403e01", 0x2C01E03, 0x01, 0x00,
     "records[dest].mark = 1 store changed to 0"),
    ("mut_transfer_kind_accrual_2_to_3", 0x2C01E47, "83bc248801000002", 0x2C01E4E, 0x02, 0x03,
     "Phase-2 transfer_kind > 2 accrual gate changed to > 3"),
    ("mut_direct_burn_purr_id_1_to_2", 0x2C01FA5, "4983fe01", 0x2C01FA8, 0x01, 0x02,
     "direct fee burn PURR token == 1 exemption changed to == 2"),
    ("mut_direct_burn_hype_len_4_to_5", 0x2C02608, "48837c084004", 0x2C0260D, 0x04, 0x05,
     "direct fee burn HYPE len == 4 exemption changed to == 5"),
    ("mut_direct_burn_cap_cmovae_to_cmovb", 0x2C02632, "480f43d0", 0x2C02634, 0x43, 0x42,
     "direct fee burn 10^16 cap cmovae changed to cmovb"),
    ("mut_conv_usdc_status_cmp_1_to_0", 0x2C021F7, "803f01", 0x2C021F9, 0x01, 0x00,
     "conversion-path USDC status != 1 changed to != 0"),
    ("mut_conv_slippage_is_sell_1_to_0", 0x2C02298, "ba01000000", 0x2C02299, 0x01, 0x00,
     "conversion limit_px is_sell=1 changed to is_sell=0 (buy)"),
    ("mut_conv_order_sz_min_cmovb_to_cmova", 0x2C02A43, "480f42e8", 0x2C02A45, 0x42, 0x47,
     "conversion order_sz = min(sell_sz, max_sz) cmovb changed to cmova"),
    ("mut_conv_usdc_enough_setae_to_seta", 0x2C02B68, "0f93c0", 0x2C02B69, 0x93, 0x97,
     "conversion usdc_after >= fee_usdc_wei setae changed to seta"),
    ("mut_surplus_kind_cmp_3_to_4", 0x2C02748, "83bc248801000003", 0x2C0274F, 0x03, 0x04,
     "surplus SpotTransfer event transfer_kind == 3 changed to == 4"),
    ("mut_surplus_chain_tag_1_to_2", 0x2C027F0, "833801", 0x2C027F2, 0x01, 0x02,
     "surplus SpotTransfer tx_hash chain_tag == 1 changed to == 2"),
    ("mut_spent_token_sat_sub_cmovae_to_cmovb", 0x2C029F0, "480f43d0", 0x2C029F2, 0x43, 0x42,
     "spent_token_wei saturating_sub cmovae changed to cmovb"),
]

# Isolated Rust surgical mutants applied to a temp copy of src/node115-assets/src/spot_transfer_credit.rs.
RUST_MUTANTS = [
    ("route_mode_3",
     "let is_mode2 = req.route_mode == 2;",
     "let is_mode2 = req.route_mode == 3;"),
    ("quote_status_allow_1",
     "matches!(state.quote_token_to_status.get(&token), Some(&st) if st != 1)",
     "matches!(state.quote_token_to_status.get(&token), Some(&st) if st == 1)"),
    ("fee_strict_lt_amount",
     "if fee_wei <= req.amount_wei {",
     "if fee_wei < req.amount_wei {"),
    ("skip_mark_record_flag",
     "if is_mode2 && req.mark_record_flag {",
     "if false && is_mode2 && req.mark_record_flag {"),
    ("transfer_kind_accrual_ge_2",
     "if req.transfer_kind > 2 {",
     "if req.transfer_kind >= 2 {"),
    ("skip_purr_uncapped",
     "let uncapped = if token == PURR_TOKEN_ID {",
     "let uncapped = if token == 999_999 {"),
    ("skip_hype_uncapped",
     "row.name.as_bytes() == b\"HYPE\"",
     "row.name.as_bytes() == b\"NOPE\""),
    ("cap_halved",
     "pub const NON_PURR_HYPE_NOTIONAL_CAP: u64 = 0x0023_86f2_6fc1_0000;",
     "pub const NON_PURR_HYPE_NOTIONAL_CAP: u64 = 0x0010_0000_0000_0000;"),
    ("slippage_buy_not_sell",
     "let limit_px = spot_slippage_limit_px(\n                        state,\n                        spot_idx,\n                        true,",
     "let limit_px = spot_slippage_limit_px(\n                        state,\n                        spot_idx,\n                        false,"),
    ("sell_sz_floor_not_ceil",
     "let sell_sz = fee_ntl_x100.div_ceil(limit_px);",
     "let sell_sz = fee_ntl_x100 / limit_px;"),
    ("usdc_after_strict_gt",
     "if usdc_after >= fee_usdc_wei {",
     "if usdc_after > fee_usdc_wei {"),
    ("surplus_kind_neq_3",
     "&& req.transfer_kind == 3\n            && surplus_usdc_wei != 0",
     "&& req.transfer_kind == 4\n            && surplus_usdc_wei != 0"),
    ("skip_burn_system_ee",
     "if user_token_total(state, SYSTEM_CONVERSION_USER, req.token) != 0 {",
     "if false && user_token_total(state, SYSTEM_CONVERSION_USER, req.token) != 0 {"),
    ("record_accrual_div_wrong",
     "pub const RECORD_ACCRUAL_DIVISOR: i64 = 10_000;",
     "pub const RECORD_ACCRUAL_DIVISOR: i64 = 1_000;"),
]


def require(cond, msg):
    if type(cond) is not bool:
        raise TypeError("require() condition must be bool, got %s: %r" % (type(cond).__name__, cond))
    if type(msg) is not str or not msg:
        raise TypeError("require() message must be non-empty str")
    if not cond:
        raise AssertionError(msg)


def raw_bytes(image, va, n):
    require(n >= 0, "raw_bytes count must be non-negative")
    at = image.offset(va)
    return bytes(image.blob[at : at + n])


def f64_hex(val):
    return "0x%016x" % struct.unpack("<Q", struct.pack("<d", float(val)))[0]


def u64_to_i64(v):
    v &= U64_MAX
    return v - (1 << 64) if v >> 63 else v


class Diverge(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


class BumpAlloc:
    def __init__(self, base, limit):
        self.base = base
        self.next = base
        self.limit = limit

    def alloc(self, size, align=8):
        pos = (self.next + align - 1) & ~(align - 1)
        end = pos + max(size, 1)
        require(end <= self.limit, "arena overflow: %#x > %#x" % (end, self.limit))
        self.next = end
        return pos


# ---------------------------------------------------------------------------
# Writable overlay memory (supports writable .data LazyLocks + dynamic heap)
# ---------------------------------------------------------------------------
DATA_LAZY_ADDRS = (
    (0x64FD958, 0x58),  # default SpotUserState LazyLock + Once state at 0x64FD9A8
    (0x64F01C0, 0x20),  # NODE_NAME LazyLock + Once state at 0x64F01D8
)


def make_writable_data(mem, image, reset_lazy_user=False, reset_lazy_node=False):
    regions = []
    for base_va, sz in DATA_LAZY_ADDRS:
        off = image.offset(base_va)
        regions.append((base_va, base_va + sz, bytearray(image.blob[off : off + sz])))
    orig_locate = mem.locate

    def locate_with_data(addr, count):
        for lo, hi, buf in regions:
            if lo <= addr and addr + count <= hi:
                return buf, addr - lo
        return orig_locate(addr, count)

    mem.locate = locate_with_data
    # State bytes: 0x64FD9A8 = 3 means uninitialized, 0 means initialized.
    if not reset_lazy_user:
        # Pre-initialize 0x64FD958 to empty SpotUserState (0x3d25c00 layout) and set state=0
        mem.write(0x64FD958 + 0x00, 8, 0)
        mem.write(0x64FD958 + 0x08, 8, 8)
        mem.put_bytes(0x64FD958 + 0x10, b"\x00" * 0x10)
        mem.write(0x64FD958 + 0x20, 8, 0)
        mem.write(0x64FD958 + 0x28, 8, 8)
        mem.put_bytes(0x64FD958 + 0x30, b"\x00" * 0x20)
        mem.write(0x64FD9A8, 4, 0)
    else:
        mem.write(0x64FD958, 8, 0x3D25C00)
        mem.write(0x64FD9A8, 4, 3)

    if not reset_lazy_node:
        mem.put_bytes(0x64F01C0, b"\x00" * 0x18)
        mem.write(0x64F01D8, 4, 0)
    else:
        mem.put_bytes(0x64F01C0, b"\x00" * 0x18)
        mem.write(0x64F01D8, 4, 3)


def run_siphash_addr(image, fn_va, k0, k1, addr_bytes):
    m = x.Machine(image)
    m.real = frozenset(image.starts)
    m.memory.reset(0x100)
    p = x.HEAP_BASE + 0x20
    m.memory.put_bytes(p, addr_bytes)
    return m.run(fn_va, {x.RDI: k0, x.RSI: k1, x.RDX: p})


def run_siphash_u64(image, k0, k1, key):
    m = x.Machine(image)
    m.real = frozenset(image.starts)
    m.memory.reset(0x100)
    return m.run(0x47172C0, {x.RDI: k0, x.RSI: k1, x.RDX: key})


def build_hashbrown_table(mem, alloc, hashes, buckets=16):
    """Build a valid hashbrown::RawTable<usize> with `buckets` slots (power of 2 >= 16)."""
    mask = buckets - 1
    ctrl_bytes = bytearray([0xFF] * (buckets + 16))
    indices = [0] * buckets
    for idx, h in enumerate(hashes):
        h2 = (h >> 57) & 0x7F
        pos = h & mask
        while ctrl_bytes[pos] != 0xFF:
            pos = (pos + 1) & mask
        ctrl_bytes[pos] = h2
        if pos < 16:
            ctrl_bytes[buckets + pos] = h2
        indices[pos] = idx
    # Layout: indices live BEFORE ctrl pointer (`ctrl - 8*(pos+1)`), ctrl starts at 16-byte aligned base.
    block = alloc.alloc(buckets * 8 + buckets + 16, align=16)
    ctrl_ptr = block + buckets * 8
    for pos, idx in enumerate(indices):
        mem.write(ctrl_ptr - 8 * (pos + 1), 8, idx)
    mem.put_bytes(ctrl_ptr, bytes(ctrl_bytes))
    growth_left = (buckets * 7 // 8) - len(hashes)
    return ctrl_ptr, mask, growth_left, len(hashes)


# ---------------------------------------------------------------------------
# HybridMap / BTree / VecDeque builders (supporting height-0 & height-1 B-trees
# and wrapped VecDeques with head != 0)
# ---------------------------------------------------------------------------
def build_u64_u8_map(mem, alloc, items, layout="deque", head=0):
    """Build HybridMap<u64, u8> (quote_token_to_status at exchange+0x378).
    Returns 4 qwords (cap/tag, ptr/root, head/height, len).
    """
    rows = sorted((int(k), int(v)) for k, v in items.items())
    if layout == "deque":
        n = len(rows)
        if n == 0:
            return (0, 8, 0, 0)
        cap = max(n + head, 4)
        buf = alloc.alloc(cap * 16, align=8)
        for i, (k, v) in enumerate(rows):
            slot = (head + i) % cap
            mem.write(buf + slot * 16 + 0, 8, k)
            mem.write(buf + slot * 16 + 8, 1, v)
        return (cap, buf, head, n)

    # B-tree layout (leaf: parent@0, keys[11]@8 (u64), vals[11]@0x60? Wait: check 0x2c019eb!)
    # Check 0x2c019eb..0x2c01a4a:
    #   len: u16 at +0x62
    #   keys: [u64; 11] at +0x08 (accessed as 0x10(rax, rdx, 8) starting rdx=-1 -> +0x08 + 8*i)
    #   vals: [u8; 11] at +0x64! (lea 0x63(%rax),%rsi; inc %rsi before compare -> +0x64 + i!)
    #   edges: [*mut Node; 12] at +0x70
    if len(rows) == 0:
        return (I64_MIN_U64, 0, 0, 0)

    def make_leaf(chunk, parent=0, parent_idx=0):
        node = alloc.alloc(0x70, align=8)
        mem.put_bytes(node, b"\x00" * 0x70)
        mem.write(node + 0x00, 8, parent)
        mem.write(node + 0x60, 2, parent_idx)
        mem.write(node + 0x62, 2, len(chunk))
        for i, (k, v) in enumerate(chunk):
            mem.write(node + 0x08 + 8 * i, 8, k)
            mem.write(node + 0x64 + i, 1, v)
        return node

    if layout == "btree_h0" or len(rows) <= 1:
        root = make_leaf(rows)
        return (I64_MIN_U64, root, 0, len(rows))

    # Height-1 B-tree: split around middle element
    mid = len(rows) // 2
    left_rows = rows[:mid]
    sep_k, sep_v = rows[mid]
    right_rows = rows[mid + 1 :]
    root = alloc.alloc(0xD0, align=8)
    mem.put_bytes(root, b"\x00" * 0xD0)
    left_leaf = make_leaf(left_rows, parent=root, parent_idx=0)
    right_leaf = make_leaf(right_rows, parent=root, parent_idx=1)
    mem.write(root + 0x62, 2, 1)
    mem.write(root + 0x08, 8, sep_k)
    mem.write(root + 0x64, 1, sep_v)
    mem.write(root + 0x70, 8, left_leaf)
    mem.write(root + 0x78, 8, right_leaf)
    return (I64_MIN_U64, root, 1, len(rows))


def build_bal_map(mem, alloc, items, layout="deque", head=0):
    """Build HybridMap<u64, (total, hold, entry_ntl)> for one spot user.
    Leaf layout (verified at 0x2c01cf0, 0x3c00830):
      +0x00: parent ptr (8B)
      +0x08..+0x60: keys [u64; 11]
      +0x60..+0x168: vals [(u64, u64, u64); 11] (24B each; accessed as rax - rdi + 0x48 where rdi=-24*(i+1) -> +0x60+24*i)
      +0x168: parent_idx (u16), +0x16a: len (u16)
      +0x170..+0x1d0: edges [*mut Node; 12] (for internal nodes)
    """
    rows = sorted((int(k), tuple(v)) for k, v in items.items())
    if layout == "deque":
        n = len(rows)
        if n == 0:
            return (0, 8, 0, 0)
        cap = max(n + head, 4)
        buf = alloc.alloc(cap * 32, align=8)
        for i, (k, (tot, hld, ent)) in enumerate(rows):
            slot = (head + i) % cap
            mem.put_bytes(buf + slot * 32, struct.pack("<QQQQ", k, tot, hld, ent))
        return (cap, buf, head, n)

    if len(rows) == 0:
        return (I64_MIN_U64, 0, 0, 0)

    def make_leaf(chunk, parent=0, parent_idx=0):
        node = alloc.alloc(0x170, align=8)
        mem.put_bytes(node, b"\x00" * 0x170)
        mem.write(node + 0x00, 8, parent)
        mem.write(node + 0x168, 2, parent_idx)
        mem.write(node + 0x16A, 2, len(chunk))
        for i, (k, (tot, hld, ent)) in enumerate(chunk):
            mem.write(node + 0x08 + 8 * i, 8, k)
            mem.put_bytes(node + 0x60 + 24 * i, struct.pack("<QQQ", tot, hld, ent))
        return node

    if layout == "btree_h0" and len(rows) <= 11:
        root = make_leaf(rows)
        return (I64_MIN_U64, root, 0, len(rows))

    # Height-1 B-tree supporting up to 11*12 + 11 = 143 entries (e.g. 32+ entries that stay B-tree!)
    # Split into chunks of up to 8 separated by single pivot keys in root.
    children = []
    pivots = []
    pos = 0
    chunk_sz = max(1, min(8, (len(rows) - 1) // 2)) if len(rows) <= 16 else 8
    while pos < len(rows):
        rem = len(rows) - pos
        if rem <= 11 and (len(pivots) > 0 or rem <= 1):
            children.append(rows[pos:])
            break
        take = min(chunk_sz, rem - 2) if rem > 2 else 1
        children.append(rows[pos : pos + take])
        pos += take
        pivots.append(rows[pos])
        pos += 1
    require(1 <= len(pivots) <= 11 and len(children) == len(pivots) + 1, "bad btree split")
    root = alloc.alloc(0x1D0, align=8)
    mem.put_bytes(root, b"\x00" * 0x1D0)
    mem.write(root + 0x16A, 2, len(pivots))
    for i, (k, (tot, hld, ent)) in enumerate(pivots):
        mem.write(root + 0x08 + 8 * i, 8, k)
        mem.put_bytes(root + 0x60 + 24 * i, struct.pack("<QQQ", tot, hld, ent))
    for i, ch in enumerate(children):
        leaf = make_leaf(ch, parent=root, parent_idx=i)
        mem.write(root + 0x170 + 8 * i, 8, leaf)
    return (I64_MIN_U64, root, 1, len(rows))


def build_u64_u64_map(mem, alloc, items, layout="deque"):
    """Build HybridMap<u64, u64> (burned at +0x5b0, or inner pending map).
    Leaf layout (verified at 0x3cd1063, 0x3f14f79, 0x2c01722):
      +0x00: parent (8B), +0x08..+0x60: keys [u64; 11], +0x60..+0xb8: vals [u64; 11],
      +0xb8: parent_idx (u16), +0xba: len (u16), +0xc0..+0x120: edges [12]
    """
    rows = sorted((int(k), int(v)) for k, v in items.items())
    if layout == "deque":
        n = len(rows)
        if n == 0:
            return (0, 8, 0, 0)
        cap = max(n, 4)
        buf = alloc.alloc(cap * 16, align=8)
        for i, (k, v) in enumerate(rows):
            mem.put_bytes(buf + i * 16, struct.pack("<QQ", k, v))
        return (cap, buf, 0, n)

    if len(rows) == 0:
        return (I64_MIN_U64, 0, 0, 0)
    require(len(rows) <= 11, "u64->u64 btree leaf > 11")
    leaf = alloc.alloc(0xC0, align=8)
    mem.put_bytes(leaf, b"\x00" * 0xC0)
    mem.write(leaf + 0xBA, 2, len(rows))
    for i, (k, v) in enumerate(rows):
        mem.write(leaf + 0x08 + 8 * i, 8, k)
        mem.write(leaf + 0x60 + 8 * i, 8, v)
    return (I64_MIN_U64, leaf, 0, len(rows))


def build_pending_map(mem, alloc, pending_dict, inner_layout="deque"):
    """Build HybridMap<[u8; 20], HybridMap<u64, u64>> at exchange+0x5d0 (VecDeque form, 0x38 B/entry)."""
    rows = sorted((bytes.fromhex(u), m) for u, m in pending_dict.items())
    n = len(rows)
    if n == 0:
        return (0, 8, 0, 0)
    cap = max(n, 4)
    buf = alloc.alloc(cap * 0x38, align=8)
    mem.put_bytes(buf, b"\x00" * (cap * 0x38))
    for i, (u_bytes, inner) in enumerate(rows):
        entry = buf + i * 0x38
        mem.put_bytes(entry, u_bytes)
        q0, q1, q2, q3 = build_u64_u64_map(mem, alloc, inner, layout=inner_layout)
        mem.put_bytes(entry + 0x18, struct.pack("<QQQQ", q0, q1, q2, q3))
    return (cap, buf, 0, n)


# ---------------------------------------------------------------------------
# Readback helpers (extract final state from emulated #115 memory)
# ---------------------------------------------------------------------------
def read_u64_u64_map(mem, base_va):
    q0, q1, q2, q3 = struct.unpack("<QQQQ", mem.bytes_at(base_va, 32))
    out = {}
    if q0 != I64_MIN_U64:
        cap, buf, head, length = q0, q1, q2, q3
        for j in range(length):
            slot = (head + j) % cap
            k, v = struct.unpack("<QQ", mem.bytes_at(buf + slot * 16, 16))
            out[str(k)] = v
        return out
    root, height, length = q1, q2, q3
    if root == 0:
        return out

    def walk(node, h):
        n = mem.read(node + 0xBA, 2)
        for i in range(n):
            if h > 0:
                walk(mem.read(node + 0xC0 + 8 * i, 8), h - 1)
            k = mem.read(node + 0x08 + 8 * i, 8)
            v = mem.read(node + 0x60 + 8 * i, 8)
            out[str(k)] = v
        if h > 0:
            walk(mem.read(node + 0xC0 + 8 * n, 8), h - 1)

    walk(root, height)
    require(len(out) == length, "u64->u64 btree len mismatch")
    return out


def read_bal_map(mem, base_va):
    q0, q1, q2, q3 = struct.unpack("<QQQQ", mem.bytes_at(base_va, 32))
    out = {}
    if q0 != I64_MIN_U64:
        cap, buf, head, length = q0, q1, q2, q3
        for j in range(length):
            slot = (head + j) % cap
            k, tot, hld, ent = struct.unpack("<QQQQ", mem.bytes_at(buf + slot * 32, 32))
            out[str(k)] = [tot, hld, ent]
        return out
    root, height, length = q1, q2, q3
    if root == 0:
        return out

    def walk(node, h):
        n = mem.read(node + 0x16A, 2)
        for i in range(n):
            if h > 0:
                walk(mem.read(node + 0x170 + 8 * i, 8), h - 1)
            k = mem.read(node + 0x08 + 8 * i, 8)
            tot, hld, ent = struct.unpack("<QQQ", mem.bytes_at(node + 0x60 + 24 * i, 24))
            out[str(k)] = [tot, hld, ent]
        if h > 0:
            walk(mem.read(node + 0x170 + 8 * n, 8), h - 1)

    walk(root, height)
    require(len(out) == length, "balance btree len mismatch: %d vs %d" % (len(out), length))
    return out


def read_spot_users(mem, exch):
    ptr = mem.read(exch + 0x3F8, 8)
    length = mem.read(exch + 0x400, 8)
    out = {}
    for i in range(length):
        entry = ptr + 0x70 * i
        addr = mem.bytes_at(entry + 0x58, 20).hex()
        out[addr] = read_bal_map(mem, entry)
    return out


def read_records(mem, exch):
    ptr = mem.read(exch + 0x970, 8)
    length = mem.read(exch + 0x978, 8)
    out = {}
    for i in range(length):
        entry = ptr + 0x60 * i
        addr = mem.bytes_at(entry + 0x48, 20).hex()
        val_a = u64_to_i64(mem.read(entry + 0x18, 8))
        val_b = u64_to_i64(mem.read(entry + 0x20, 8))
        mark = bool(mem.read(entry + 0x46, 1))
        out[addr] = [val_a, val_b, mark]
    return out


def read_pending(mem, exch):
    q0, q1, q2, q3 = struct.unpack("<QQQQ", mem.bytes_at(exch + 0x5D0, 32))
    out = {}
    if q0 != I64_MIN_U64:
        cap, buf, head, length = q0, q1, q2, q3
        for j in range(length):
            slot = (head + j) % cap
            entry = buf + slot * 0x38
            addr = mem.bytes_at(entry, 20).hex()
            out[addr] = read_u64_u64_map(mem, entry + 0x18)
        return out
    raise AssertionError("unexpected BTree pending map in readback")


# ---------------------------------------------------------------------------
# Native x86-64 emulation harness for 0x2c01920
# ---------------------------------------------------------------------------
def collect_native_fdes(image):
    """Allow native execution of all non-hooked FDEs inside .text."""
    return frozenset(image.starts)


def emulate_case(image, case, patches=None, out_fill=0xA5):
    m = x.Machine(image)
    m.step_limit = 500_000
    m.real = collect_native_fdes(image) - {FN_IOC_SELL_EXT}
    if patches:
        m.patches.update(patches)

    mem = m.memory
    mem.reset(0x3F0000)
    alloc = BumpAlloc(x.HEAP_BASE + 0x1000, x.HEAP_BASE + 0x3E0000)
    dyn_alloc = BumpAlloc(x.HEAP_BASE + 0x1C0000, x.HEAP_BASE + 0x3D0000)
    dyn_sizes = {}

    st = case["state"]
    req = case["request"]
    opts = case.get("emu_opts", {})

    make_writable_data(
        mem,
        image,
        reset_lazy_user=bool(opts.get("reset_lazy_user", False)),
        reset_lazy_node=bool(opts.get("reset_lazy_node", False)),
    )

    # Populate statics with all RELATIVE relocations plus synthetic GOT marks.
    rel = image.relative()
    mem.statics.update(rel)
    mem.statics.update(SLOT_TO_MARK)

    # Allocate Exchange (`0x4400` bytes zeroed), OUT (32 B poisoned), REQ (0x70 B).
    exch = alloc.alloc(0x4400, align=16)
    mem.put_bytes(exch, b"\x00" * 0x4400)
    out_ptr = alloc.alloc(0x40, align=16)
    mem.put_bytes(out_ptr, bytes([out_fill]) * 0x40)
    req_ptr = alloc.alloc(0x80, align=16)
    mem.put_bytes(req_ptr, b"\x00" * 0x80)

    # Populate Exchange scalar headers.
    mem.write(exch + 0x00, 4, st["chain_tag"])
    mem.write(exch + 0x08, 8, st["round"])
    mem.write(exch + 0x28, 8, st["height"])
    mem.write(exch + 0x50, 8, st["nonce"])
    t_pd, t_sec, t_ns = st["time"]
    mem.put_bytes(exch + 0x60, struct.pack("<III", t_pd, t_sec, t_ns))
    mem.write(exch + 0x78, 1, 1 if st["has_nonce"] else 0)
    mem.write(exch + 0xB9A, 1, st["chain_mode"])

    # Option<usize> native_token at +0x80/+0x88.
    if st["native_token"] is not None:
        mem.write(exch + 0x80, 1, 1)
        mem.write(exch + 0x88, 8, st["native_token"])

    # Spot pairs at +0x98/+0xa0 (0x20 B each) and books at +0x3ad8 (+0x08 ptr, +0x10 len, 0x120 B each).
    pairs = st["spot_pairs"]
    if pairs:
        p_buf = alloc.alloc(len(pairs) * 0x20, align=8)
        b_buf = alloc.alloc(len(pairs) * 0x120, align=8)
        mem.put_bytes(b_buf, b"\x00" * (len(pairs) * 0x120))
        for i, p in enumerate(pairs):
            mem.write(p_buf + i * 0x20 + 0x00, 8, p["base"])
            mem.write(p_buf + i * 0x20 + 0x08, 8, p["quote"])
            mem.write(b_buf + i * 0x120 + 0x00, 8, p["mid_px"])
        mem.write(exch + 0x98, 8, p_buf)
        mem.write(exch + 0xA0, 8, len(pairs))
        mem.write(exch + 0x3AD8 + 0x08, 8, b_buf)
        mem.write(exch + 0x3AD8 + 0x10, 8, len(pairs))
    else:
        mem.write(exch + 0x98, 8, 8)
        mem.write(exch + 0x3AD8 + 0x08, 8, 8)

    # Tokens at +0xb0/+0xb8 (0x158 B each).
    tokens = st["tokens"]
    if tokens:
        t_buf = alloc.alloc(len(tokens) * 0x158, align=8)
        mem.put_bytes(t_buf, b"\x00" * (len(tokens) * 0x158))
        for i, tk in enumerate(tokens):
            row = t_buf + i * 0x158
            nb = tk["name"].encode("utf-8")
            if nb:
                np = alloc.alloc(len(nb), align=1)
                mem.put_bytes(np, nb)
                mem.write(row + 0x30, 8, len(nb))
                mem.write(row + 0x38, 8, np)
                mem.write(row + 0x40, 8, len(nb))
            else:
                mem.write(row + 0x38, 8, 1)
            mem.write(row + 0x48, 1, tk["sz_dec"])
            mem.write(row + 0x49, 1, tk["wei_dec"])
            sp = tk["spot_pairs"]
            if sp:
                spp = alloc.alloc(len(sp) * 8, align=8)
                for j, pidx in enumerate(sp):
                    mem.write(spp + 8 * j, 8, pidx)
                mem.write(row + 0x50, 8, len(sp))
                mem.write(row + 0x58, 8, spp)
                mem.write(row + 0x60, 8, len(sp))
            else:
                mem.write(row + 0x58, 8, 8)
        mem.write(exch + 0xB0, 8, t_buf)
        mem.write(exch + 0xB8, 8, len(tokens))
    else:
        mem.write(exch + 0xB0, 8, 8)

    # Fixed-tick tokens at spot_meta + 0x48 (exchange + 0xd8): IndexMap<u64, u64> (24 B/entry).
    ft_tokens = st["fixed_tick_tokens"]
    if ft_tokens:
        ft_k0, ft_k1 = 0x1122334455667788, 0x99AABBCCDDEEFF00
        ft_cap = max(len(ft_tokens), 8)
        ft_ent = alloc.alloc(ft_cap * 24, align=8)
        hashes = []
        for i, tok_id in enumerate(ft_tokens):
            h = run_siphash_u64(image, ft_k0, ft_k1, tok_id)
            hashes.append(h)
            mem.put_bytes(ft_ent + i * 24, struct.pack("<QQQ", h, tok_id, 0))
        ctrl, mask, gl, items_n = build_hashbrown_table(mem, alloc, hashes, buckets=16)
        base_ft = exch + 0x90 + 0x48
        mem.write(base_ft + 0x00, 8, ft_cap)
        mem.write(base_ft + 0x08, 8, ft_ent)
        mem.write(base_ft + 0x10, 8, len(ft_tokens))
        mem.write(base_ft + 0x18, 8, ctrl)
        mem.write(base_ft + 0x20, 8, mask)
        mem.write(base_ft + 0x28, 8, gl)
        mem.write(base_ft + 0x30, 8, items_n)
        mem.write(base_ft + 0x38, 8, ft_k0)
        mem.write(base_ft + 0x40, 8, ft_k1)

    # quote_token_to_status at +0x378.
    q_layout = opts.get("quote_layout", "deque")
    q_head = opts.get("quote_head", 0)
    q0, q1, q2, q3 = build_u64_u8_map(mem, alloc, st["quote_token_to_status"], layout=q_layout, head=q_head)
    mem.put_bytes(exch + 0x378, struct.pack("<QQQQ", q0, q1, q2, q3))

    # spot_users IndexMap at +0x3f0 (entries 0x70 B, key at +0x58).
    su_k0, su_k1 = 0x0102030405060708, 0x1112131415161718
    su_items = list(st["spot_users"].items())
    su_cap = max(len(su_items) + 4, 16)
    su_ent = alloc.alloc(su_cap * 0x70, align=8)
    mem.put_bytes(su_ent, b"\x00" * (su_cap * 0x70))
    su_hashes = []
    bal_layouts = opts.get("bal_layouts", {})
    bal_heads = opts.get("bal_heads", {})
    for i, (addr_hex, bal_dict) in enumerate(su_items):
        addr_b = bytes.fromhex(addr_hex)
        h = run_siphash_addr(image, 0x4717440, su_k0, su_k1, addr_b)
        su_hashes.append(h)
        entry = su_ent + i * 0x70
        bl = bal_layouts.get(addr_hex, "deque")
        bh = bal_heads.get(addr_hex, 0)
        b0, b1, b2, b3 = build_bal_map(mem, alloc, bal_dict, layout=bl, head=bh)
        mem.put_bytes(entry + 0x00, struct.pack("<QQQQ", b0, b1, b2, b3))
        mem.write(entry + 0x20, 8, 0)
        mem.write(entry + 0x28, 8, 8)
        mem.write(entry + 0x50, 8, h)
        mem.put_bytes(entry + 0x58, addr_b)
    su_ctrl, su_mask, su_gl, su_n = build_hashbrown_table(mem, alloc, su_hashes, buckets=16)
    mem.write(exch + 0x3F0, 8, su_cap)
    mem.write(exch + 0x3F8, 8, su_ent)
    mem.write(exch + 0x400, 8, len(su_items))
    mem.write(exch + 0x408, 8, su_ctrl)
    mem.write(exch + 0x410, 8, su_mask)
    mem.write(exch + 0x418, 8, su_gl)
    mem.write(exch + 0x420, 8, su_n)
    mem.write(exch + 0x428, 8, su_k0)
    mem.write(exch + 0x430, 8, su_k1)

    # burned map at +0x5b0.
    b_layout = opts.get("burned_layout", "deque")
    br0, br1, br2, br3 = build_u64_u64_map(mem, alloc, st["burned"], layout=b_layout)
    mem.put_bytes(exch + 0x5B0, struct.pack("<QQQQ", br0, br1, br2, br3))

    # pending_balances at +0x5d0.
    pend_inner_layout = opts.get("pending_inner_layout", "deque")
    pm0, pm1, pm2, pm3 = build_pending_map(mem, alloc, st["pending_balances"], inner_layout=pend_inner_layout)
    mem.put_bytes(exch + 0x5D0, struct.pack("<QQQQ", pm0, pm1, pm2, pm3))

    # holder_notes at +0x610 (empty VecDeque).
    mem.put_bytes(exch + 0x610, struct.pack("<QQQQ", 0, 8, 0, 0))

    # pending_rate_limiter at +0x630..+0x670 (spot_ch + 0x5b0..+0x5f0).
    rl = st["pending_rate_limiter"]
    mem.write(exch + 0x630, 8, rl["count"])
    mem.put_bytes(exch + 0x638, struct.pack("<III", *rl["last_time"]))
    mem.write(exch + 0x660, 8, rl["period_ms"])
    mem.write(exch + 0x668, 8, rl["max_count"])

    # records IndexMap at +0x968 (entries 0x60 B, key at +0x48, val_a at +0x18, val_b at +0x20, mark at +0x46).
    rc_k0, rc_k1 = 0x2122232425262728, 0x3132333435363738
    rc_items = list(st["records"].items())
    rc_cap = max(len(rc_items) + 4, 16)
    rc_ent = alloc.alloc(rc_cap * 0x60, align=8)
    mem.put_bytes(rc_ent, b"\x00" * (rc_cap * 0x60))
    rc_hashes = []
    for i, (addr_hex, (va, vb, mk)) in enumerate(rc_items):
        addr_b = bytes.fromhex(addr_hex)
        h = run_siphash_addr(image, 0x2B6E540, rc_k0, rc_k1, addr_b)
        rc_hashes.append(h)
        entry = rc_ent + i * 0x60
        mem.write(entry + 0x00, 8, h)
        mem.write(entry + 0x18, 8, va & U64_MAX)
        mem.write(entry + 0x20, 8, vb & U64_MAX)
        mem.write(entry + 0x46, 1, 1 if mk else 0)
        mem.put_bytes(entry + 0x48, addr_b)
    rc_ctrl, rc_mask, rc_gl, rc_n = build_hashbrown_table(mem, alloc, rc_hashes, buckets=16)
    mem.write(exch + 0x968, 8, rc_cap)
    mem.write(exch + 0x970, 8, rc_ent)
    mem.write(exch + 0x978, 8, len(rc_items))
    mem.write(exch + 0x980, 8, rc_ctrl)
    mem.write(exch + 0x988, 8, rc_mask)
    mem.write(exch + 0x990, 8, rc_gl)
    mem.write(exch + 0x998, 8, rc_n)
    mem.write(exch + 0x9A0, 8, rc_k0)
    mem.write(exch + 0x9A8, 8, rc_k1)

    # Request struct (%rdx).
    mem.write(req_ptr + 0x00, 4, req["transfer_kind"])
    mem.write(req_ptr + 0x10, 1, req["route_mode"])
    mem.write(req_ptr + 0x18, 8, req["activation_fee_usdc_ntl"])
    mem.write(req_ptr + 0x20, 1, 1 if req["mark_record_flag"] else 0)
    mem.write(req_ptr + 0x28, 8, req["token"])
    mem.write(req_ptr + 0x30, 8, req["amount_wei"])
    mem.write(req_ptr + 0x38, 8, req["mark_px"])
    mem.write(req_ptr + 0x40, 8, req["entry_px"])
    mem.write(req_ptr + 0x48, 8, req["notional_delta"] & U64_MAX)
    mem.put_bytes(req_ptr + 0x50, bytes.fromhex(req["destination"]))

    # Runtime side-effect collectors.
    overflow_reports = []
    ledger_events = []
    ioc_sell_recorded = [None]
    fail_alloc_size = opts.get("fail_alloc_size", None)

    def hook_alloc(mach):
        sz = mach.regs[x.RDI]
        if fail_alloc_size is not None and sz == fail_alloc_size:
            mach.regs[x.RAX] = 0
            return
        ptr = dyn_alloc.alloc(max(sz, 1), align=16)
        dyn_sizes[ptr] = sz
        mach.memory.put_bytes(ptr, b"\x00" * max(sz, 1))
        mach.regs[x.RAX] = ptr

    def hook_realloc(mach):
        old_p = mach.regs[x.RDI]
        new_sz = mach.regs[x.RSI]
        ptr = dyn_alloc.alloc(max(new_sz, 1), align=16)
        mach.memory.put_bytes(ptr, b"\x00" * max(new_sz, 1))
        if old_p:
            old_sz = dyn_sizes.get(old_p, new_sz)
            copy_n = min(old_sz, new_sz)
            if copy_n:
                mach.memory.put_bytes(ptr, mach.memory.bytes_at(old_p, copy_n))
        dyn_sizes[ptr] = new_sz
        mach.regs[x.RAX] = ptr

    def hook_dealloc(mach):
        pass

    def hook_alloc_err(mach):
        raise Diverge("AllocError")

    def hook_memcpy(mach):
        dst, src, n = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
        if n:
            mach.memory.put_bytes(dst, mach.memory.bytes_at(src, n))
        mach.regs[x.RAX] = dst

    def hook_memset(mach):
        dst, byte, n = mach.regs[x.RDI], mach.regs[x.RSI] & 0xFF, mach.regs[x.RDX]
        if n:
            mach.memory.put_bytes(dst, bytes([byte]) * n)
        mach.regs[x.RAX] = dst

    def hook_memcmp(mach):
        a, b, n = mach.regs[x.RDI], mach.regs[x.RSI], mach.regs[x.RDX]
        ba, bb = mach.memory.bytes_at(a, n), mach.memory.bytes_at(b, n)
        if ba == bb:
            mach.regs[x.RAX] = 0
        elif ba < bb:
            mach.regs[x.RAX] = U64_MAX
        else:
            mach.regs[x.RAX] = 1

    def hook_report(mach):
        loc_va = mach.regs[x.RSI]
        site = LOC_SITE_NAMES.get(loc_va)
        require(site is not None, "unexpected overflow report loc %#x" % loc_va)
        overflow_reports.append(list(site))

    def hook_unwrap_opt(mach):
        loc_va = mach.regs[x.RDI]
        raise Diverge(LOC_ERR_NAMES.get(loc_va, "OptionUnwrap_%#x" % loc_va))

    def hook_unwrap_res(mach):
        loc_va = mach.regs[x.R8]
        raise Diverge(LOC_ERR_NAMES.get(loc_va, "ResultUnwrap_%#x" % loc_va))

    def hook_bounds(mach):
        loc_va = mach.regs[x.RDX]
        raise Diverge(LOC_ERR_NAMES.get(loc_va, "BoundsCheck_%#x" % loc_va))

    def hook_sub_ovf(mach):
        loc_va = mach.regs[x.RDI]
        raise Diverge(LOC_ERR_NAMES.get(loc_va, "SubOverflow_%#x" % loc_va))

    def hook_panic_str(mach):
        loc_va = mach.regs[x.RDX]
        raise Diverge("PanicStr_%#x" % loc_va)

    def hook_once(mach):
        once_va = mach.regs[x.RDI]
        if once_va == 0x64FD9A8:
            # Initialize default SpotUserState (0x3d25c00 layout) and clear Once state.
            mach.memory.write(0x64FD958 + 0x00, 8, 0)
            mach.memory.write(0x64FD958 + 0x08, 8, 8)
            mach.memory.put_bytes(0x64FD958 + 0x10, b"\x00" * 0x10)
            mach.memory.write(0x64FD958 + 0x20, 8, 0)
            mach.memory.write(0x64FD958 + 0x28, 8, 8)
            mach.memory.put_bytes(0x64FD958 + 0x30, b"\x00" * 0x20)
            mach.memory.write(0x64FD9A8, 4, 0)
        elif once_va == 0x64F01D8:
            mach.memory.put_bytes(0x64F01C0, b"\x00" * 0x18)
            mach.memory.write(0x64F01D8, 4, 0)
        else:
            raise AssertionError("unexpected Once::call at %#x" % once_va)

    def hook_book_mid(mach):
        book_ptr = mach.regs[x.RDI]
        mach.regs[x.RAX] = mach.memory.read(book_ptr + 0x00, 8)

    def hook_ioc_sell(mach):
        sret = mach.regs[x.RDI]
        ex_ptr = mach.regs[x.RSI]
        spot_idx = mach.regs[x.RDX]
        limit_px = mach.regs[x.RCX]
        order_sz = mach.regs[x.R8]
        tx_opt_ptr = mach.regs[x.R9]
        has_tx = mach.memory.read(tx_opt_ptr, 1)
        require(has_tx == 1, "expected Some(tx_hash) to 0x2bedf20")
        tx_hash = mach.memory.bytes_at(tx_opt_ptr + 1, 32).hex()
        ioc_sell_recorded[0] = {
            "spot_idx": spot_idx,
            "limit_px": limit_px,
            "order_sz": order_sz,
            "tx_hash": tx_hash,
        }
        sim = case.get("ioc_sell", {})
        sold_wei = sim.get("sold_token_wei", 0)
        recv_usdc = sim.get("received_usdc_wei", 0)
        err_msg = sim.get("err_msg", None)
        tok = req["token"]

        # Mutate [0xee; 20]'s spot balances in emulated memory (matching SpotConversionBook contract).
        ee_bytes = bytes.fromhex(SYSTEM_EE_HEX)
        u_ptr = mach.memory.read(ex_ptr + 0x3F8, 8)
        u_len = mach.memory.read(ex_ptr + 0x400, 8)
        ee_entry = None
        for i in range(u_len):
            ent = u_ptr + i * 0x70
            if mach.memory.bytes_at(ent + 0x58, 20) == ee_bytes:
                ee_entry = ent
                break
        require(ee_entry is not None, "[0xee;20] missing before 0x2bedf20")
        cur_bals = read_bal_map(mach.memory, ee_entry)
        tok_row = list(cur_bals.get(str(tok), [0, 0, 0]))
        tok_row[0] = max(0, tok_row[0] - sold_wei)
        cur_bals[str(tok)] = tok_row
        if recv_usdc != 0:
            u0_row = list(cur_bals.get("0", [0, 0, 0]))
            u0_row[0] = min(U64_MAX, u0_row[0] + recv_usdc)
            cur_bals["0"] = u0_row
        keep_layout = "btree_h1" if mach.memory.read(ee_entry, 8) == I64_MIN_U64 else "deque"
        keep_head = bal_heads.get(SYSTEM_EE_HEX, 0) if keep_layout == "deque" else 0
        b0, b1, b2, b3 = build_bal_map(
            mach.memory,
            dyn_alloc,
            {int(k): v for k, v in cur_bals.items()},
            layout=keep_layout,
            head=keep_head,
        )
        mach.memory.put_bytes(ee_entry, struct.pack("<QQQQ", b0, b1, b2, b3))

        # Write Result<(), String> to sret (`0x800000000000001b` = Ok, else String {cap, ptr, len}).
        if err_msg is None:
            mach.memory.write(sret + 0x00, 8, I64_MIN_U64 + 0x1B)
            mach.memory.write(sret + 0x08, 8, 0)
            mach.memory.write(sret + 0x10, 8, 0)
        else:
            eb = err_msg.encode("utf-8")
            ep = dyn_alloc.alloc(len(eb), align=1)
            mach.memory.put_bytes(ep, eb)
            mach.memory.write(sret + 0x00, 8, len(eb))
            mach.memory.write(sret + 0x08, 8, ep)
            mach.memory.write(sret + 0x10, 8, len(eb))

    m.slots = {
        M_ALLOC: hook_alloc,
        M_ALLOC_ERR: hook_alloc_err,
        M_DEALLOC: hook_dealloc,
        M_REALLOC: hook_realloc,
        M_MEMCPY: hook_memcpy,
        M_MEMMOVE: hook_memcpy,
        M_MEMSET: hook_memset,
        M_BCMP: hook_memcmp,
        M_MEMCMP: hook_memcmp,
        M_REPORT: hook_report,
        M_UNWRAP_OPT: hook_unwrap_opt,
        M_UNWRAP_RES: hook_unwrap_res,
        M_BOUNDS: hook_bounds,
        M_SUB_OVF: hook_sub_ovf,
        M_PANIC_STR: hook_panic_str,
        M_ONCE: hook_once,
        M_BOOK_MID: hook_book_mid,
    }
    m.calls = {
        FN_IOC_SELL_EXT: hook_ioc_sell,
    }

    # Passive spy at entry of native 0x3fbb2a0 (drop_ledger_update): captures emitted LedgerDelta
    # WITHOUT altering or skipping native execution of 0x3fbb2a0.
    orig_step = m.step

    def spied_step(row):
        if row.va == FN_DROP_LEDGER:
            users_vec = m.regs[x.RSI]
            time_ptr = m.regs[x.RDX]
            tx_ptr = m.regs[x.RCX]
            delta_ptr = m.regs[x.R8]
            u_ptr = m.memory.read(users_vec + 0x08, 8)
            u_len = m.memory.read(users_vec + 0x10, 8)
            users = [m.memory.bytes_at(u_ptr + 20 * i, 20).hex() for i in range(u_len)]
            tm = list(struct.unpack("<III", m.memory.bytes_at(time_ptr, 12)))
            txh = m.memory.bytes_at(tx_ptr, 32).hex()
            tag = m.memory.read(delta_ptr, 8)
            if tag == I64_MIN_U64 + 0x0F:
                nonce = m.memory.read(delta_ptr + 0x10, 8)
                s_ptr = m.memory.read(delta_ptr + 0x20, 8)
                s_len = m.memory.read(delta_ptr + 0x28, 8)
                tname = m.memory.bytes_at(s_ptr, s_len).decode("utf-8")
                amt_bits = m.memory.read(delta_ptr + 0x48, 8)
                usdc_bits = m.memory.read(delta_ptr + 0x50, 8)
                ledger_events.append({
                    "kind": "SpotTransferSurplus",
                    "users": users,
                    "time": tm,
                    "tx_hash": txh,
                    "nonce": nonce,
                    "token_name": tname,
                    "amount_bits": "0x%016x" % amt_bits,
                    "usdc_value_bits": "0x%016x" % usdc_bits,
                })
            elif tag == I64_MIN_U64 + 0x12:
                s_ptr = m.memory.read(delta_ptr + 0x10, 8)
                s_len = m.memory.read(delta_ptr + 0x18, 8)
                tname = m.memory.bytes_at(s_ptr, s_len).decode("utf-8")
                amt_bits = m.memory.read(delta_ptr + 0x20, 8)
                ledger_events.append({
                    "kind": "AccountActivationGas",
                    "user": users[0],
                    "time": tm,
                    "tx_hash": txh,
                    "token_name": tname,
                    "amount_bits": "0x%016x" % amt_bits,
                })
            else:
                raise AssertionError("unexpected ledger event tag %#x" % tag)
        return orig_step(row)

    m.step = spied_step

    try:
        m.run(FN_TARGET, {x.RDI: out_ptr, x.RSI: exch, x.RDX: req_ptr})
    except Diverge as exc:
        return {
            "status": "diverge",
            "error": exc.code,
            "overflow_reports": overflow_reports,
        }, m.seen, m.steps

    fee_bits = mem.read(out_ptr + 0x00, 8)
    final_recipient = mem.bytes_at(out_ptr + 0x08, 20).hex()
    rl_out = {
        "count": mem.read(exch + 0x630, 8),
        "last_time": list(struct.unpack("<III", mem.bytes_at(exch + 0x638, 12))),
    }
    res = {
        "status": "ok",
        "fee_f64_bits": "0x%016x" % fee_bits,
        "final_recipient": final_recipient,
        "spot_users": read_spot_users(mem, exch),
        "burned": read_u64_u64_map(mem, exch + 0x5B0),
        "pending_balances": read_pending(mem, exch),
        "pending_rate_limiter": rl_out,
        "records": read_records(mem, exch),
        "ioc_sell_call": ioc_sell_recorded[0],
        "ledger_events": ledger_events,
        "overflow_reports": overflow_reports,
    }
    return res, m.seen, m.steps


# ---------------------------------------------------------------------------
# Comprehensive test vector suite targeting 100% reachable insn coverage
# ---------------------------------------------------------------------------
def base_tokens():
    return [
        {"name": "USDC", "sz_dec": 2, "wei_dec": 8, "spot_pairs": []},
        {"name": "PURR", "sz_dec": 0, "wei_dec": 5, "spot_pairs": [0]},
        {"name": "ALT", "sz_dec": 2, "wei_dec": 8, "spot_pairs": [1]},
        {"name": "HYPE", "sz_dec": 2, "wei_dec": 8, "spot_pairs": [2]},
        {"name": "ABCD", "sz_dec": 2, "wei_dec": 8, "spot_pairs": [3]},
    ]


def base_pairs():
    return [
        {"base": 1, "quote": 0, "mid_px": 50_000_000},     # 0: PURR/USDC
        {"base": 2, "quote": 0, "mid_px": 200_000_000},    # 1: ALT/USDC
        {"base": 3, "quote": 0, "mid_px": 1_000_000_000},  # 2: HYPE/USDC
        {"base": 4, "quote": 0, "mid_px": 500_000_000},    # 3: ABCD/USDC
    ]


def mk_state(**kw):
    st = {
        "chain_tag": 0,
        "round": 10,
        "height": 100,
        "nonce": 0,
        "has_nonce": False,
        "time": [0x00F6601B, 3600, 0],  # 1971-01-01T01:00:00
        "chain_mode": 0,
        "native_token": None,
        "tokens": base_tokens(),
        "spot_pairs": base_pairs(),
        "fixed_tick_tokens": [],
        "quote_token_to_status": {"0": 0},
        "spot_users": {},
        "burned": {},
        "pending_balances": {},
        "pending_rate_limiter": {
            "count": 0,
            "last_time": [0x00F6601B, 3600, 0],
            "period_ms": 0,
            "max_count": 0,
        },
        "records": {},
    }
    st.update(kw)
    return st


def mk_req(**kw):
    r = {
        "transfer_kind": 3,
        "route_mode": 0,
        "activation_fee_usdc_ntl": 0,
        "mark_record_flag": False,
        "token": 0,
        "amount_wei": 500_000_000,
        "mark_px": 0,
        "entry_px": 0,
        "notional_delta": 5_000_000,
        "destination": ALICE_HEX,
    }
    r.update(kw)
    return r


def blocked_rl():
    return {
        "count": 1,
        "last_time": [0x00F6601B, 3600, 0],
        "period_ms": 60_000,
        "max_count": 1,
    }


def make_33_balances(extra):
    d = {str(100 + i): [10 + i, 0, 0] for i in range(33)}
    d.update(extra)
    return d


def build_cases():
    cases = [
        # 1. Normal Phase-2 paths
        {
            "id": "p2_mode0_kind3_usdc_credit",
            "state": mk_state(),
            "request": mk_req(transfer_kind=3, route_mode=0, token=0, amount_wei=250_000_000, notional_delta=2_500_000),
        },
        {
            "id": "p2_mode0_kind2_skips_record_accrual",
            "state": mk_state(),
            "request": mk_req(transfer_kind=2, route_mode=0, token=2, amount_wei=100_000_000, entry_px=200_000_000, notional_delta=2_000_000),
        },
        {
            "id": "p2_mode2_mark_flag_existing_record",
            "state": mk_state(records={ALICE_HEX: [100, 200, False]}),
            "request": mk_req(route_mode=2, activation_fee_usdc_ntl=0, mark_record_flag=True, token=0, amount_wei=100_000_000, notional_delta=1_000_000),
        },
        {
            "id": "p2_mode2_mark_flag_new_record",
            "state": mk_state(),
            "request": mk_req(route_mode=2, activation_fee_usdc_ntl=0, mark_record_flag=True, token=0, amount_wei=100_000_000, notional_delta=1_000_000),
        },
        {
            "id": "p2_release_pending_deque_multi_token",
            "state": mk_state(
                pending_balances={ALICE_HEX: {"0": 150_000_000, "1": 100_000, "2": 50_000_000, "3": 20_000_000}},
            ),
            "request": mk_req(route_mode=0, token=0, amount_wei=100_000_000, notional_delta=1_000_000),
        },
        {
            "id": "p2_release_pending_btree_inner",
            "state": mk_state(
                pending_balances={ALICE_HEX: {"0": 50_000_000, "2": 25_000_000}},
            ),
            "request": mk_req(route_mode=0, token=0, amount_wei=100_000_000, notional_delta=1_000_000),
            "emu_opts": {"pending_inner_layout": "btree"},
        },
        # 2. Phase-1 -> Phase-2 direct fee burn paths
        {
            "id": "p2_direct_fee_usdc_wrapped_deque",
            "state": mk_state(
                chain_tag=1,
                quote_token_to_status={"0": 0, "5": 0, "7": 1},
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=0,
                amount_wei=500_000_000, notional_delta=5_000_000,
            ),
            "emu_opts": {"quote_layout": "deque", "quote_head": 3},
        },
        {
            "id": "p2_direct_fee_usdc_exact_amount_eq_fee",
            "state": mk_state(quote_token_to_status={"0": 0, "2": 0, "5": 1}),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=0,
                amount_wei=100_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "btree_h1"},
        },
        {
            "id": "p2_direct_fee_usdc_btree_h1_descend_left_and_zero_fee_wei",
            "state": mk_state(
                native_token=2,
                quote_token_to_status={"1": 1, "5": 1, "9": 1},
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1, token=2,
                amount_wei=1_000_000, mark_px=100_000_000_000, notional_delta=0,
            ),
            "emu_opts": {"quote_layout": "btree_h1"},
        },
        {
            "id": "p2_direct_fee_native_purr_and_burned_overflow",
            "state": mk_state(
                native_token=1,
                quote_token_to_status={"0": 0},
                burned={"1": U64_MAX - 10},
                spot_pairs=[
                    {"base": 1, "quote": 0, "mid_px": 40_000_000_000_000},
                    {"base": 2, "quote": 0, "mid_px": 200_000_000},
                    {"base": 3, "quote": 0, "mid_px": 1_000_000_000},
                    {"base": 4, "quote": 0, "mid_px": 500_000_000},
                ],
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000_000, token=1,
                amount_wei=100_000_000_000, mark_px=1_000_000, entry_px=1_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "btree_h1", "burned_layout": "btree"},
        },
        {
            "id": "p2_direct_fee_native_hype_uncapped",
            "state": mk_state(
                native_token=3,
                quote_token_to_status={"0": 0},
                spot_pairs=[
                    {"base": 1, "quote": 0, "mid_px": 50_000_000},
                    {"base": 2, "quote": 0, "mid_px": 200_000_000},
                    {"base": 3, "quote": 0, "mid_px": 400_000_000_000_000},
                    {"base": 4, "quote": 0, "mid_px": 500_000_000},
                ],
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=10_000_000_000, token=3,
                amount_wei=50_000_000_000, mark_px=100_000_000, notional_delta=5_000_000,
            ),
        },
        {
            "id": "p2_direct_fee_native_alt_capped_1e16",
            "state": mk_state(
                native_token=2,
                quote_token_to_status={"0": 0},
                spot_pairs=[
                    {"base": 1, "quote": 0, "mid_px": 50_000_000},
                    {"base": 2, "quote": 0, "mid_px": 400_000_000_000_000},
                    {"base": 3, "quote": 0, "mid_px": 1_000_000_000},
                    {"base": 4, "quote": 0, "mid_px": 500_000_000},
                ],
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=10_000_000_000, token=2,
                amount_wei=50_000_000_000, mark_px=100_000_000, notional_delta=5_000_000,
            ),
        },
        {
            "id": "p2_direct_fee_native_len4_nonhype_capped",
            "state": mk_state(
                native_token=4,
                quote_token_to_status={"0": 0},
                spot_pairs=[
                    {"base": 1, "quote": 0, "mid_px": 50_000_000},
                    {"base": 2, "quote": 0, "mid_px": 200_000_000},
                    {"base": 3, "quote": 0, "mid_px": 1_000_000_000},
                    {"base": 4, "quote": 0, "mid_px": 400_000_000_000_000},
                ],
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=10_000_000_000, token=4,
                amount_wei=50_000_000_000, mark_px=100_000_000, notional_delta=5_000_000,
            ),
        },
        {
            "id": "p2_direct_fee_native_zero_book_mid_px",
            "state": mk_state(
                native_token=2,
                quote_token_to_status={"0": 0},
                spot_pairs=[
                    {"base": 1, "quote": 0, "mid_px": 50_000_000},
                    {"base": 2, "quote": 0, "mid_px": 0},
                    {"base": 3, "quote": 0, "mid_px": 1_000_000_000},
                    {"base": 4, "quote": 0, "mid_px": 500_000_000},
                ],
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=2_000_000,
            ),
        },
        {
            "id": "p2_direct_fee_hold_fails_existing_hold",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={ALICE_HEX: {"0": [U64_MAX - 10, U64_MAX - 10, 0]}},
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=2_000_000, token=0,
                amount_wei=200_000_000, notional_delta=2_000_000,
            ),
            "emu_opts": {"bal_layouts": {ALICE_HEX: "deque"}},
        },
        {
            "id": "p2_record_accrual_signed_overflow",
            "state": mk_state(records={ALICE_HEX: [I64_MAX - 10, 0, False]}),
            "request": mk_req(route_mode=0, token=0, amount_wei=100_000_000, notional_delta=500_000),
        },
        # 3. Phase-1 failure -> escrow into pending_balances
        {
            "id": "p1_fail_no_native_0x10a_escrow_admitted",
            "state": mk_state(
                native_token=None,
                quote_token_to_status={"0": 0},
                pending_rate_limiter={"count": 0, "last_time": [0x00F6601B, 3600, 0], "period_ms": 60_000, "max_count": 2},
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=5_000_000,
            ),
        },
        {
            "id": "p1_fail_escrow_existing_user_accumulates_and_saturates",
            "state": mk_state(
                native_token=None,
                quote_token_to_status={"0": 0},
                pending_balances={ALICE_HEX: {"2": U64_MAX - 5}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=20, mark_px=200_000_000, notional_delta=0,
            ),
        },
        {
            "id": "p1_fail_escrow_new_bucket_resets_rl_count",
            "state": mk_state(
                native_token=None,
                time=[0x00F6601B, 3720, 0],  # +120s -> newer 60s bucket!
                pending_rate_limiter={"count": 5, "last_time": [0x00F6601B, 3600, 0], "period_ms": 60_000, "max_count": 1},
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=50_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
        },
        # 4. Phase-1 failure -> rate-limited -> [0xee; 20] conversion / burn fallback
        {
            "id": "p1_fail_wrong_native_0xfa_no_usdc_pair_burns_to_dead",
            "state": mk_state(
                native_token=3,
                tokens=[
                    {"name": "USDC", "sz_dec": 2, "wei_dec": 8, "spot_pairs": []},
                    {"name": "PURR", "sz_dec": 0, "wei_dec": 5, "spot_pairs": [0]},
                    {"name": "NOPAIR", "sz_dec": 2, "wei_dec": 8, "spot_pairs": [1]},
                ],
                spot_pairs=[
                    {"base": 1, "quote": 0, "mid_px": 50_000_000},
                    {"base": 2, "quote": 1, "mid_px": 200_000_000},  # quote != 0!
                ],
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=2_000_000,
            ),
            "emu_opts": {"reset_lazy_user": True},
        },
        {
            "id": "p1_fail_native_zero_px_0x176_usdc_pair_zero_mark_px",
            "state": mk_state(
                native_token=2,
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=0, notional_delta=0,
            ),
        },
        {
            "id": "p1_fail_fee_gt_max_0x154_and_conv_fee_gt_max",
            "state": mk_state(
                quote_token_to_status={"0": 0, "2": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=0x68DB8BAC710CC, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
        },
        {
            "id": "p1_fail_u64_ovf_0x154_on_high_decimals",
            "state": mk_state(
                tokens=[
                    {"name": "USDC", "sz_dec": 2, "wei_dec": 8, "spot_pairs": []},
                    {"name": "PURR", "sz_dec": 0, "wei_dec": 5, "spot_pairs": [0]},
                    {"name": "HUGE", "sz_dec": 0, "wei_dec": 16, "spot_pairs": [1]},
                ],
                quote_token_to_status={"0": 0, "2": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
        },
        {
            "id": "p1_fail_fee_gt_amount_and_order_sz_zero",
            "state": mk_state(
                native_token=2,
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000, mark_px=200_000_000, notional_delta=1_000,
            ),
        },
        {
            "id": "p1_conv_usdc_disabled_no_native_btree_h1",
            "state": mk_state(
                native_token=None,
                quote_token_to_status={"0": 1, "5": 1, "9": 1},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "btree_h1"},
        },
        {
            "id": "p1_conv_usdc_absent_empty_btree_native_0",
            "state": mk_state(
                native_token=0,
                quote_token_to_status={},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "btree_h0"},
        },
        {
            "id": "p1_conv_usdc_disabled_wrapped_deque_native_1",
            "state": mk_state(
                native_token=1,
                quote_token_to_status={"0": 1, "5": 1, "9": 1},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "deque", "quote_head": 3},
        },
        {
            "id": "p1_conv_usdc_absent_deque_not_found",
            "state": mk_state(
                native_token=None,
                quote_token_to_status={"5": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "deque", "quote_head": 2},
        },
        {
            "id": "p1_conv_usdc_btree_h1_miss_right",
            "state": mk_state(
                native_token=None,
                quote_token_to_status={"5": 0, "7": 0, "9": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "btree_h1"},
        },
        {
            "id": "p1_conv_usdc_enabled_btree_h1_high_usdc_decimals",
            "state": mk_state(
                tokens=[
                    {"name": "USDC", "sz_dec": 0, "wei_dec": 18, "spot_pairs": []},
                    {"name": "PURR", "sz_dec": 0, "wei_dec": 5, "spot_pairs": [0]},
                    {"name": "ALT", "sz_dec": 2, "wei_dec": 8, "spot_pairs": [1]},
                ],
                quote_token_to_status={"0": 0, "5": 0, "9": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=0x68DB8BAC710CA, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, notional_delta=1_000_000,
            ),
            "emu_opts": {"quote_layout": "btree_h1"},
        },
        # 5. Full IOC sell conversion paths (32-bit & 64-bit div, surplus, exact fee, insufficient, Err string, BTree & Deque [0xee; 20])
        {
            "id": "p1_conv_ioc_32bit_surplus_kind3_chain1_nonce1_fixed_tick",
            "state": mk_state(
                chain_tag=1,
                round=42,
                height=12345,
                nonce=777,
                has_nonce=True,
                fixed_tick_tokens=[2],
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 60_000_000, "received_usdc_wei": 120_000_000, "err_msg": None},
            "emu_opts": {"quote_layout": "deque", "quote_head": 2},
        },
        {
            "id": "p1_conv_ioc_64bit_div_surplus_chain0_nonce0_err_str_free",
            "state": mk_state(
                chain_tag=0,
                has_nonce=False,
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=6_000_000_000, entry_px=6_000_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 20_000_000, "received_usdc_wei": 150_000_000, "err_msg": "partial fill warn"},
        },
        {
            "id": "p1_conv_ioc_exact_fee_no_surplus_event",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 50_000_000, "received_usdc_wei": 100_000_000, "err_msg": None},
        },
        {
            "id": "p1_conv_ioc_surplus_kind2_skips_surplus_event",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=2, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 50_000_000, "received_usdc_wei": 130_000_000, "err_msg": None},
        },
        {
            "id": "p1_conv_ioc_insufficient_usdc_burns_remaining_to_dead",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 20_000_000, "received_usdc_wei": 99_999_999, "err_msg": None},
        },
        {
            "id": "p1_conv_ioc_zero_sold_spent_zero_returns_zero_f64",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: {"0": [100_000_000, 0, 0]}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 0, "received_usdc_wei": 0, "err_msg": None},
        },
        # 6. Pre-existing [0xee; 20] balances in BTree (33+ rows -> stays height-1 BTree!) & wrapped Deque + LazyLock cold inits
        {
            "id": "p1_conv_ee_preexisting_btree_h1_burn_and_stays_btree_h1_hit",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: make_33_balances({"2": [77_000_000, 0, 0], "0": [10_000_000, 0, 0]})},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 60_000_000, "received_usdc_wei": 110_000_000, "err_msg": None},
            "emu_opts": {
                "bal_layouts": {SYSTEM_EE_HEX: "btree_h1"},
                "reset_lazy_node": True,
            },
        },
        {
            "id": "p1_conv_ee_preexisting_btree_h1_misses_both_and_no_usdc",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: make_33_balances({})},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 0, "received_usdc_wei": 0, "err_msg": None},
            "emu_opts": {"bal_layouts": {SYSTEM_EE_HEX: "btree_h1"}},
        },
        {
            "id": "p1_conv_ee_preexisting_btree_h0_zero_total",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: {"2": [0, 0, 0]}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 0, "received_usdc_wei": 0, "err_msg": None},
            "emu_opts": {"bal_layouts": {SYSTEM_EE_HEX: "btree_h0"}},
        },
        {
            "id": "p1_conv_ee_preexisting_wrapped_deque_burn_and_usdc_wrapped",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: {"0": [20_000_000, 0, 0], "2": [40_000_000, 0, 0], "4": [1, 0, 0]}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 50_000_000, "received_usdc_wei": 90_000_000, "err_msg": None},
            "emu_opts": {"bal_layouts": {SYSTEM_EE_HEX: "deque"}, "bal_heads": {SYSTEM_EE_HEX: 3}},
        },
        {
            "id": "p1_conv_ee_preexisting_deque_zero_total",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: {"2": [0, 0, 0], "4": [1, 0, 0]}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 0, "received_usdc_wei": 0, "err_msg": None},
            "emu_opts": {"bal_layouts": {SYSTEM_EE_HEX: "deque"}, "bal_heads": {SYSTEM_EE_HEX: 2}},
        },
        # 7. Transfer / burn failure early exits on post-swap settlement
        {
            "id": "p1_conv_first_transfer_fails_ee_token_held",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: {"2": [100_000_000, 10_000_000, 0]}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 0, "received_usdc_wei": 0, "err_msg": None},
        },
        {
            "id": "p1_conv_second_transfer_fails_ee_usdc_held",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: {"0": [100_000_000, 10_000_000, 0]}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 50_000_000, "received_usdc_wei": 50_000_000, "err_msg": None},
        },
        {
            "id": "p1_conv_ee_btree_h1_search_gt_all_keys",
            "state": mk_state(
                tokens=base_tokens() + [{"name": "T%d" % i, "sz_dec": 2, "wei_dec": 8, "spot_pairs": []} for i in range(5, 34)]
                + [{"name": "TOP", "sz_dec": 2, "wei_dec": 8, "spot_pairs": [4]}],
                spot_pairs=base_pairs() + [{"base": 34, "quote": 0, "mid_px": 200_000_000}],
                quote_token_to_status={"0": 0},
                spot_users={SYSTEM_EE_HEX: {str(i): [10 + i, 0, 0] for i in range(1, 34)}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=34,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 0, "received_usdc_wei": 0, "err_msg": None},
            "emu_opts": {"bal_layouts": {SYSTEM_EE_HEX: "btree_h1"}},
        },
        {
            "id": "p1_conv_burn_dest_fee_usdc_fails_dest_usdc_held",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                spot_users={ALICE_HEX: {"0": [U64_MAX - 10, U64_MAX - 10, 0]}},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=2_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 100_000_000, "received_usdc_wei": 200_000_000, "err_msg": None},
        },
        {
            "id": "p1_conv_ioc_wei_dec_20_surplus_and_activation_gas",
            "state": mk_state(
                tokens=[
                    {"name": "USDC", "sz_dec": 18, "wei_dec": 20, "spot_pairs": []},
                    {"name": "PURR", "sz_dec": 0, "wei_dec": 5, "spot_pairs": [0]},
                    {"name": "ALT", "sz_dec": 18, "wei_dec": 20, "spot_pairs": [1]},
                ],
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 60_000_000, "received_usdc_wei": 120_000_000, "err_msg": None},
        },
        # 8. Diverging / panic paths of 0x2c01920
        {
            "id": "diverge_token_oob_in_pair_scan",
            "state": mk_state(
                native_token=None,
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=99,
                amount_wei=100_000_000, mark_px=0, notional_delta=0,
            ),
        },
        {
            "id": "diverge_spot_pair_idx_oob_in_pair_scan",
            "state": mk_state(
                native_token=None,
                tokens=[
                    {"name": "USDC", "sz_dec": 2, "wei_dec": 8, "spot_pairs": []},
                    {"name": "PURR", "sz_dec": 0, "wei_dec": 5, "spot_pairs": [0]},
                    {"name": "BADPAIR", "sz_dec": 2, "wei_dec": 8, "spot_pairs": [99]},
                ],
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=100_000_000, mark_px=0, notional_delta=0,
            ),
        },
        {
            "id": "diverge_surplus_event_alloc_oom",
            "state": mk_state(
                quote_token_to_status={"0": 0},
                pending_rate_limiter=blocked_rl(),
            ),
            "request": mk_req(
                transfer_kind=3, route_mode=2, activation_fee_usdc_ntl=1_000_000, token=2,
                amount_wei=500_000_000, mark_px=200_000_000, entry_px=200_000_000, notional_delta=10_000_000,
            ),
            "ioc_sell": {"sold_token_wei": 60_000_000, "received_usdc_wei": 120_000_000, "err_msg": None},
            "emu_opts": {"fail_alloc_size": 0x28},
        },
    ]
    ids = [c["id"] for c in cases]
    require(len(ids) == len(set(ids)), "duplicate case IDs")
    return cases


# ---------------------------------------------------------------------------
# Static, dynamic, ELF-mutant, and Rust-mutant verification phases
# ---------------------------------------------------------------------------
def verify_static(image):
    # 1. Exact .eh_frame FDEs via tools/x86_115.py AND GNU readelf -wf.
    readelf_bin = shutil.which("readelf")
    require(readelf_bin is not None, "GNU readelf not found on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    wf_out = subprocess.check_output([readelf_bin, "-wf", str(ROOT / TARGET_REL)], text=True, stderr=subprocess.DEVNULL)
    wf_ranges = {}
    for m in re.finditer(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)", wf_out):
        s, e = int(m.group(1), 16), int(m.group(2), 16)
        wf_ranges[s] = max(wf_ranges.get(s, 0), e)

    insn_counts = {}
    for entry, (start, end, name) in EXACT_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "x86_115 FDE mismatch for %s: %r" % (name, got))
        require(wf_ranges.get(start) == end, "readelf -wf FDE mismatch for %s: %#x..%r" % (name, start, wf_ranges.get(start)))
        rows = x.decode_range(image, start, end)
        insn_counts[entry] = len(rows)

    require(insn_counts[FN_TARGET] == 1088, "expected 1088 insns in 0x2c01920, got %d" % insn_counts[FN_TARGET])

    # 2. Direct E8 caller scan across entire .text.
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
            if va + 5 + rel32 == FN_TARGET:
                callers.append((va, image.fde(va)))
        pos = idx + 1
    require(callers == [(0x2BFE736, (0x2BFD360, 0x2C0045A))], "unexpected direct callers: %r" % (callers,))

    # 3. RELATIVE GOT slots, Location records, and .rodata anchors.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x mismatch: got %r" % (slot, rel.get(slot)))
    for loc_va, expected_loc in PINNED_LOCATIONS.items():
        require(image.location(loc_va, rel) == expected_loc, "Location %#x mismatch" % loc_va)
    for va, expected_bytes in PINNED_RODATA.items():
        require(raw_bytes(image, va, len(expected_bytes)) == expected_bytes, "rodata %#x mismatch" % va)

    # 4. GNU objdump verification of every surgical ELF mutant instruction.
    objdump_bin = shutil.which("objdump")
    require(objdump_bin is not None, "GNU objdump not found on PATH (prepend /opt/homebrew/opt/binutils/bin)")
    objdump_verified = 0
    for name, insn_va, expected_hex, patch_va, old_b, new_b, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, insn_va, len(expected_bytes))
        require(got_bytes == expected_bytes, "ELF mutant %s insn bytes mismatch at %#x" % (name, insn_va))
        require(image.blob[image.offset(patch_va)] == old_b, "ELF mutant %s patch byte mismatch" % name)
        require(old_b != new_b, "ELF mutant %s is a no-op" % name)
        out = subprocess.check_output(
            [
                objdump_bin, "-d", "-Mintel", "--insn-width=16",
                "--start-address=%#x" % insn_va,
                "--stop-address=%#x" % (insn_va + len(expected_bytes)),
                str(ROOT / TARGET_REL),
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        prefix = "%x:" % insn_va
        matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
        require(len(matched) == 1, "GNU objdump failed to anchor %s at %#x" % (name, insn_va))
        hex_tokens = " ".join("%02x" % b for b in expected_bytes)
        require(hex_tokens in matched[0], "GNU objdump bytes mismatch for %s: %s" % (name, matched[0]))
        objdump_verified += 1

    return insn_counts, objdump_verified


def run_rust_mutants():
    with tempfile.TemporaryDirectory(prefix="re004-spot-credit-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in (ROOT / "src").iterdir():
            if entry.name == "node115-assets":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_crate = tmp_src / "node115-assets"
        shutil.copytree(CRATE_DIR, dst_crate, ignore=shutil.ignore_patterns("target"))
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_crate / "Cargo.toml"

        def run_cargo():
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--test", "spot_transfer_credit_emulation_115",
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

        src_file = dst_crate / "src" / "spot_transfer_credit.rs"
        original = src_file.read_text(encoding="utf-8")
        killed = []
        for name, target, replacement in RUST_MUTANTS:
            count = original.count(target)
            require(count == 1, "Rust mutant %s matched %d times (expected 1)" % (name, count))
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
    mode.add_argument("--check", action="store_true", help="Verify static anchors, vectors, ELF & Rust mutants")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(ROOT / TARGET_REL, SHA256)
    insn_counts, objdump_verified = verify_static(image)

    cases = build_cases()
    results = []
    seen_all = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Inspect 0x2c01920 instruction coverage: enforce 100% of all reachable non-unwind instructions.
    t_start, t_end, _ = EXACT_FDES[FN_TARGET]
    t_insns = x.decode_range(image, t_start, t_end)
    unvisited = [r for r in t_insns if r.va not in seen_all]
    unwind_vas = {r.va for r in t_insns if r.va >= 0x2C02D7A}
    # Exact 38 mathematically dead / dominated instructions inside 0x2c01920:
    # - 0x2c01fbd..0x2c01fdc (6): PURR/HYPE `val > i64::MAX` unwrap_failed (0x434f790 caps at MAX_NTL_RAW < 2^63)
    # - 0x2c0219d, 0x2c0255f (2): B-tree search key 0 > all u64 keys in a non-empty node
    # - 0x2c02435..0x2c02438, 0x2c02441..0x2c02448, 0x2c02640..0x2c02642 (6): [0xee;20] empty/missing req.token
    #   after 0x2c02059 unconditionally credited req.token into [0xee;20]
    # - 0x2c02bd7..0x2c02c11 (10), 0x2c02cbc..0x2c02cfc (12): 2nd & 3rd 0x64fd9a8 LazyLock cold init blocks
    #   strictly dominated by 0x2c01cac -> 0x2c02b91
    # - 0x2c02d6d..0x2c02d74 (2): tokens.len == 0 check strictly dominated by 0x2c02095 (token < tokens.len)
    proven_dead_vas = [
        0x2C01FBD, 0x2C01FC4, 0x2C01FCB, 0x2C01FD2, 0x2C01FD7, 0x2C01FDC,
        0x2C0219D,
        0x2C02435, 0x2C02438, 0x2C02441, 0x2C02448,
        0x2C0255F,
        0x2C02640, 0x2C02642,
        0x2C02BD7, 0x2C02BDF, 0x2C02BE7, 0x2C02BEC, 0x2C02BF3,
        0x2C02BFA, 0x2C02C01, 0x2C02C06, 0x2C02C0B, 0x2C02C11,
        0x2C02CBC, 0x2C02CC4, 0x2C02CCC, 0x2C02CD1, 0x2C02CD8, 0x2C02CDF,
        0x2C02CE6, 0x2C02CEB, 0x2C02CF0, 0x2C02CF3, 0x2C02CF9, 0x2C02CFC,
        0x2C02D6D, 0x2C02D74,
    ]
    other_unvisited = [r.va for r in unvisited if r.va not in unwind_vas]
    require(other_unvisited == proven_dead_vas,
            "unexpected unvisited insns in 0x2c01920: %s" % [hex(v) for v in other_unvisited])
    reachable_total = len(t_insns) - len(unwind_vas) - len(proven_dead_vas)

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    if args.write:
        VECTORS_PATH.write_bytes(jsonl_bytes)
    require(VECTORS_PATH.is_file(), "missing vectors.jsonl (run with --write first)")
    require(VECTORS_PATH.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Caller OUT-buffer poison independence across 0xA5 / 0x00 / 0xCC.
    for poison in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], out_fill=poison)
            require(got == row["expected"], "OUT poison 0x%02x changed result on %s" % (poison, row["case"]["id"]))

    # Surgical ELF mutants: MUST all be killed purely semantically (fault_kills == 0).
    elf_killed = []
    fault_kills = 0
    for name, _insn_va, _hex, patch_va, _old_b, new_b, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            try:
                got, _, _ = emulate_case(image, case, patches=patch)
            except (x.Halt, x.EvidenceError, AssertionError, ValueError) as exc:
                fault_kills += 1
                raise AssertionError("ELF mutant %s caused fault (%s) on %s; require fault_kills=0" % (name, exc, case["id"]))
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant %s survived (%s)" % (name, desc))
        elf_killed.append((name, patch_va, desc, killed_by))
    require(fault_kills == 0, "expected fault_kills=0, got %d" % fault_kills)

    # Isolated temp-copy Rust mutants (run only when test file exists).
    rust_killed = run_rust_mutants()

    print("target: %s sha256=%s" % (TARGET_REL, SHA256))
    print("exact_fdes: %d/%d verified (x86_115 + readelf -wf)" % (len(EXACT_FDES), len(EXACT_FDES)))
    print("direct_callers_0x2c01920: 0x2bfe736 (0x2bfd360..0x2c0045a)")
    print("relative_slots: %d/%d verified; locations: %d/%d verified; rodata: %d/%d verified"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(PINNED_LOCATIONS), len(PINNED_LOCATIONS),
             len(PINNED_RODATA), len(PINNED_RODATA)))
    print("vectors: %d (%d ok, %d diverge), total_steps=%d, sha256=%s"
          % (len(results),
             sum(1 for r in results if r["expected"]["status"] == "ok"),
             sum(1 for r in results if r["expected"]["status"] == "diverge"),
             total_steps,
             vectors_sha))
    print("out_poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    hit_target = sum(1 for r in t_insns if r.va in seen_all)
    print("coverage_0x2c01920: %d/%d reachable (100.0%%), %d/%d total insns (unwind=%d, proven_dead=%d)"
          % (hit_target, reachable_total, hit_target, len(t_insns), len(unwind_vas), len(proven_dead_vas)))
    print("elf_mutants: %d/%d KILLED (objdump_verified=%d/%d, fault_kills=%d)"
          % (len(elf_killed), len(ELF_MUTANTS), objdump_verified, len(ELF_MUTANTS), fault_kills))
    for name, patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %s (%#x) KILLED semantically by %s (%s)" % (name, patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)" % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
