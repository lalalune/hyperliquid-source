#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::cell::Cell;
use core::fmt::{self, Arguments};
use std::sync::LazyLock;

// ============================================================================
// 1. 13 risk Rust 1.95.0 format_args! templates
// ============================================================================

#[inline(never)] pub fn fmt_01(a: &str, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} non-zero final szi")) }
#[inline(never)] pub fn fmt_02(a: &str, b: &str, c: &u64, d: &u64, e: &str, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [user: {b}] @ [position_index: {c}] @ [asset: {d}] @ [position: {e}]")) }
#[inline(never)] pub fn fmt_03(a: &str, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} balance decreased")) }
#[inline(never)] pub fn fmt_04(a: &str, b: &str, c: &u64, d: &str, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [user: {b}] @ [position_index: {c}] @ [position: {d}]")) }
#[inline(never)] pub fn fmt_05(a: &str, b: &str, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [liquidatable: {b}]")) }
#[inline(never)] pub fn fmt_06(a: &str, b: &u64, c: &str, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("Missing price, keeping old {a} price asset={b} oracle_kind={c}")) }
#[inline(never)] pub fn fmt_07(a: &u64, b: &f64, c: &f64, d: &f64, e: &f64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("Mark price clamped asset={a} mark_price={b} clamped_mark_price={c} external_perp_price={d} max_mark_price={e}")) }
#[inline(never)] pub fn fmt_08(a: &str, b: &u64, c: &u64, d: &str, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [total_shortfall: {b}] @ [self.adl_shortfall_remaining: {c}] @ [asset_and_side_to_adl_requirements: {d}]")) }
#[inline(never)] pub fn fmt_09(a: &str, b: &u64, c: &f64, d: &f64, e: &f64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [perp: {b}] @ [relative_diff: {c}] @ [spot_oracle_px: {d}] @ [mid_px: {e}]")) }
#[inline(never)] pub fn fmt_10(a: &str, b: &u64, c: &f64, d: &f64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [perp: {b}] @ [spot_oracle_px: {c}] @ [mid_px: {d}]")) }
#[inline(never)] pub fn fmt_11(a: &u64, b: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("error while computing existing token balances total_wei={a} marginal_wei={b}")) }
#[inline(never)] pub fn fmt_12(a: &str, b: &str, c: &u64, d: &f64, e: &f64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [user: {b}] @ [position_index: {c}] @ [account_value: {d}] @ [margin_available: {e}]")) }
#[inline(never)] pub fn fmt_13(a: &str, b: &u64, s: &mut dyn fmt::Write) -> fmt::Result { s.write_fmt(format_args!("{a} @@ [total_shortfall: {b}]")) }

// ============================================================================
// 2. Numeric, float, lookup-table, and powers-of-10 constants
// ============================================================================

pub static F64_PAIR_HALF: [f64; 2] = [0.5, 0.5];
pub static F64_PAIR_HALF_MAX: [f64; 2] = [f64::MAX / 2.0, f64::MAX / 2.0];
pub static F64_NEG_0_2: f64 = -0.2;
pub static F64_1_001: f64 = 1.001;
pub static ADDR_FF_20: [u8; 20] = [0xff; 20];
pub static NAIVE_DATETIME_UNIX_EPOCH: [u32; 3] = [0x00f6401a, 0, 0];

// Clean-room const fn repeated-multiplication powers of 10 (256 x f64 = 2,048 B: 0x643528)
const fn build_pow10_f64_256() -> [f64; 256] {
    let mut out = [0.0_f64; 256];
    let mut x = 1.0_f64;
    let mut i = 0;
    while i < 256 {
        out[i] = x;
        x *= 10.0_f64;
        i += 1;
    }
    out
}
pub static POW10_F64_256: [f64; 256] = build_pow10_f64_256();

// Orderbook enum flag & tag-mapping lookup tables
pub static BOOL_TABLE_11: [bool; 11] = [false, true, true, true, true, true, false, true, true, true, true];
pub static U8_MAP_27_A: [u8; 27] = [
    17, 18, 18, 5, 6, 21, 22, 22, 23, 24, 25, 26, 27, 28,
    29, 29, 29, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
];
pub static U8_MAP_27_B: [u8; 27] = [
    17, 18, 18, 19, 20, 21, 22, 22, 23, 24, 25, 26, 27, 28,
    29, 29, 29, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38,
];

// ============================================================================
// 3. String literals
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    "AdlRequirement",
    "Auto-deleveragings triggered",
    "BUG:",
    "BookOrder",
    "Hyperliquidity balance should be 0 if no hyperliquidity is set.",
    "Hyperliquidity must be at least 1% of max supply",
    "Liquidatable",
    "M",
    "MidToSpotOracleEmaTracker",
    "Not performing auto-deleveraging because shortfall is acceptable",
    "O",
    "OpenOrderTracker",
    "P",
    "Placing trigger orders",
    "TriggerOrder",
    "U",
    "ar",
    "asset_to_oi_szi",
    "cannot settle fallback outcome",
    "cannot settle to 1 until all other outcomes are settled to 0",
    "check_all_users_for_liquidatables",
    "data did not match any variant of untagged enum OidOrCloid",
    "duplicate standalone outcome",
    "e",
    "eec",
    "empty tiers",
    "enum Hip3BackstopLiquidatorMode",
    "enum OracleUpdatesLabel",
    "enum Retracement",
    "er",
    "err_dur_guard",
    "existing token missing max supply",
    "genesis already happened",
    "genesis max supply incorrect",
    "genesis supply error",
    "i",
    "immediate adl",
    "invalid genesis distribution",
    "isPositionTpsl",
    "isTrigger",
    "ktm",
    "l",
    "large ema relative diff",
    "limit",
    "limitPx",
    "liquidatedUser",
    "lower bound should increase for each tier",
    "lower bound should start at 0",
    "margin_available",
    "margin_tiers",
    "markPx",
    "max leverage should decrease for each tier",
    "max supply must be at least 100M lots",
    "method",
    "missing oracle or mid px",
    "missing token genesis information",
    "native_token",
    "ntl bound too large",
    "occupied entry index",
    "oid",
    "open_order_tracker",
    "opp",
    "orderType",
    "origSz",
    "orig_sz",
    "outcome not compatible with question",
    "pmr",
    "position_index",
    "priority_rate",
    "question is not from a template",
    "question outcomes must be settled to exactly 0 or 1",
    "r",
    "reduceOnly",
    "reference",
    "resting_sz",
    "roc",
    "ror",
    "soh",
    "struct Oracle with 9 elements",
    "struct ReferenceOracle with 4 elements",
    "struct UserStates with 6 elements",
    "too many outcomes for question",
    "triggerPx",
    "u",
    "unable to distribute genesis tokens to users",
    "user_states",
    "user_to_data",
    "user_to_state",
    "users_with_positions",
    "utl",
];

// ============================================================================
// 4. LLVM relative switch jump tables (all 12 distinct patterns)
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

// Pattern 00: len=4, distinct=2 (0,1,1,0), matches ['0x5f5778']
#[repr(u8)] #[derive(Copy, Clone)] pub enum FourState { A = 0, B = 1, C = 2, D = 3 }
#[inline(never)] pub fn jt_4_sym_0110(s: FourState, c1: bool, c2: bool, acc: &mut u64, f: fn(&mut u64, u64)) -> bool {
    match s {
        FourState::A => { if !c1 || c2 { f(acc, 1); return false; } }
        FourState::B => { if !c1 { f(acc, 1); return false; } }
        FourState::C => { if !c1 { f(acc, 1); return false; } }
        FourState::D => { if !c1 || c2 { f(acc, 1); return false; } }
    }
    arm_op(acc, 99); true
}

// Pattern 01: len=4, distinct=4, matches ['0x5f39d8', '0x5f39e8', '0x914654', '0x919c98']
#[inline(never)]
pub fn jt_p01_n4_d4(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 2001); arm_op(acc, 2003); f(acc, 2002); }
        1 => { arm_op(acc, 2008); f(acc, 2010); arm_op(acc, 2011); }
        2 => { f(acc, 2015); f(acc, 2017); arm_op(acc, 2017); }
        3 => { f(acc, 2022); arm_op(acc, 2024); f(acc, 2023); }
        _ => {}
    }
}

// Pattern 02: len=5, distinct=3, matches ['0x5fbd74', '0x5fbd88', '0x91d1c4', '0x91d1d8', '0x91d1ec', '0x91d200']
#[inline(never)]
pub fn jt_p02_n5_d3(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 2 => { f(acc, 3001); arm_op(acc, 3003); f(acc, 3002); }
        1 | 3 => { arm_op(acc, 3008); f(acc, 3010); arm_op(acc, 3011); }
        4 => { f(acc, 3015); f(acc, 3017); arm_op(acc, 3017); }
        _ => {}
    }
}

// Pattern 03: len=5, distinct=3, matches ['0x5ec760', '0x5ec774', '0x936ea4', '0x936eb8']
#[inline(never)]
pub fn jt_p03_n5_d3(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 4001); arm_op(acc, 4003); f(acc, 4002); }
        1 | 3 | 4 => { arm_op(acc, 4008); f(acc, 4010); arm_op(acc, 4011); }
        2 => { f(acc, 4015); f(acc, 4017); arm_op(acc, 4017); }
        _ => {}
    }
}

// Pattern 04: len=5, distinct=5, matches ['0x5ef5e0', '0x6f56d0']
#[inline(never)]
pub fn jt_p04_n5_d5(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 5001); arm_op(acc, 5003); f(acc, 5002); }
        1 => { arm_op(acc, 5008); f(acc, 5010); arm_op(acc, 5011); }
        2 => { f(acc, 5015); f(acc, 5017); arm_op(acc, 5017); }
        3 => { f(acc, 5022); arm_op(acc, 5024); f(acc, 5023); }
        4 => { arm_op(acc, 5029); f(acc, 5031); arm_op(acc, 5032); }
        _ => {}
    }
}

// Pattern 05: len=6, distinct=6, matches ['0x7c0dc4']
#[inline(never)]
pub fn jt_p05_n6_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 6001); arm_op(acc, 6003); f(acc, 6002); }
        1 => { arm_op(acc, 6008); f(acc, 6010); arm_op(acc, 6011); }
        2 => { f(acc, 6015); f(acc, 6017); arm_op(acc, 6017); }
        3 => { f(acc, 6022); arm_op(acc, 6024); f(acc, 6023); }
        4 => { arm_op(acc, 6029); f(acc, 6031); arm_op(acc, 6032); }
        5 => { f(acc, 6036); f(acc, 6038); arm_op(acc, 6038); }
        _ => {}
    }
}

// Pattern 06: len=7, distinct=7, matches ['0x5d0338']
#[inline(never)]
pub fn jt_p06_n7_d7(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 7001); arm_op(acc, 7003); f(acc, 7002); }
        1 => { arm_op(acc, 7008); f(acc, 7010); arm_op(acc, 7011); }
        2 => { f(acc, 7015); f(acc, 7017); arm_op(acc, 7017); }
        3 => { f(acc, 7022); arm_op(acc, 7024); f(acc, 7023); }
        4 => { arm_op(acc, 7029); f(acc, 7031); arm_op(acc, 7032); }
        5 => { f(acc, 7036); f(acc, 7038); arm_op(acc, 7038); }
        6 => { f(acc, 7043); arm_op(acc, 7045); f(acc, 7044); }
        _ => {}
    }
}

// Pattern 07: len=10, distinct=10, matches ['0x5d1444', '0x7bfd3c', '0x7c07f8', '0x7c1514']
#[inline(never)]
pub fn jt_p07_n10_d10(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 8001); arm_op(acc, 8003); f(acc, 8002); }
        1 => { arm_op(acc, 8008); f(acc, 8010); arm_op(acc, 8011); }
        2 => { f(acc, 8015); f(acc, 8017); arm_op(acc, 8017); }
        3 => { f(acc, 8022); arm_op(acc, 8024); f(acc, 8023); }
        4 => { arm_op(acc, 8029); f(acc, 8031); arm_op(acc, 8032); }
        5 => { f(acc, 8036); f(acc, 8038); arm_op(acc, 8038); }
        6 => { f(acc, 8043); arm_op(acc, 8045); f(acc, 8044); }
        7 => { arm_op(acc, 8050); f(acc, 8052); arm_op(acc, 8053); }
        8 => { f(acc, 8057); f(acc, 8059); arm_op(acc, 8059); }
        9 => { f(acc, 8064); arm_op(acc, 8066); f(acc, 8065); }
        _ => {}
    }
}

// Pattern 08: len=18, distinct=9, matches ['0x6f52bc', '0x6f5688']
#[inline(never)]
pub fn jt_p08_n18_d9(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 9001); arm_op(acc, 9003); f(acc, 9002); }
        1 => { arm_op(acc, 9008); f(acc, 9010); arm_op(acc, 9011); }
        2 => { f(acc, 9015); f(acc, 9017); arm_op(acc, 9017); }
        3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 => { f(acc, 9022); arm_op(acc, 9024); f(acc, 9023); }
        13 => { arm_op(acc, 9029); f(acc, 9031); arm_op(acc, 9032); }
        14 => { f(acc, 9036); f(acc, 9038); arm_op(acc, 9038); }
        15 => { f(acc, 9043); arm_op(acc, 9045); f(acc, 9044); }
        16 => { arm_op(acc, 9050); f(acc, 9052); arm_op(acc, 9053); }
        17 => { f(acc, 9057); f(acc, 9059); arm_op(acc, 9059); }
        _ => {}
    }
}

// Pattern 09: len=33, distinct=6, matches ['0x5f3954']
#[inline(never)]
pub fn jt_p09_n33_d6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 10001); arm_op(acc, 10003); f(acc, 10002); }
        1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 20 | 21 | 22 | 23 | 24 | 26 | 27 | 28 | 29 | 30 | 31 => { arm_op(acc, 10008); f(acc, 10010); arm_op(acc, 10011); }
        11 => { f(acc, 10015); f(acc, 10017); arm_op(acc, 10017); }
        19 => { f(acc, 10022); arm_op(acc, 10024); f(acc, 10023); }
        25 => { arm_op(acc, 10029); f(acc, 10031); arm_op(acc, 10032); }
        32 => { f(acc, 10036); f(acc, 10038); arm_op(acc, 10038); }
        _ => {}
    }
}

// Pattern 10: len=50, distinct=7, matches ['0x7c0ee4']
#[inline(never)]
pub fn jt_p10_n50_d7(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 11001); arm_op(acc, 11003); f(acc, 11002); }
        1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 41 | 42 | 43 | 45 | 47 | 48 => { arm_op(acc, 11008); f(acc, 11010); arm_op(acc, 11011); }
        15 => { f(acc, 11015); f(acc, 11017); arm_op(acc, 11017); }
        40 => { f(acc, 11022); arm_op(acc, 11024); f(acc, 11023); }
        44 => { arm_op(acc, 11029); f(acc, 11031); arm_op(acc, 11032); }
        46 => { f(acc, 11036); f(acc, 11038); arm_op(acc, 11038); }
        49 => { f(acc, 11043); arm_op(acc, 11045); f(acc, 11044); }
        _ => {}
    }
}

// Pattern 11: len=225, distinct=17, matches ['0x6f4f38', '0x6f5304']
#[inline(never)]
pub fn jt_p11_n225_d17(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 | 192 | 194 | 195 | 202 | 203 | 204 | 205 | 206 | 207 | 208 | 209 | 210 | 211 | 224 => { f(acc, 12001); arm_op(acc, 12003); f(acc, 12002); }
        1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 | 21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 | 29 | 30 | 31 | 32 | 33 | 34 | 35 | 36 | 37 | 38 | 39 | 40 | 41 | 42 | 43 | 44 | 45 | 46 | 47 | 48 | 49 | 50 | 51 | 52 | 53 | 54 | 55 | 56 | 57 | 58 | 59 | 60 | 61 | 62 | 63 | 64 | 65 | 66 | 67 | 68 | 69 | 70 | 71 | 72 | 73 | 74 | 75 | 76 | 77 | 78 | 79 | 80 | 81 | 82 | 83 | 84 | 85 | 86 | 87 | 88 | 89 | 90 | 91 | 92 | 93 | 94 | 95 | 96 | 97 | 98 | 99 | 100 | 101 | 102 | 103 | 104 | 105 | 106 | 107 | 108 | 109 | 110 | 111 | 112 | 113 | 114 | 115 | 116 | 117 | 118 | 119 | 120 | 121 | 122 | 123 | 124 | 125 | 126 | 127 | 129 | 130 | 131 | 132 | 133 | 134 | 135 | 136 | 137 | 138 | 139 | 140 | 141 | 142 | 143 | 145 | 146 | 147 | 148 | 149 | 150 | 151 | 152 | 153 | 154 | 155 | 156 | 157 | 158 | 159 | 161 | 162 | 163 | 164 | 165 | 166 | 167 | 168 | 169 | 170 | 171 | 172 | 173 | 174 | 175 | 176 | 177 | 178 | 179 | 180 | 181 | 182 | 183 | 184 | 185 | 186 | 187 | 188 | 189 | 190 | 191 => { arm_op(acc, 12008); f(acc, 12010); arm_op(acc, 12011); }
        128 => { f(acc, 12015); f(acc, 12017); arm_op(acc, 12017); }
        144 => { f(acc, 12022); arm_op(acc, 12024); f(acc, 12023); }
        160 => { arm_op(acc, 12029); f(acc, 12031); arm_op(acc, 12032); }
        193 => { f(acc, 12036); f(acc, 12038); arm_op(acc, 12038); }
        196 => { f(acc, 12043); arm_op(acc, 12045); f(acc, 12044); }
        197 => { arm_op(acc, 12050); f(acc, 12052); arm_op(acc, 12053); }
        198 => { f(acc, 12057); f(acc, 12059); arm_op(acc, 12059); }
        199 | 200 | 201 | 212 | 213 | 214 | 215 | 216 => { f(acc, 12064); arm_op(acc, 12066); f(acc, 12065); }
        217 => { arm_op(acc, 12071); f(acc, 12073); arm_op(acc, 12074); }
        218 => { f(acc, 12078); f(acc, 12080); arm_op(acc, 12080); }
        219 => { f(acc, 12085); arm_op(acc, 12087); f(acc, 12086); }
        220 => { arm_op(acc, 12092); f(acc, 12094); arm_op(acc, 12095); }
        221 => { f(acc, 12099); f(acc, 12101); arm_op(acc, 12101); }
        222 => { f(acc, 12106); arm_op(acc, 12108); f(acc, 12107); }
        223 => { arm_op(acc, 12113); f(acc, 12115); arm_op(acc, 12116); }
        _ => {}
    }
}

// ============================================================================
// 5. .data.rel.ro registrable objects
// ============================================================================

// 5a. &'static str fat pointers (16 B each: 4, 29, 33, 38)
pub static STR_SLICE_4:  &'static str = "BUG:";
pub static STR_SLICE_29: &'static str = "struct Oracle with 9 elements";
pub static STR_SLICE_33: &'static str = "struct UserStates with 6 elements";
pub static STR_SLICE_38: &'static str = "struct ReferenceOracle with 4 elements";

// 5b. Empty hashbrown RawTable (32 B: 0x64887a0 covering 0x64887a0 & 0x64887b0)
static EMPTY_CTRL_GROUP: [u8; 16] = [0xff; 16];
#[repr(C)]
pub struct EmptyRawTableShape {
    pub ctrl: &'static [u8; 16],
    pub bucket_mask: usize,
    pub growth_left: usize,
    pub items: usize,
}
pub static EMPTY_RAW_TABLE: EmptyRawTableShape = EmptyRawTableShape {
    ctrl: &EMPTY_CTRL_GROUP,
    bucket_mask: 0,
    growth_left: 0,
    items: 0,
};

// 5c. BookOrder serde field alias table (320 B: 0x648be80)
pub static BOOK_ORDER_FIELD_ALIASES: [(&'static str, &'static str); 10] = [
    ("p", "prev_key"),
    ("n", "next_key"),
    ("i", "is_position_tpsl"),
    ("r", "resting_sz"),
    ("O", "orig_sz"),
    ("P", "priority_rate"),
    ("u", "user"),
    ("t", "tif"),
    ("c", "core"),
    ("o", "oid"),
];

// 5d. dyn Trait vtables (all 7 shapes needed across orderbook + risk)
pub trait OneMethod { fn invoke(&self) -> usize; }
pub trait TwoMethods { fn m0(&self) -> usize; fn m1(&self) -> usize; }

#[derive(Copy, Clone)] pub struct ZstS0A1;
#[derive(Copy, Clone)] pub struct CopyS1A1(pub u8);
#[derive(Copy, Clone)] pub struct CopyS8A8(pub u64);
pub struct DropS32A8 { pub tag: u64, pub buf: Vec<u8> }
pub struct DropS56A8 { pub pad: [u64; 4], pub buf: Vec<u8> }
pub struct DropS112A16 { pub pad: [u128; 5], pub buf: Vec<u8> }

impl OneMethod for ZstS0A1 { #[inline(never)] fn invoke(&self) -> usize { 0 } }
impl OneMethod for CopyS1A1 { #[inline(never)] fn invoke(&self) -> usize { self.0 as usize } }
impl OneMethod for CopyS8A8 { #[inline(never)] fn invoke(&self) -> usize { self.0 as usize } }
impl OneMethod for DropS32A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len().wrapping_add(self.tag as usize) } }
impl OneMethod for DropS56A8 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len().wrapping_add(self.pad[0] as usize) } }
impl OneMethod for DropS112A16 { #[inline(never)] fn invoke(&self) -> usize { self.buf.len() } }
impl TwoMethods for CopyS8A8 {
    #[inline(never)] fn m0(&self) -> usize { self.0 as usize }
    #[inline(never)] fn m1(&self) -> usize { (self.0 as usize).wrapping_add(1) }
}

const _: () = assert!(core::mem::size_of::<ZstS0A1>() == 0 && core::mem::align_of::<ZstS0A1>() == 1);
const _: () = assert!(core::mem::size_of::<CopyS1A1>() == 1 && core::mem::align_of::<CopyS1A1>() == 1);
const _: () = assert!(core::mem::size_of::<CopyS8A8>() == 8 && core::mem::align_of::<CopyS8A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS32A8>() == 32 && core::mem::align_of::<DropS32A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS56A8>() == 56 && core::mem::align_of::<DropS56A8>() == 8);
const _: () = assert!(core::mem::size_of::<DropS112A16>() == 112 && core::mem::align_of::<DropS112A16>() == 16);

#[inline(never)] pub fn unsize_one_zst(x: &ZstS0A1) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_one_s1(x: &CopyS1A1) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_one_s8(x: &CopyS8A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_one_s32(x: &DropS32A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_one_s56(x: &DropS56A8) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_one_s112(x: &DropS112A16) -> &dyn OneMethod { x }
#[inline(never)] pub fn unsize_two_s8(x: &CopyS8A8) -> &dyn TwoMethods { x }

// ============================================================================
// 6. .data registrable object (64 B std::sync::LazyLock<[u8; 56]>: 0x64fb8b0/e8)
// ============================================================================

#[inline(never)]
fn init_lazy_56() -> [u8; 56] {
    [0u8; 56]
}
pub static LAZY_LOCK_64: LazyLock<[u8; 56]> = LazyLock::new(init_lazy_56);

// ============================================================================
// 7. Rule-4 pointer-only .data.rel.ro shapes (audited in records.json, excluded from shard)
// ============================================================================

thread_local! {
    pub static RANDOM_STATE_SEED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}
#[inline(never)] pub fn read_local_key_seed() -> (u64, u64) { RANDOM_STATE_SEED.with(|c| c.get()) }
pub static LOCAL_KEY_INNER: fn() -> (u64, u64) = read_local_key_seed;

#[repr(C)]
pub struct BytesVtableShape {
    pub clone_fn: fn(usize) -> usize,
    pub to_vec_fn: fn(usize) -> usize,
    pub to_mut_fn: fn(usize) -> usize,
    pub is_unique_fn: fn(usize) -> bool,
    pub drop_fn: fn(usize),
}
#[inline(never)] fn bv_clone(x: usize) -> usize { x.wrapping_add(1) }
#[inline(never)] fn bv_to_vec(x: usize) -> usize { x.wrapping_add(2) }
#[inline(never)] fn bv_to_mut(x: usize) -> usize { x.wrapping_add(3) }
#[inline(never)] fn bv_is_unique(x: usize) -> bool { x == 1 }
#[inline(never)] fn bv_drop(x: usize) { let _ = x; }
pub static BYTES_VTABLE_SHAPE: BytesVtableShape = BytesVtableShape {
    clone_fn: bv_clone, to_vec_fn: bv_to_vec, to_mut_fn: bv_to_mut,
    is_unique_fn: bv_is_unique, drop_fn: bv_drop,
};

static PTR_ANCHOR: u8 = 0x41;
pub static STR_PTR_TABLE_8: [&'static u8; 8] = [&PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR];
pub static STR_PTR_TABLE_11: [&'static u8; 11] = [&PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR];
pub static STR_PTR_TABLE_22: [&'static u8; 22] = [&PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR];
pub static STR_PTR_TABLE_55: [&'static u8; 55] = [&PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR, &PTR_ANCHOR];

#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_01("a", &mut s);
    let _ = fmt_02("a", "b", &1, &2, "e", &mut s);
    let _ = fmt_03("a", &mut s);
    let _ = fmt_04("a", "b", &1, "d", &mut s);
    let _ = fmt_05("a", "b", &mut s);
    let _ = fmt_06("a", &1, "c", &mut s);
    let _ = fmt_07(&1, &1.0, &1.0, &1.0, &1.0, &mut s);
    let _ = fmt_08("a", &1, &2, "d", &mut s);
    let _ = fmt_09("a", &1, &1.0, &1.0, &1.0, &mut s);
    let _ = fmt_10("a", &1, &1.0, &1.0, &mut s);
    let _ = fmt_11(&1, &2, &mut s);
    let _ = fmt_12("a", "b", &1, &1.0, &1.0, &mut s);
    let _ = fmt_13("a", &1, &mut s);
    acc = acc
        .wrapping_add(F64_PAIR_HALF[0].to_bits())
        .wrapping_add(F64_PAIR_HALF_MAX[0].to_bits())
        .wrapping_add(F64_NEG_0_2.to_bits())
        .wrapping_add(F64_1_001.to_bits())
        .wrapping_add(ADDR_FF_20[0] as u64)
        .wrapping_add(NAIVE_DATETIME_UNIX_EPOCH[0] as u64)
        .wrapping_add(POW10_F64_256[25].to_bits())
        .wrapping_add(BOOL_TABLE_11[1] as u64)
        .wrapping_add(U8_MAP_27_A[0] as u64)
        .wrapping_add(U8_MAP_27_B[0] as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(STR_SLICE_4.len() as u64)
        .wrapping_add(STR_SLICE_29.len() as u64)
        .wrapping_add(STR_SLICE_33.len() as u64)
        .wrapping_add(STR_SLICE_38.len() as u64)
        .wrapping_add(EMPTY_RAW_TABLE.ctrl[0] as u64)
        .wrapping_add(BOOK_ORDER_FIELD_ALIASES[0].1.len() as u64)
        .wrapping_add(LAZY_LOCK_64[0] as u64)
        .wrapping_add((LOCAL_KEY_INNER)().0)
        .wrapping_add((BYTES_VTABLE_SHAPE.clone_fn)(1) as u64)
        .wrapping_add(*STR_PTR_TABLE_8[0] as u64)
        .wrapping_add(*STR_PTR_TABLE_11[0] as u64)
        .wrapping_add(*STR_PTR_TABLE_22[0] as u64)
        .wrapping_add(*STR_PTR_TABLE_55[0] as u64);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
