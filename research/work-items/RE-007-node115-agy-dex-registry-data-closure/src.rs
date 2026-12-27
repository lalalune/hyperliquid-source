#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::cell::Cell;
use core::fmt::{self, Arguments};

// --- 1. Format templates (Rust 1.95.0 core::fmt::Arguments template encoding) ---

#[inline(never)]
pub fn fmt_colon(x: &u64, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("{x}:"))
}

#[inline(never)]
pub fn fmt_perp_dex_full_name_limit(limit: &usize, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!(
        "Perp DEX full name can be at most {limit} characters long"
    ))
}

#[inline(never)]
pub fn fmt_asset_name_len_range(limit: &usize, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!(
        "asset name must be between 1 and {limit} characters"
    ))
}

// --- 2. Numeric / SIMD / length lookup constants ---

pub static F64_PAIR_1_0_1_5: [f64; 2] = [1.0, 1.5];
pub static F64_PAIR_3600_300: [f64; 2] = [3600.0, 300.0];
pub static U64_QUAD_ASSET_LIMITS: [u64; 4] = [15, 100, 100, 150];
pub static F64_QUAD_5_0_ZEROS: [f64; 4] = [5.0, 0.0, 0.0, 0.0];
pub static BYTES_NO_RESERVE_DEPLOYMENTS: &[u8; 32] = b"no reserve deployments remaining";
pub static F64_2_5: f64 = 2.5;
pub static PERP_DEX_NAME_ERR_LENS: [usize; 3] = [53, 25, 48];

// --- 3. Relative-offset string lookup table (0x446a860 -> 0x7d35d0 + 0x7d35e8) ---

#[repr(u8)]
#[derive(Copy, Clone)]
pub enum PerpDexNameErr {
    BadLen = 0,
    Canonical = 1,
    NotLower = 2,
}

#[inline(never)]
pub fn perp_dex_name_err_msg(kind: PerpDexNameErr) -> &'static str {
    match kind {
        PerpDexNameErr::BadLen => "Perp DEX name must be between 2 and 4 characters long",
        PerpDexNameErr::Canonical => "cannot use canonical name",
        PerpDexNameErr::NotLower => "Perp DEX name only accepts lower case characters",
    }
}

// --- 4. All .rodata string literals (error messages, serde field names, Expecting strings) ---

pub static RODATA_STRINGS: &[&str] = &[
    "deployer label already set",
    "duplicate deployer label",
    "tuple struct SubDeployers",
    "oracle_updater",
    "fee_recipient",
    "asset_to_oi_cap",
    "sub_deployers",
    "unexpected deployer",
    "unexpected first token",
    "unexpected second token",
    "duplicate token names not currently allowed",
    "token_id already exists",
    "too many tokens",
    "cannot use canonical name",
    "weiDecimals must be at least szDecimals + 5",
    "szDecimals too large",
    "cannot use name of existing perp asset",
    "books",
    "funding_tracker",
    "twap_tracker",
    "perp_to_annotation",
    "limits",
    "schema",
    "state",
    "ss",
    "assets_at_open_interest_cap",
    "enum DexDisabledState",
    "Collateral asset not supported",
    "duplicate perp DEX name",
    "too many perp DEXs",
    "Perp DEX name must be between 2 and 4 characters long",
    "Perp DEX name only accepts lower case characters",
    "can deploy at most one DEX",
    "cross margin not supported",
    "Too many assets in perp dex",
    "asset name only accepts upper case characters and digits",
    "reserve deployments not available for main dex",
    "cannot set deployer as sub-deployer",
    "too many sub-deployers",
    "duplicate sub-deployer",
];

// --- 5. LLVM relative switch jump tables with matching arm counts & equivalence classes ---
// Use an opaque extern-free sink via function pointers so LLVM cannot fold arms into a select/cmov
// and genuinely emits a 4-byte relative jump table in .rodata.<fn> for every switch.

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

#[inline(never)]
pub fn jt_5_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    // Matches 0x5d1894 (0x1f3dfb0) and 0x7c0708 (0x4061e10): 5 distinct arms (0,1,2,3,4).
    match tag {
        0 => { f(acc, 11); arm_op(acc, 101); }
        1 => { arm_op(acc, 202); f(acc, 22); }
        2 => { f(acc, 33); f(acc, 34); arm_op(acc, 303); }
        3 => { arm_op(acc, 404); arm_op(acc, 405); f(acc, 44); }
        4 => { f(acc, 55); arm_op(acc, 505); f(acc, 56); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_4_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    // Matches 0x60922c, 0x60923c, 0x60a4f4, 0x92658c, 0x92659c: 4 distinct arms (0,1,2,3).
    match tag {
        0 => { f(acc, 1); arm_op(acc, 10); }
        1 => { arm_op(acc, 20); f(acc, 2); }
        2 => { f(acc, 3); f(acc, 30); arm_op(acc, 300); }
        3 => { arm_op(acc, 40); arm_op(acc, 400); f(acc, 4); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_7_shared_1_6(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    // Matches 0x60a504 (0x2beecd0): 7 entries with arm classes (0,1,2,3,4,5,1).
    match tag {
        0 => { f(acc, 1); arm_op(acc, 11); }
        1 | 6 => { arm_op(acc, 22); f(acc, 2); }
        2 => { f(acc, 3); f(acc, 33); arm_op(acc, 333); }
        3 => { arm_op(acc, 44); arm_op(acc, 444); f(acc, 4); }
        4 => { f(acc, 5); arm_op(acc, 55); f(acc, 555); }
        5 => { arm_op(acc, 66); f(acc, 6); f(acc, 666); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_8_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    // Matches 0x7bfe84 (0x3ffbbf0): 8 distinct arms (0,1,2,3,4,5,6,7).
    match tag {
        0 => { f(acc, 1); arm_op(acc, 11); }
        1 => { arm_op(acc, 22); f(acc, 2); }
        2 => { f(acc, 3); f(acc, 33); arm_op(acc, 333); }
        3 => { arm_op(acc, 44); arm_op(acc, 444); f(acc, 4); }
        4 => { f(acc, 5); arm_op(acc, 55); f(acc, 555); }
        5 => { arm_op(acc, 66); f(acc, 6); f(acc, 666); }
        6 => { f(acc, 7); f(acc, 77); f(acc, 777); }
        7 => { arm_op(acc, 88); f(acc, 8); arm_op(acc, 888); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_14_perpdex_fields(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    // Matches 0x7c02c8 (0x4042ae0): 14 entries with classes (0,1,1,1,1,1,1,2,1,1,3,1,1,4).
    match tag {
        0 => { f(acc, 1); arm_op(acc, 11); }
        7 => { arm_op(acc, 22); f(acc, 2); }
        10 => { f(acc, 3); f(acc, 33); arm_op(acc, 333); }
        13 => { arm_op(acc, 44); arm_op(acc, 444); f(acc, 4); }
        _ => { f(acc, 9); arm_op(acc, 99); f(acc, 999); }
    }
}

#[inline(never)]
pub fn jt_29_hip3_fields(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    // Matches 0x7bf7a4 (0x3fac2d0): 29 entries with classes (0,1,1,2,3,1,...,1,4).
    match tag {
        0 => { f(acc, 1); arm_op(acc, 11); }
        3 => { arm_op(acc, 22); f(acc, 2); }
        4 => { f(acc, 3); f(acc, 33); arm_op(acc, 333); }
        28 => { arm_op(acc, 44); arm_op(acc, 444); f(acc, 4); }
        _ => { f(acc, 9); arm_op(acc, 99); f(acc, 999); }
    }
}

// --- 6. .data.rel.ro objects ---

// 6a. Empty hashbrown::raw::RawTable (0x646f048, 32 B: ctrl -> EMPTY_GROUP [0xff;16], 3 zero usizes)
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

// 6b. std::thread::local::LocalKey<Cell<(u64, u64)>> (8 B pointer-only .data.rel.ro shape:
// 0x641ce88, 0x6420040, 0x64624c8, 0x647b330, 0x64978f0)
thread_local! {
    pub static RANDOM_STATE_SEED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

#[inline(never)]
pub fn read_local_key_seed() -> (u64, u64) {
    RANDOM_STATE_SEED.with(|c| c.get())
}

// Keep all statics/functions live in the compiled object.
#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_colon(&acc, &mut s);
    let _ = fmt_perp_dex_full_name_limit(&32, &mut s);
    let _ = fmt_asset_name_len_range(&6, &mut s);
    acc = acc
        .wrapping_add(F64_PAIR_1_0_1_5[0].to_bits())
        .wrapping_add(F64_PAIR_3600_300[0].to_bits())
        .wrapping_add(U64_QUAD_ASSET_LIMITS[0])
        .wrapping_add(F64_QUAD_5_0_ZEROS[0].to_bits())
        .wrapping_add(BYTES_NO_RESERVE_DEPLOYMENTS[0] as u64)
        .wrapping_add(F64_2_5.to_bits())
        .wrapping_add(PERP_DEX_NAME_ERR_LENS[0] as u64)
        .wrapping_add(perp_dex_name_err_msg(PerpDexNameErr::BadLen).len() as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(EMPTY_RAW_TABLE.ctrl[0] as u64)
        .wrapping_add(read_local_key_seed().0);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
