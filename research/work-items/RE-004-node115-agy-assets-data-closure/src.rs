#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::cell::Cell;
use core::fmt::{self, Arguments};

// --- 1. Format templates (Rust 1.95.0 core::fmt::Arguments template encoding) ---

#[inline(never)]
pub fn fmt_or_hype(asset: &str, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("{asset} or HYPE"))
}

#[inline(never)]
pub fn fmt_asset_oi_exceeded(
    asset: &str,
    kind: &str,
    oi: &u64,
    sink: &mut dyn fmt::Write,
) -> fmt::Result {
    sink.write_fmt(format_args!(
        "Asset open interest exceeded cap asset={asset} kind={kind}, oi={oi}"
    ))
}

#[inline(never)]
pub fn fmt_total_oi_exceeded(
    total_oi: &u64,
    cap: &u64,
    sink: &mut dyn fmt::Write,
) -> fmt::Result {
    sink.write_fmt(format_args!(
        "Total open interest exceeded 10x of total open interest cap: total_open_interest={total_oi} total_open_interest_cap={cap}"
    ))
}

#[inline(never)]
pub fn fmt_invalid_price(
    kind: &str,
    asset: &u64,
    error: &str,
    sink: &mut dyn fmt::Write,
) -> fmt::Result {
    sink.write_fmt(format_args!(
        "Invalid {kind} price asset={asset} error={error}"
    ))
}

// --- 2. SIMD / byte-array / 4-byte .rodata constants ---

pub static SIMD_LIQUIDATED_ISOLA: [u8; 16] = *b"Liquidated Isola";
pub static SIMD_LIQUIDATED_CROSS: [u8; 16] = *b"Liquidated Cross";
pub static SIMD_ADDR_BB_HI4: [u32; 4] = [0xbbbb_bbbb, 0, 0, 0];
pub static SIMD_UIDATED_ISOLATED: [u8; 16] = *b"uidated Isolated";
pub static TOKEN_USDC_BYTES: [u8; 4] = *b"USDC";
pub static DEAD_EVM_ADDRESS: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xde, 0xad,
];

#[inline(never)]
pub fn is_liquidated_prefix(s: &str) -> bool {
    s.starts_with("Liquidated Cross") || s.starts_with("Liquidated Isolated")
}

// --- 3. All .rodata string literals (serde field names, error messages, token symbols) ---

pub static RODATA_STRINGS: &[&str] = &[
    "tokenToState",
    "tem",
    "c",
    "oracle",
    "external perp",
    "gas_auction_restart",
    "evm contract already set",
    "EVM extra wei decimals must be between -2 and 18",
    "USDT0",
    "outcome token already deployed",
    "token is not valid",
    "token is not outcome token",
    "quote token (e.g., 1 USDC or USDT)",
    "unable to unset usdc evm contract",
    "must unset usdc evm contract first",
    "frozen_users",
];

// --- 4. LLVM relative switch jump tables with matching arm counts & equivalence classes ---

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

#[inline(never)]
pub fn jt_4_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    // Matches 0x5f2b30 (0x269b140) and 0x9351f4 (0x57cbe30): 4 distinct arms (0,1,2,3).
    match tag {
        0 => { f(acc, 1); arm_op(acc, 10); }
        1 => { arm_op(acc, 20); f(acc, 2); }
        2 => { f(acc, 3); f(acc, 30); arm_op(acc, 300); }
        3 => { arm_op(acc, 40); arm_op(acc, 400); f(acc, 4); }
        _ => {}
    }
}

// Matches 0x657d40 (0x30177a0): 7-entry drop_in_place jump table with arm classes
// (0,0,1,1,1,2,2) where variants 0|1 drop a custom payload, 2|3|4|7 are no-drop (ja default),
// and 5|6 drop a String.
pub struct CustomDrop(pub u64);
impl Drop for CustomDrop {
    #[inline(never)]
    fn drop(&mut self) {
        core::hint::black_box(self.0);
    }
}

pub enum Drop8Enum {
    V0(CustomDrop),
    V1(CustomDrop),
    V2(u64),
    V3(u64),
    V4(u64),
    V5(String),
    V6(String),
    V7(u64),
}

#[inline(never)]
pub fn jt_7_grouped_2_3_2(v: Drop8Enum) {
    drop(v);
}

// --- 5. Pointer-only .data.rel.ro shapes ---

// 5a. std::thread::local::LocalKey<Cell<(u64, u64)>> (8 B pointer-only .data.rel.ro shape:
// 0x641ce88, 0x6420040, 0x64624c8, 0x647b330, 0x64978f0)
thread_local! {
    pub static RANDOM_STATE_SEED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

pub static LOCAL_KEY_REF: &'static std::thread::LocalKey<Cell<(u64, u64)>> = &RANDOM_STATE_SEED;

#[inline(never)]
pub fn read_local_key_seed() -> (u64, u64) {
    LOCAL_KEY_REF.with(|c| c.get())
}

// 5b. MarginMode 3-variant name pointer table (24 B pointer-only .data.rel.ro shape:
// 0x6440cf8 in 0x28ddb10, 0x64a8108 in 0x53a7350; split ptr table in .data.rel.ro + len table in .rodata)
static S_NORMAL: &[u8; 6] = b"normal";
static S_NOCROSS: &[u8; 7] = b"noCross";
static S_STRICT: &[u8; 14] = b"strictIsolated";
pub static MARGIN_MODE_PTRS: [&'static u8; 3] = [&S_NORMAL[0], &S_NOCROSS[0], &S_STRICT[0]];

#[repr(u8)]
#[derive(Copy, Clone)]
pub enum MarginMode {
    Normal = 0,
    NoCross = 1,
    StrictIsolated = 2,
}

#[inline(never)]
pub fn margin_mode_str(mode: MarginMode) -> &'static str {
    match mode {
        MarginMode::Normal => "normal",
        MarginMode::NoCross => "noCross",
        MarginMode::StrictIsolated => "strictIsolated",
    }
}

// Keep all statics/functions live in the compiled object.
#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_or_hype("USDC", &mut s);
    let _ = fmt_asset_oi_exceeded("BTC", "perp", &acc, &mut s);
    let _ = fmt_total_oi_exceeded(&acc, &100, &mut s);
    let _ = fmt_invalid_price("oracle", &acc, "err", &mut s);
    acc = acc
        .wrapping_add(SIMD_LIQUIDATED_ISOLA[0] as u64)
        .wrapping_add(SIMD_LIQUIDATED_CROSS[0] as u64)
        .wrapping_add(SIMD_ADDR_BB_HI4[0] as u64)
        .wrapping_add(SIMD_UIDATED_ISOLATED[0] as u64)
        .wrapping_add(TOKEN_USDC_BYTES[0] as u64)
        .wrapping_add(DEAD_EVM_ADDRESS[19] as u64)
        .wrapping_add(is_liquidated_prefix(&s) as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(read_local_key_seed().0)
        .wrapping_add(*MARGIN_MODE_PTRS[0] as u64)
        .wrapping_add(margin_mode_str(MarginMode::Normal).len() as u64);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
