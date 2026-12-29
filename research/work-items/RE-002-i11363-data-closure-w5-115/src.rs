#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::cell::Cell;
use core::fmt::{self, Arguments};

// ============================================================================
// 1. evm-rpc format_args! templates (Rust 1.95.0 core::fmt::Arguments encoding)
// ============================================================================

#[inline(never)]
pub fn fmt_http_read_body(err: &str, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("http_read_body:{err}"))
}

#[inline(never)]
pub fn fmt_parse_raw_tx_response(err: &str, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!(
        "unable to parse raw transaction response: {err}"
    ))
}

#[inline(never)]
pub fn fmt_http_send_request_raw(err: &str, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("http_send_request_raw:{err}"))
}

#[inline(never)]
pub fn fmt_unsupported_chain_forward(chain: &u64, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!(
        "unsupported chain for evm rpc tx forwarding chain={chain}"
    ))
}

#[inline(never)]
pub fn fmt_unable_to_forward_raw_tx(err: &str, sink: &mut dyn fmt::Write) -> fmt::Result {
    sink.write_fmt(format_args!("unable to forward raw transaction: {err}"))
}

// ============================================================================
// 2. Numeric & length lookup constants (assets + evm-rpc)
// ============================================================================

// assets 0x4597b8 (8 B, caller 0x38d9ee0): 14 days in seconds (14 * 86400.0)
pub static F64_FOURTEEN_DAYS_SECS: f64 = 1_209_600.0;

// evm-rpc 0x602e58 (24 B, caller 0x2a07040): lengths of the 3 EIP-7702 error strings
pub static EIP7702_ERR_LENS: [usize; 3] = [28, 36, 28];

// ============================================================================
// 3. String literals (dex-registry + evm-rpc)
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    // dex-registry (caller 0x535ec80: 0x924dbf, 0x924dc4, 0x924dd3)
    "books",
    "funding_tracker",
    "twap_tracker",
    // evm-rpc (caller 0x17480e0: 0x4806a1, 0x4806c8, 0x4806fd, 0x480709, 0x4807f9)
    "https://rpc.hyperliquid-testnet.xyz/evm",
    "https://rpc.hyperliquid.xyz/evm",
    "Content-Type",
    "%Y-%m-%dT%H:%M:%S%.3fZ",
    "content-type",
];

// ============================================================================
// 4. LLVM relative switch jump tables with exact arm counts & equivalence classes
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

// 4a. 4 distinct arms (0, 1, 2, 3):
// Matches l1-shared 0x60920c (0x2bb7270) and evm-rpc 0x4804ac, 0x4804d0, 0x4804e0, 0x4804f0 (0x17480e0).
#[inline(never)]
pub fn jt_4_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 1); arm_op(acc, 10); }
        1 => { arm_op(acc, 20); f(acc, 2); }
        2 => { f(acc, 3); f(acc, 30); arm_op(acc, 300); }
        3 => { arm_op(acc, 40); arm_op(acc, 400); f(acc, 4); }
        _ => {}
    }
}

// 4b. 5 distinct arms (0, 1, 2, 3, 4):
// Matches evm-rpc 0x4804bc (0x17480e0).
#[inline(never)]
pub fn jt_5_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 11); arm_op(acc, 101); }
        1 => { arm_op(acc, 202); f(acc, 22); }
        2 => { f(acc, 33); f(acc, 34); arm_op(acc, 303); }
        3 => { arm_op(acc, 404); arm_op(acc, 405); f(acc, 44); }
        4 => { f(acc, 55); arm_op(acc, 505); f(acc, 56); }
        _ => {}
    }
}

// 4c. 4 entries, 2 distinct arms (0, 1, 1, 0):
// Matches l1-shared 0x927af8 (0x55defd0): 4-variant enum where variants 0|3 check (!c1 || c2)
// and variants 1|2 check (!c1).
#[repr(u8)]
#[derive(Copy, Clone)]
pub enum FourState {
    A = 0,
    B = 1,
    C = 2,
    D = 3,
}

#[inline(never)]
pub fn jt_4_sym_0110(s: FourState, c1: bool, c2: bool, acc: &mut u64, f: fn(&mut u64, u64)) -> bool {
    match s {
        FourState::A => { if !c1 || c2 { f(acc, 1); return false; } }
        FourState::B => { if !c1 { f(acc, 1); return false; } }
        FourState::C => { if !c1 { f(acc, 1); return false; } }
        FourState::D => { if !c1 || c2 { f(acc, 1); return false; } }
    }
    arm_op(acc, 99);
    true
}

// 4d. 16 entries, 14 distinct arms (0,1,2,3,4,5,6,7,8,9,4,10,11,12,4,13):
// Matches dex-registry 0x608b08 (0x2ba4330) and 0x7cd098 (0x444e060).
#[inline(never)]
pub fn jt_16_deploy_action(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 1); arm_op(acc, 101); }
        1 => { arm_op(acc, 102); f(acc, 2); }
        2 => { f(acc, 3); f(acc, 13); arm_op(acc, 103); }
        3 => { arm_op(acc, 104); arm_op(acc, 204); f(acc, 4); }
        4 | 10 | 14 => { f(acc, 5); arm_op(acc, 105); f(acc, 15); }
        5 => { arm_op(acc, 106); f(acc, 6); f(acc, 16); }
        6 => { f(acc, 7); f(acc, 17); f(acc, 27); }
        7 => { arm_op(acc, 108); f(acc, 8); arm_op(acc, 208); }
        8 => { f(acc, 9); arm_op(acc, 109); arm_op(acc, 209); }
        9 => { arm_op(acc, 110); arm_op(acc, 210); arm_op(acc, 310); }
        11 => { f(acc, 12); f(acc, 22); arm_op(acc, 112); f(acc, 32); }
        12 => { arm_op(acc, 113); f(acc, 13); arm_op(acc, 213); f(acc, 23); }
        13 => { f(acc, 14); arm_op(acc, 114); f(acc, 24); arm_op(acc, 214); }
        15 => { arm_op(acc, 116); f(acc, 16); f(acc, 26); arm_op(acc, 216); }
        _ => {}
    }
}

// ============================================================================
// 5. .data.rel.ro registrable object (evm-rpc 0x640f180, 32 B: 8 reloc + 24 non-reloc)
// ============================================================================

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

// ============================================================================
// 6. .data.rel.ro pointer-only object shapes (Rule 4: audited in records.json, excluded from shard)
// ============================================================================

// 6a. std::thread::local::LocalKey<Cell<(u64, u64)>> (8 B, 1 R_X86_64_RELATIVE to .text)
thread_local! {
    pub static RANDOM_STATE_SEED: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

#[inline(never)]
pub fn read_local_key_seed() -> (u64, u64) {
    RANDOM_STATE_SEED.with(|c| c.get())
}

pub static LOCAL_KEY_INNER: fn() -> (u64, u64) = read_local_key_seed;

// 6b. 8-entry string pointer table (64 B, 8 R_X86_64_RELATIVE):
// Matches dex-registry SubDeployerVariant tables 0x644f608, 0x648e110, 0x64ab8e8.
pub static SUB_DEPLOYER_VARIANT_PTRS: [&'static u8; 8] = [
    &b"modifyApproval"[0],
    &b"modifyBackstopLiquidator"[0],
    &b"setReduceOnly"[0],
    &b"cancel"[0],
    &b"cancelAll"[0],
    &b"order"[0],
    &b"sendAsset"[0],
    &b"setOracle"[0],
];

// 6c. 3-entry string pointer table (24 B, 3 R_X86_64_RELATIVE):
// Matches assets MarginMode tables 0x6433cd0, 0x64a1fc8 and evm-rpc EIP-7702 table 0x6445a70.
pub static THREE_STR_PTR_TABLE: [&'static u8; 3] = [
    &b"Eip7702 is not 23 bytes long"[0],
    &b"Bytecode is not starting with 0xEF01"[0],
    &b"Unsupported Eip7702 version."[0],
];

// 6d. 5-fn-pointer custom vtable (40 B, 5 R_X86_64_RELATIVE):
// Matches evm-rpc bytes::Bytes custom vtables 0x6403fc0, 0x6404008, 0x64040c0, 0x64040e8, 0x6453c10.
#[repr(C)]
pub struct BytesVtableShape {
    pub clone_fn: fn(usize) -> usize,
    pub to_vec_fn: fn(usize) -> usize,
    pub to_mut_fn: fn(usize) -> usize,
    pub is_unique_fn: fn(usize) -> bool,
    pub drop_fn: fn(usize),
}

#[inline(never)]
fn bv_clone(x: usize) -> usize {
    x.wrapping_add(1)
}
#[inline(never)]
fn bv_to_vec(x: usize) -> usize {
    x.wrapping_add(2)
}
#[inline(never)]
fn bv_to_mut(x: usize) -> usize {
    x.wrapping_add(3)
}
#[inline(never)]
fn bv_is_unique(x: usize) -> bool {
    x == 1
}
#[inline(never)]
fn bv_drop(x: usize) {
    let _ = x;
}

pub static BYTES_VTABLE_SHAPE: BytesVtableShape = BytesVtableShape {
    clone_fn: bv_clone,
    to_vec_fn: bv_to_vec,
    to_mut_fn: bv_to_mut,
    is_unique_fn: bv_is_unique,
    drop_fn: bv_drop,
};

// Keep all statics and functions live in the compiled object.
#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    let mut s = String::new();
    let _ = fmt_http_read_body("e", &mut s);
    let _ = fmt_parse_raw_tx_response("e", &mut s);
    let _ = fmt_http_send_request_raw("e", &mut s);
    let _ = fmt_unsupported_chain_forward(&999, &mut s);
    let _ = fmt_unable_to_forward_raw_tx("e", &mut s);
    acc = acc
        .wrapping_add(F64_FOURTEEN_DAYS_SECS.to_bits())
        .wrapping_add(EIP7702_ERR_LENS[0] as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(EMPTY_RAW_TABLE.ctrl[0] as u64)
        .wrapping_add((LOCAL_KEY_INNER)().0)
        .wrapping_add(*SUB_DEPLOYER_VARIANT_PTRS[0] as u64)
        .wrapping_add(*THREE_STR_PTR_TABLE[0] as u64)
        .wrapping_add((BYTES_VTABLE_SHAPE.clone_fn)(1) as u64);
    let _: Arguments<'_> = format_args!("{acc}");
    acc as usize
}
