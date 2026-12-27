#![forbid(unsafe_code)]
//! Zero-Cargo, `#![forbid(unsafe_code)]` Rust 1.95.0 clean-room probe emitting all
//! non-Location `.rodata`, `.data.rel.ro`, and `.data` objects for Wave 1 (Data Closure)
//! of component `evm` on Linux x86-64 node #115.
//!
//! The 5 `core::panic::Location` objects and their 3 `.rodata` filename strings
//! (`l1/src/evm/hash.rs`, `l1/src/evm/evm_db.rs`, `l1/src/evm/evm_state.rs`) are
//! compiled from `harness/locs/{hash,evm_db,evm_state}.rs` with `--remap-path-prefix`.

use std::fmt::{self, Write};
use std::sync::LazyLock;

// ============================================================================
// 1. .rodata 32-byte SIMD / B256 / U256 constants, f64 constant, u8 lookup table
// ============================================================================

/// 32-byte bytecode/codehash constant 1 (0x457580..0x4575a0, referenced by 0x5ace330 / 0x29620e0)
pub static B256_HASH_1: [u8; 32] = [
    0xd4, 0x88, 0xf9, 0x26, 0x3f, 0xe4, 0xb2, 0x12,
    0x77, 0xc9, 0x4c, 0xf7, 0x45, 0x4e, 0x21, 0x3f,
    0x7f, 0xfa, 0x20, 0x47, 0x84, 0x47, 0x6d, 0x97,
    0x95, 0xf7, 0x32, 0x04, 0x6e, 0xcb, 0x81, 0x21,
];

/// U256 Solidity short-string storage slot for "Wrapped HYPE" (len 12 -> 2*12 = 0x18; 0x4582a0..0x4582c0)
pub static U256_WRAPPED_HYPE_SLOT: [u8; 32] = [
    0x18, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, b'E', b'P', b'Y', b'H',
    b' ', b'd', b'e', b'p', b'p', b'a', b'r', b'W',
];

/// 32-byte bytecode/codehash constant 2 (0x458560..0x458580, referenced by 0x5ace330 / 0x29620e0)
pub static B256_HASH_2: [u8; 32] = [
    0x9f, 0xe5, 0x6f, 0xf8, 0xc0, 0xdb, 0x82, 0xc2,
    0x6d, 0x0b, 0x6e, 0x63, 0x75, 0x7e, 0x11, 0xae,
    0xfd, 0x9e, 0xc4, 0xcd, 0x0a, 0x65, 0x3d, 0xb8,
    0x1a, 0x8a, 0x36, 0xa2, 0x16, 0xe3, 0xdf, 0xe3,
];

/// U256 Solidity short-string storage slot for "WHYPE" (len 5 -> 2*5 = 0x0a; 0x458780..0x4587a0)
pub static U256_WHYPE_SLOT: [u8; 32] = [
    0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, b'E', b'P', b'Y', b'H', b'W',
];

/// Negative 1e14 f64 scaling constant (0x4599c8..0x4599d0, referenced by 0x38e64b0)
pub static F64_NEG_1E14: f64 = -100_000_000_000_000.0;

/// SpecId (15 variants) -> PrecompileSpecId lookup table (0x606f1f..0x606f2e, referenced by 0x2a6b7a0)
pub static SPEC_TO_PRECOMPILE_SPEC: [u8; 15] = [
    0, 0, 0, 0, 1, 1, 2, 3, 3, 3, 3, 4, 5, 6, 6,
];

/// Format template "{a}.{b:0width$}" (11 B: c0 01 2e d3 20 00 00 69 02 00 00; 0x7a08ee..0x7a08f9)
#[inline(never)]
pub fn emit_fmt_scaled_1e5(out: &mut String, x: u64) {
    let a = x / 100_000;
    let b = x % 100_000;
    let _ = write!(out, "{a}.{b:0width$}", width = 5);
}

// ============================================================================
// 2. .rodata string literals (all 37 unique strings covering all 68 string refs)
// ============================================================================

#[inline(never)]
pub fn emit_evm_strings(idx: usize) -> &'static [u8] {
    match idx {
        0 => b"maxFeePerGas",
        1 => b"accessList",
        2 => b"blobVersionedHashes",
        3 => b"authorizationList",
        4 => b"transactions",
        5 => b"ommers",
        6 => b"withdrawals",
        7 => b"unexpected tx type",
        8 => b"gas",
        9 => b"value",
        10 => b"input",
        11 => b"signature",
        12 => b"transaction",
        13 => b"TxLegacyWire",
        14 => b"BlockBodyWire",
        15 => b"TxEip1559Wire",
        16 => b"TxEip2930Wire",
        17 => b"TxEip4844Wire",
        18 => b"TxEip7702Wire",
        19 => b"EvmDbSerde",
        20 => b"put",
        21 => b"mrb",
        22 => b"evm_db",
        23 => b"block_hashes",
        24 => b"small",
        25 => b"big",
        26 => b"SealedBlockWire",
        27 => b"header",
        28 => b"address",
        29 => b"storageKeys",
        30 => b"chainId",
        31 => b"bytes",
        32 => b"Ok",
        33 => b"Error",
        34 => b"UnexpectedError",
        35 => b"gas_limit",
        36 => b"block",
        37 => b"system_txs",
        38 => b"tx",
        39 => b"receipt",
        40 => b"token",
        41 => b"tx_type",
        _ => b"success",
    }
}

// ============================================================================
// 3. .rodata switch jump-table probes (4, 5, and 6-entry relative-offset tables)
// ============================================================================

#[inline(never)]
fn jt_sink_a(x: u64) -> u64 { std::hint::black_box(x.wrapping_mul(3).wrapping_add(1)) }
#[inline(never)]
fn jt_sink_b(x: u64) -> u64 { std::hint::black_box(x.wrapping_mul(5).wrapping_add(2)) }
#[inline(never)]
fn jt_sink_c(x: u64) -> u64 { std::hint::black_box(x.wrapping_mul(7).wrapping_add(3)) }
#[inline(never)]
fn jt_sink_d(x: u64) -> u64 { std::hint::black_box(x.wrapping_mul(11).wrapping_add(4)) }
#[inline(never)]
fn jt_sink_e(x: u64) -> u64 { std::hint::black_box(x.wrapping_mul(13).wrapping_add(5)) }
#[inline(never)]
fn jt_sink_f(x: u64) -> u64 { std::hint::black_box(x.wrapping_mul(17).wrapping_add(6)) }

#[inline(never)]
pub fn emit_jt_4_0123(tag: usize, x: u64) -> u64 {
    match tag {
        0 => jt_sink_a(x) ^ 0x11,
        1 => jt_sink_b(x) ^ 0x22,
        2 => jt_sink_c(x) ^ 0x33,
        3 => jt_sink_d(x) ^ 0x44,
        _ => 0,
    }
}

#[inline(never)]
pub fn emit_jt_5_01234(tag: usize, x: u64) -> u64 {
    match tag {
        0 => jt_sink_a(x) ^ 0x101,
        1 => jt_sink_b(x) ^ 0x202,
        2 => jt_sink_c(x) ^ 0x303,
        3 => jt_sink_d(x) ^ 0x404,
        4 => jt_sink_e(x) ^ 0x505,
        _ => 0,
    }
}

#[inline(never)]
pub fn emit_jt_5_01232(tag: usize, x: u64) -> u64 {
    match tag {
        0 => jt_sink_a(x) ^ 0x111,
        1 => jt_sink_b(x) ^ 0x222,
        2 | 4 => jt_sink_c(x) ^ 0x333,
        3 => jt_sink_d(x) ^ 0x444,
        _ => 0,
    }
}

#[inline(never)]
pub fn emit_jt_6_012345(tag: usize, x: u64) -> u64 {
    match tag {
        0 => jt_sink_a(x) ^ 0x1001,
        1 => jt_sink_b(x) ^ 0x2002,
        2 => jt_sink_c(x) ^ 0x3003,
        3 => jt_sink_d(x) ^ 0x4004,
        4 => jt_sink_e(x) ^ 0x5005,
        5 => jt_sink_f(x) ^ 0x6006,
        _ => 0,
    }
}

#[inline(never)]
pub fn emit_jt_6_001220(tag: usize, x: u64) -> u64 {
    match tag {
        0 | 1 | 5 => {
            let a = jt_sink_a(x);
            let b = jt_sink_d(a);
            b ^ 0x1111
        }
        2 => {
            let a = jt_sink_b(x);
            let b = jt_sink_e(a);
            b ^ 0x2222
        }
        3 | 4 => {
            let a = jt_sink_c(x);
            let b = jt_sink_f(a);
            b ^ 0x3333
        }
        _ => 0,
    }
}

// ============================================================================
// 4. .data.rel.ro precompile tables (672 B read-precompiles, 280 B scaled-precompiles)
// ============================================================================

const fn addr_u16(lo: u16) -> [u8; 20] {
    let mut a = [0u8; 20];
    a[18] = (lo >> 8) as u8;
    a[19] = (lo & 0xff) as u8;
    a
}

#[inline(never)]
fn precompile_stub(x: usize) -> usize { std::hint::black_box(x.wrapping_add(1)) }

#[repr(C)]
pub struct ReadPrecompileEntry {
    pub address: [u8; 20],
    pub handler: fn(usize) -> usize,
}

/// 21-entry HyperEVM read-precompile table (672 B = 21 * 32 B; 0x646e4e0..0x646e780)
pub static READ_PRECOMPILE_TABLE: [ReadPrecompileEntry; 21] = [
    ReadPrecompileEntry { address: addr_u16(0x0800), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0813), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0801), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0802), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0803), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0804), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0805), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0806), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0807), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0808), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0809), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x080a), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x080b), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x080c), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x080d), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x080e), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x080f), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0810), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0811), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0812), handler: precompile_stub },
    ReadPrecompileEntry { address: addr_u16(0x0814), handler: precompile_stub },
];

#[repr(C)]
pub struct ScaledPrecompileEntry {
    pub address: [u8; 20],
    pub handler: fn(usize) -> usize,
    pub gas_scale: u64,
}

/// 7-entry HyperEVM scaled-precompile table (280 B = 7 * 40 B; 0x6492f30..0x6493048)
pub static SCALED_PRECOMPILE_TABLE: [ScaledPrecompileEntry; 7] = [
    ScaledPrecompileEntry { address: addr_u16(0x0001), handler: precompile_stub, gas_scale: 5 },
    ScaledPrecompileEntry { address: addr_u16(0x0005), handler: precompile_stub, gas_scale: 10 },
    ScaledPrecompileEntry { address: addr_u16(0x0006), handler: precompile_stub, gas_scale: 10 },
    ScaledPrecompileEntry { address: addr_u16(0x0007), handler: precompile_stub, gas_scale: 10 },
    ScaledPrecompileEntry { address: addr_u16(0x0008), handler: precompile_stub, gas_scale: 10 },
    ScaledPrecompileEntry { address: addr_u16(0x0009), handler: precompile_stub, gas_scale: 10 },
    ScaledPrecompileEntry { address: addr_u16(0x000a), handler: precompile_stub, gas_scale: 40 },
];

// ============================================================================
// 5. .data.rel.ro vtables (bytes::Bytes 5-slot Vtable, dyn Debug 112/16, LazyLock FnMut 8/8)
// ============================================================================

#[repr(C)]
pub struct BytesVtableShape {
    pub clone: fn(usize) -> usize,
    pub to_vec: fn(usize) -> usize,
    pub to_mut: fn(usize) -> usize,
    pub is_unique: fn(usize) -> bool,
    pub drop_fn: fn(usize),
}

fn vt_clone(x: usize) -> usize { x.wrapping_add(1) }
fn vt_to_vec(x: usize) -> usize { x.wrapping_add(2) }
fn vt_to_mut(x: usize) -> usize { x.wrapping_add(3) }
fn vt_is_unique(x: usize) -> bool { x == 1 }
fn vt_drop(x: usize) { let _ = std::hint::black_box(x); }

/// 40-byte all-pointer bytes::Bytes Vtable shape (0x64040c0, 0x64040e8, 0x6485430)
pub static BYTES_VTABLE_SHAPE: BytesVtableShape = BytesVtableShape {
    clone: vt_clone,
    to_vec: vt_to_vec,
    to_mut: vt_to_mut,
    is_unique: vt_is_unique,
    drop_fn: vt_drop,
};

#[repr(align(16))]
pub struct DebugSize112Align16 {
    pub data: [u128; 6],
    pub owned: Option<Box<u64>>,
}

impl fmt::Debug for DebugSize112Align16 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.owned)
    }
}

/// Emits 32-byte dyn Debug vtable (size=112, align=16, drop+fmt; 0x6484140)
#[inline(never)]
pub fn emit_debug_vtable_112_16() -> &'static dyn fmt::Debug {
    static INSTANCE: DebugSize112Align16 = DebugSize112Align16 {
        data: [0; 6],
        owned: None,
    };
    &INSTANCE as &dyn fmt::Debug
}

// ============================================================================
// 6. .data 4x 16-byte LazyLock statics (0x64fda40..0x64fda80) + 40 B FnMut vtable (0x64936c0)
// ============================================================================

#[inline(never)]
fn init_chain_spec_0() -> u64 { std::hint::black_box(998) }
#[inline(never)]
fn init_chain_spec_1() -> u64 { std::hint::black_box(999) }
#[inline(never)]
fn init_chain_spec_2() -> u64 { std::hint::black_box(1000) }
#[inline(never)]
fn init_chain_spec_3() -> u64 { std::hint::black_box(1001) }

pub static CHAIN_SPEC_LAZY_0: LazyLock<u64> = LazyLock::new(init_chain_spec_0);
pub static CHAIN_SPEC_LAZY_1: LazyLock<u64> = LazyLock::new(init_chain_spec_1);
pub static CHAIN_SPEC_LAZY_2: LazyLock<u64> = LazyLock::new(init_chain_spec_2);
pub static CHAIN_SPEC_LAZY_3: LazyLock<u64> = LazyLock::new(init_chain_spec_3);

#[inline(never)]
pub fn emit_chain_specs(which: usize) -> u64 {
    match which {
        0 => *CHAIN_SPEC_LAZY_0,
        1 => *CHAIN_SPEC_LAZY_1,
        2 => *CHAIN_SPEC_LAZY_2,
        _ => *CHAIN_SPEC_LAZY_3,
    }
}

#[inline(never)]
pub fn emit_all_roots() -> usize {
    (std::ptr::from_ref(&B256_HASH_1) as usize)
        ^ (std::ptr::from_ref(&U256_WRAPPED_HYPE_SLOT) as usize)
        ^ (std::ptr::from_ref(&B256_HASH_2) as usize)
        ^ (std::ptr::from_ref(&U256_WHYPE_SLOT) as usize)
        ^ (std::ptr::from_ref(&F64_NEG_1E14) as usize)
        ^ (std::ptr::from_ref(&SPEC_TO_PRECOMPILE_SPEC) as usize)
        ^ (std::ptr::from_ref(&READ_PRECOMPILE_TABLE) as usize)
        ^ (std::ptr::from_ref(&SCALED_PRECOMPILE_TABLE) as usize)
        ^ (std::ptr::from_ref(&BYTES_VTABLE_SHAPE) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_semantics_and_layouts() {
        let mut s = String::new();
        emit_fmt_scaled_1e5(&mut s, 123_456);
        assert_eq!(s, "1.23456");
        s.clear();
        emit_fmt_scaled_1e5(&mut s, 42);
        assert_eq!(s, "0.00042");
        assert_eq!(std::mem::size_of::<ReadPrecompileEntry>(), 32);
        assert_eq!(std::mem::size_of_val(&READ_PRECOMPILE_TABLE), 672);
        assert_eq!(std::mem::size_of::<ScaledPrecompileEntry>(), 40);
        assert_eq!(std::mem::size_of_val(&SCALED_PRECOMPILE_TABLE), 280);
        assert_eq!(std::mem::size_of::<BytesVtableShape>(), 40);
        assert_eq!(std::mem::size_of::<DebugSize112Align16>(), 112);
        assert_eq!(std::mem::align_of::<DebugSize112Align16>(), 16);
        assert_eq!(std::mem::size_of::<LazyLock<u64>>(), 16);
        assert_eq!(SPEC_TO_PRECOMPILE_SPEC.len(), 15);
        assert_eq!(F64_NEG_1E14.to_bits(), 0xc2d6_bcc4_1e90_0000);
        assert_eq!(emit_chain_specs(0), 998);
        assert_eq!(emit_chain_specs(1), 999);
        assert_eq!(emit_chain_specs(2), 1000);
        assert_eq!(emit_chain_specs(3), 1001);
        assert_eq!(emit_evm_strings(0), b"maxFeePerGas");
        assert_eq!(emit_evm_strings(42), b"success");
    }
}
