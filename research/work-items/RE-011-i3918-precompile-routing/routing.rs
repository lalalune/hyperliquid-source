#![forbid(unsafe_code)]
#![allow(dead_code, unused_variables)]

//! Independently authored clean-room Rust reconstruction of two HyperEVM
//! first-party functions in Linux x86-64 node #115:
//! - `0x38be030..0x38be494` (1,124 B): 21-address HyperEVM read precompile dispatcher
//! - `0x38c0450..0x38c0503` (179 B): CoreWriter 5-decimal fixed-point string formatter (`1e5`)
//!
//! Target: `artifacts/node/115/hl-node`,
//! SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

use core::ptr::NonNull;
use std::collections::BTreeSet;

pub type Address = [u8; 20];

pub struct OutputBytes {
    pub ptr: NonNull<u8>,
    pub len: usize,
    pub data: usize,
    pub vtable: &'static (),
}

pub struct PrecompileOutput {
    pub gas_used: u64,
    pub bytes: OutputBytes,
}

pub enum PrecompileError {
    FatalPlaceholder,
    OutOfGas,
    Other(String),
}

pub type PrecompileResult = Result<PrecompileOutput, PrecompileError>;

#[repr(C)]
pub struct ReadPrecompileEntry {
    pub addr: Address,
    pub func: fn(&ReadPrecompileCtx<'_>, &[u8], u64) -> PrecompileResult,
}

#[repr(C)]
pub struct ReadPrecompileCtx<'a> {
    pub header_words: [u64; 7],
    pub disabled_precompiles: &'a BTreeSet<Address>,
}

macro_rules! mk_read_cb {
    ($name:ident, $id:expr) => {
        #[inline(never)]
        fn $name(_ctx: &ReadPrecompileCtx<'_>, _input: &[u8], _gas: u64) -> PrecompileResult {
            core::hint::black_box($id);
            Err(PrecompileError::OutOfGas)
        }
    };
}

mk_read_cb!(cb_0800, 0u8);
mk_read_cb!(cb_0813, 1u8);
mk_read_cb!(cb_0801, 2u8);
mk_read_cb!(cb_0802, 3u8);
mk_read_cb!(cb_0803, 4u8);
mk_read_cb!(cb_0804, 5u8);
mk_read_cb!(cb_0805, 6u8);
mk_read_cb!(cb_0806, 7u8);
mk_read_cb!(cb_0807, 8u8);
mk_read_cb!(cb_0808, 9u8);
mk_read_cb!(cb_0809, 10u8);
mk_read_cb!(cb_080a, 11u8);
mk_read_cb!(cb_080b, 12u8);
mk_read_cb!(cb_080c, 13u8);
mk_read_cb!(cb_080d, 14u8);
mk_read_cb!(cb_080e, 15u8);
mk_read_cb!(cb_080f, 16u8);
mk_read_cb!(cb_0810, 17u8);
mk_read_cb!(cb_0811, 18u8);
mk_read_cb!(cb_0812, 19u8);
mk_read_cb!(cb_0814, 20u8);

static READ_PRECOMPILE_ENTRIES: [ReadPrecompileEntry; 21] = [
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x00], func: cb_0800 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x13], func: cb_0813 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x01], func: cb_0801 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x02], func: cb_0802 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x03], func: cb_0803 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x04], func: cb_0804 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x05], func: cb_0805 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x06], func: cb_0806 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x07], func: cb_0807 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x08], func: cb_0808 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x09], func: cb_0809 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0a], func: cb_080a },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0b], func: cb_080b },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0c], func: cb_080c },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0d], func: cb_080d },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0e], func: cb_080e },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x0f], func: cb_080f },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x10], func: cb_0810 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x11], func: cb_0811 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x12], func: cb_0812 },
    ReadPrecompileEntry { addr: [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0x08,0x14], func: cb_0814 },
];

/// Reconstructs `0x38be030..0x38be494` (1,124 B).
#[inline(never)]
pub fn evm_read_precompile_dispatcher(
    ctx: &ReadPrecompileCtx<'_>,
    addr: &Address,
    input: &[u8],
    gas_limit: u64,
) -> Option<PrecompileResult> {
    let entry = READ_PRECOMPILE_ENTRIES.iter().find(|e| &e.addr == addr)?;
    if ctx.disabled_precompiles.contains(addr) {
        return Some(Err(PrecompileError::OutOfGas));
    }
    Some((entry.func)(ctx, input, gas_limit))
}

pub struct UnvalidatedDecimal(pub String);

/// Reconstructs `0x38c0450..0x38c0503` (179 B): formats a 1e5-scaled CoreWriter
/// fixed-point value as `"{whole}"` when exact or `"{whole}.{frac:05}"` otherwise.
#[inline(never)]
fn evm_format_scaled_1e5(raw: u64) -> UnvalidatedDecimal {
    let whole = raw / 100_000;
    let frac = raw % 100_000;
    let width = 5usize;
    let s = if frac == 0 {
        format!("{whole}")
    } else {
        format!("{whole}.{frac:0width$}")
    };
    UnvalidatedDecimal(s)
}

pub fn retain_format_scaled_1e5(raw: u64) -> UnvalidatedDecimal {
    evm_format_scaled_1e5(raw)
}
