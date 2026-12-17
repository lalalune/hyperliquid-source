//! Independently authored reconstruction of the node #115 HyperEVM read
//! precompile `0x0809` (`0x38e3b40..0x38e3ced`). Names are descriptive.
#![forbid(unsafe_code)]

use alloy_primitives::Bytes;
use alloy_sol_types::SolValue;
use std::borrow::Cow;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

const MAX_INPUT_LEN: usize = 2000;
const BASE_GAS: u64 = 1000;
const GAS_PER_BYTE: u64 = 33;

/// Only the field at `+0x28` is observed here.
pub struct L1View {
    pub unread: [u64; 5],
    pub block_number: u64,
}

/// Only the pointer at `+0x30` is observed here.
#[repr(C)]
pub struct ReadContext<'a> {
    pub unread: [u64; 6],
    pub l1: &'a L1View,
}

#[repr(C)]
pub struct ReadOutput {
    pub bytes: Bytes,
    pub gas_used: u64,
}

/// `OutOfGas` is the first niche after `Cow`'s borrowed tag
/// (`0x8000_0000_0000_0001`). The other variants are not established here.
pub enum ReadError {
    OutOfGas,
    Unresolved,
    Other(Cow<'static, str>),
}

type ReadResult = Result<ReadOutput, ReadError>;

fn input_gas(len: usize) -> Option<u64> {
    if len > MAX_INPUT_LEN {
        None
    } else {
        Some(BASE_GAS + GAS_PER_BYTE * len as u64)
    }
}

/// Charge for the input, read, charge for the output.
#[inline(always)]
fn run_read(
    input: &[u8],
    gas_limit: u64,
    read: impl FnOnce(&[u8]) -> Result<Bytes, ReadError>,
) -> ReadResult {
    let gas = match input_gas(input.len()) {
        Some(gas) if gas <= gas_limit => gas,
        _ => return Err(ReadError::OutOfGas),
    };
    let bytes = read(input)?;
    let gas_used = gas + GAS_PER_BYTE * bytes.len() as u64;
    if gas_used > gas_limit {
        return Err(ReadError::OutOfGas);
    }
    Ok(ReadOutput { bytes, gas_used })
}

#[inline(never)]
pub fn l1_block_number(ctx: &ReadContext<'_>, input: &[u8], gas_limit: u64) -> ReadResult {
    run_read(input, gas_limit, |_| Ok(ctx.l1.block_number.abi_encode().into()))
}

fn main() {
    let f: fn(&ReadContext<'_>, &[u8], u64) -> ReadResult = l1_block_number;
    core::hint::black_box(f);
}
