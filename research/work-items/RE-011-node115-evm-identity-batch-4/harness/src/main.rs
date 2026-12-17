//! Clean-room source for the ABI argument decoders of the node #115 read precompiles.
#![forbid(unsafe_code)]
use alloy_primitives::Address;
use alloy_sol_types::sol_data::{Address as A, Bool, String as Text, Uint};
use alloy_sol_types::{Result, SolType};
use std::hint::black_box as keep;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// `0x3896ec0`
#[inline(never)]
fn decode_u32(input: &[u8]) -> Result<(u32,)> {
    <(Uint<32>,)>::abi_decode_validate(input)
}
/// `0x3897020`
#[inline(never)]
fn decode_address_u64(input: &[u8]) -> Result<(Address, u64)> {
    <(A, Uint<64>)>::abi_decode_validate(input)
}
/// `0x3897200`
#[inline(never)]
fn decode_u64(input: &[u8]) -> Result<(u64,)> {
    <(Uint<64>,)>::abi_decode_validate(input)
}

/// Keep the type check of each argument tuple, which owns its failure helper.
macro_rules! keep_type_checks {
    ($($tuple:ty),+ $(,)?) => {
        $(keep(<$tuple as SolType>::type_check as for<'a, 'b> fn(&'a <$tuple as SolType>::Token<'b>) -> 
Result<()>);)+
    };
}

/// Weight only: rustc merges small codegen units by size, and the node places
/// `const_hex::encode_inner` in another unit than its callers. Not compared.
macro_rules! keep_hex_readers {
    ($($size:literal)+) => {
        $(keep(const_hex::decode_to_array::<&'static [u8], $size> as fn(&'static [u8]) -> _);)+
    };
}

fn main() {
    let input = keep(&[0u8; 64][..]);
    // Direct calls, as in the node: no decoder has its address taken.
    let _ = keep(decode_u32(input));
    let _ = keep(decode_address_u64(input));
    let _ = keep(decode_u64(input));
    keep(const_hex::encode as fn(&'static [u8]) -> String);
    keep_hex_readers!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 
33 34 35 36 37 38 39 40 41 42 43 44);
    keep_type_checks!(
        (Uint<64>, Uint<8>, Uint<64>),
        (A, Bool, Uint<64>),
        (A, Uint<64>, Uint<64>),
        (Uint<64>, A),
        (A, Text),
        (Uint<8>, Uint<64>, Uint<64>),
        (A,),
        (A, Uint<16>),
        (A, Uint<64>, Bool),
        (Uint<32>, Uint<128>),
        (Uint<64>, Bool),
        (A, Uint<32>),
        (A, Uint<8>),
        (A, A),
        (Uint<8>, Uint<32>, Uint<32>, Uint<64>),
        (Uint<32>, A),
        (A, A, Uint<32>, Uint<32>, Uint<64>, Uint<64>),
        (Uint<32>, Uint<64>),
        (Uint<32>, Bool, Uint<64>, Uint<64>, Bool, Uint<8>, Uint<128>),
    );
}
