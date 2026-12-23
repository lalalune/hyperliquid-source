//! JSON readers of the three EVM transaction records that share the reader of the optional `to` address.
#![forbid(unsafe_code)]
mod wire;
use wire::{TxEip1559Wire, TxEip2930Wire, TxLegacyWire};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn read<'a, T: serde::Deserialize<'a>>(text: &'a str) { let _ = std::hint::black_box(serde_json::from_str::<T>(text)); }

/// Filler: a method belongs to the codegen unit of its self type, so this gives the unit of `Address` enough weight to stay apart from the other modules.
trait Weight { fn weight(x: u64) -> u64; }
macro_rules! fill { ($($a:literal)*) => { #[inline(never)] fn weight(x: u64) -> u64 { let mut s = x; $( s = s.rotate_left($a) ^ std::hint::black_box(s + $a); )* s } } }
macro_rules! ten { ($($a:literal)*) => { fill!($($a 1 2 3 4 5 6 7 8 9)*); } }
macro_rules! hundred { ($($a:literal)*) => { ten!($($a 11 12 13 14 15 16 17 18 19)*); } }
macro_rules! thousand { ($($a:literal)*) => { hundred!($($a 21 22 23 24 25 26 27 28 29)*); } }
impl Weight for alt_evm_primitives::Address { thousand!(1 2 3 4 5 6); }

fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    read::<TxLegacyWire>(&text);
    read::<TxEip2930Wire>(&text);
    read::<TxEip1559Wire>(&text);
    std::hint::black_box(<alt_evm_primitives::Address as Weight>::weight(text.len() as u64));
}
