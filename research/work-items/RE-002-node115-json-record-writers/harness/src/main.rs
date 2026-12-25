//! serde_json 1.0.154 writers (into `&mut Vec<u8>`) of small records of the exchange state (MIT).
//! The crate has record types and roots only: every writer is derived or published generic code.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use serde::ser::{Serialize, SerializeMap};
use serde_json::ser::{CompactFormatter, Compound, PrettyFormatter};

mod defaults;
mod filler;
mod l1_map;
mod numbers;
mod records;
mod types;
use l1_map::L1Map;
use numbers::*;
use records::*;
use types::*;

type Ps<'a> = serde_json::Serializer<&'a mut Vec<u8>, PrettyFormatter<'a>>;
type Cs<'a> = serde_json::Serializer<&'a mut Vec<u8>, CompactFormatter>;
type P<'a> = Compound<'a, &'a mut Vec<u8>, PrettyFormatter<'a>>;
type C<'a> = Compound<'a, &'a mut Vec<u8>, CompactFormatter>;

/// The address of each writer is kept, so that it stays a separate function whatever its callers do.
struct Keep(#[allow(dead_code)] *const ());
unsafe impl Sync for Keep {}
macro_rules! entries { ($n:ident: $($t:ty;)*) => {
    #[used]
    static $n: &[Keep] = &[$(
        Keep(<P<'static> as SerializeMap>::serialize_entry::<str, $t> as *const ()),
        #[cfg(feature = "compact")] Keep(<C<'static> as SerializeMap>::serialize_entry::<str, $t> as *const ()),
    )*];
} }
macro_rules! seqs { ($n:ident: $($t:ty;)*) => {
    #[used]
    static $n: &[Keep] = &[$(
        Keep(<$t as Serialize>::serialize::<&'static mut Ps<'static>> as *const ()),
        #[cfg(feature = "compact_records")] Keep(<$t as Serialize>::serialize::<&'static mut Cs<'static>> as *const ()),
    )*];
} }
macro_rules! both { ($n:ident: $($t:ty;)*) => {
    #[used]
    static $n: &[Keep] = &[$(
        Keep(<$t as Serialize>::serialize::<&'static mut Ps<'static>> as *const ()),
        Keep(<$t as Serialize>::serialize::<&'static mut Cs<'static>> as *const ()),
    )*];
} }
entries! { EN: u64; Wei; Ntl; Factor; Table; bool; f64; String; Ring<W<23>>; Ring<Addr>; L1Map<Addr, u64>; Pm<Addr, W<16>>; Pm<Addr, u64>; }
seqs! { RECORDS: TimeRecord; UserEvmState; Bucketed; FiveCounts; ModeCounts; StateCounts; GasPaid; UserRecord; LendPool; Misc; Pages; Margin; Funding; Held<Margin>; Count; Delta; Small; }
both! { SMALL: Small; }
seqs! { OTHER: L1Map<Addr, u64>; Stamp; Addr; Cloid; Digest; u64; W<4>; }

fn main() {
    std::hint::black_box((EN, RECORDS, SMALL, OTHER));
    filler::all(std::env::args().count());
}
