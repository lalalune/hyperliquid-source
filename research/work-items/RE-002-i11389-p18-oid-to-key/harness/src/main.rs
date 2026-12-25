//! serde_json 1.0.154 writers (into `&mut Vec<u8>`) of fields that hold pair maps and record queues (MIT).
//! The crate has value types and roots only: every writer is published generic code.
#![allow(dead_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use serde::ser::{Serialize, SerializeMap};
use serde_json::ser::{CompactFormatter, Compound, PrettyFormatter};

mod filler;
mod side;
mod types;
use side::*;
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
        #[cfg(feature = "compact")] Keep(<$t as Serialize>::serialize::<&'static mut Cs<'static>> as *const ()),
    )*];
} }
entries! { PM:
    Pm<Addr, W<4>>; Pm<Addr, W<10>>; Pm<Addr, W<16>>; Pm<Addr, W<28>>; Pm<Addr, Nw<12>>; Pm<Addr, Nw<22>>; Pm<Addr, Nw<1>>; Pm<Addr, Fw<7>>; Pm<Addr, Addr>; Pm<Addr, u64>; Pm<Addr, N64>; Pm<Addr, I64>; Pm<Addr, U64>; Pm<Addr, G64>; Pm<Addr, std::num::NonZero<u64>>; Pm<Addr, std::cell::Cell<u64>>; Pm<Addr, Cloid>; Pm<Addr, Vec<W<7>>>; Pm<Addr, Vec<W<8>>>; Pm<Addr, List<W<7>>>; Pm<Addr, List<W<8>>>; Pm<Addr, Items<W<7>>>; Pm<Addr, Items<W<8>>>; Pm<Addr, Loop<W<7>>>; Pm<Addr, Loop<W<8>>>; Pm<Addr, Ring<W<4>>>; Pm<Addr, Ring<Addr>>;
    Pm<N64, Cloid>; Pm<Cloid, N64>; Pm<N64, W<4>>; Pm<Digest, W<4>>; Pm<Text, W<4>>; Pm<N32, W<4>>;
}
entries! { PU:
    Pm<N64, N64>; Pm<Oid, Key64>; Pm<Key64, Oid>; Pm<M64, Q64>; Pm<Q64, M64>; Pm<Oid, M64>; Pm<N64, Q64>; Pm<Oid, Q64>;
}
entries! { IM: Im<Addr, Vec<W<7>>>; }
seqs! { OTHER: Stamp; Addr; Cloid; Digest; N64; I64; N32; u64; Text; W<4>; Ring<W<4>>; Ring<Addr>; }

fn main() {
    std::hint::black_box((PM, PU, IM, OTHER));
    filler::all(std::env::args().count());
}
