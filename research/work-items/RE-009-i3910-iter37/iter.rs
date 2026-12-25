// MIT. Compiler-only layout checks. No external symbols linked or executed.
#![allow(dead_code)]
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use std::ptr::drop_in_place;
use std::vec::IntoIter;

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

include!("content.rs");
include!("maps.rs");
include!("wire.rs");
include!("item.rs");

mod rmp {
    use std::{io, str::Utf8Error};
    include!("marker.rs");
    include!("error.rs");
}

type Address = [u8; 20];
type B256 = [u8; 32];
use std::sync::atomic::AtomicPtr;
include!("bytes.rs");
type Inner = UniqueMap<ReadPrecompileInput, ReadPrecompileResult>;
type Pair = (Address, Inner);
type Buffer = Content<'static>;

// A layout control for a two-tag, four-byte discriminant niche.
// The typed EvmArchiveBlock proof is supplied by decode-full separately.
#[repr(u32)]
enum Checked {
    Receipts(Vec<Item<ReceiptWire>>),
    Precompiles(ReadPrecompileCalls),
}
type Decoded = Result<Checked, rmp::Error>;

const _: () = {
    assert!(size_of::<Buffer>() == 32);
    assert!(size_of::<ReceiptWire>() == 40);
    assert!(size_of::<Pair>() == 56);
    assert!(size_of::<rmp::Error>() == 32);
};

#[inline(never)]
fn consume(iter: IntoIter<Buffer>) {
    drop(iter);
}
#[inline(never)]
fn consume_pairs(iter: IntoIter<(Buffer, Buffer)>) {
    drop(iter);
}

fn main() {
    black_box(consume as fn(IntoIter<Buffer>));
    black_box(consume_pairs as fn(IntoIter<(Buffer, Buffer)>));
    black_box(drop_in_place::<Buffer> as *const ());
    black_box(drop_in_place::<IntoIter<Buffer>> as *const ());
    black_box(drop_in_place::<IntoIter<(Buffer, Buffer)>> as *const ());
    black_box(drop_in_place::<[Pair]> as *const ());
    black_box(drop_in_place::<[(ReadPrecompileInput, ReadPrecompileResult)]> as *const ());
    black_box(drop_in_place::<BTreeMap<ReadPrecompileInput, ReadPrecompileResult>> as *const ());
    black_box(drop_in_place::<ReadPrecompileCalls> as *const ());
    black_box(drop_in_place::<VecDeque<Pair>> as *const ());
    black_box(drop_in_place::<Vec<Item<ReceiptWire>>> as *const ());
    black_box(drop_in_place::<Checked> as *const ());
    black_box(drop_in_place::<Decoded> as *const ());
    black_box(drop_in_place::<rmp::Error> as *const ());

}
