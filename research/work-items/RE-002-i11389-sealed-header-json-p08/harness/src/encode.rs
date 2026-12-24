use rmp_serde::config::{DefaultConfig, StructMapConfig};
use serde::Serialize;
use std::{hint::black_box, io::Write};

fn pack<T: Serialize>(v: &T) {
    let _ = black_box(rmp_serde::to_vec(v));
    let _ = black_box(rmp_serde::to_vec_named(v));
    let mut out = Vec::new();
    let mut via: &mut Vec<u8> = &mut out;
    let _ = black_box(rmp_serde::encode::write(&mut via, v));
    let _ = black_box(rmp_serde::encode::write_named(&mut via, v));
    let mut s = rmp_serde::Serializer::new(&mut via).with_human_readable();
    let _ = black_box(v.serialize(&mut s));
    let mut s = rmp_serde::Serializer::new(&mut via).with_struct_map().with_human_readable();
    let _ = black_box(v.serialize(&mut s));
    let mut sink: Box<dyn Write> = black_box(Box::new(std::io::sink()));
    let _ = black_box(rmp_serde::encode::write(&mut sink, v));
    let mut owned = rmp_serde::Serializer::new(Vec::new());
    let _ = black_box(v.serialize(&mut owned));
    let mut owned = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
    let _ = black_box(v.serialize(&mut owned));
    let _ = (DefaultConfig, std::mem::size_of::<StructMapConfig<DefaultConfig>>());
}
fn json<T: Serialize>(v: &T) {
    let _ = black_box(serde_json::to_vec(v));
    let _ = black_box(serde_json::to_vec_pretty(v));
    let _ = black_box(serde_json::to_value(v).is_ok());
    let sink: Box<dyn Write> = black_box(Box::new(std::io::sink()));
    let _ = black_box(serde_json::to_writer(std::io::BufWriter::new(sink), v));
}
fn both<T: Both>() {
    if let Some(v) = black_box(None::<T>) {
        pack(black_box(&v));
        json(black_box(&v));
    }
}
include!("cases.rs");

macro_rules! grow { ($($m:ident $t:ty),*) => { $(pub mod $m {
    /// Grows a vector of another element size, so the shared reserve helper keeps its layout arguments.
    #[inline(never)]
    pub fn push(v: &mut Vec<$t>, x: $t) { v.push(x); v.reserve(std::hint::black_box(3)); }
})* } }
mod grow { grow!(b1 u8, b2 u16, b4 u32, b8 u64, b16 [u64; 2], b24 [u64; 3], b32 [u64; 4]); }
pub fn grow_all() {
    grow::b1::push(black_box(&mut vec![]), 1);
    grow::b2::push(black_box(&mut vec![]), 1);
    grow::b4::push(black_box(&mut vec![]), 1);
    grow::b8::push(black_box(&mut vec![]), 1);
    grow::b16::push(black_box(&mut vec![]), [1; 2]);
    grow::b24::push(black_box(&mut vec![]), [1; 3]);
    grow::b32::push(black_box(&mut vec![]), [1; 4]);
}
#[used]
static KEEP: fn() = grow_all;

/// Sealed header as the node writes it in JSON: the hash key first, then the header
/// (caller 0x22eb100 writes `header` and `body` of the sealed block around it).
#[cfg(feature = "sealed")]
pub mod sealed {
    use alloy_consensus::{BlockBody, Header, TxEnvelope};
    use alloy_primitives::B256;
    use serde::Serialize;
    use std::hint::black_box;

    #[derive(Serialize)]
    pub struct SealedHeader {
        hash: B256,
        header: Header,
    }

    #[derive(Serialize)]
    pub struct SealedBlock {
        header: SealedHeader,
        body: BlockBody<TxEnvelope>,
    }

    pub fn run() {
        if let Some(v) = black_box(None::<SealedBlock>) {
            let _ = black_box(serde_json::to_vec_pretty(black_box(&v)));
        }
    }
}
