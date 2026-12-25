//! Pretty and bounded compact JSON of Alloy access lists, node #115 probe. MIT.
#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

use alloy_consensus::TxEip4844;
use alloy_eips::eip2930::AccessList;
use std::hint::black_box;

#[inline(never)]
pub fn access_list(v: &AccessList) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}

#[inline(never)]
pub fn blob_tx(v: &TxEip4844) -> Vec<u8> {
    serde_json::to_vec_pretty(v).unwrap()
}

pub mod device {
    #[derive(serde::Serialize)]
    pub enum Ev {
        A(u64),
        B { x: u64, y: u64 },
    }

    #[inline(never)]
    pub fn ev(v: &[Ev]) -> Vec<u8> {
        serde_json::to_vec_pretty(v).unwrap()
    }

    /// Build device, not a node type: boxes an io::Error as a trait object, so its drop glue has its address taken.
    #[inline(never)]
    pub fn boxed(e: std::io::Error) -> Box<dyn std::error::Error + Send + Sync> {
        Box::new(e)
    }

    /// Build device, not a node type: grows vectors of other element sizes, so the shared
    /// reserve helper keeps its layout arguments.
    #[inline(never)]
    pub fn grow(a: &mut Vec<u16>, b: &mut Vec<u64>) { a.reserve(std::hint::black_box(3)); b.reserve(std::hint::black_box(5)); }
}
#[used]
static KEEP: fn(&mut Vec<u16>, &mut Vec<u64>) = device::grow;

#[inline(never)]
pub fn bounded_w(v: &[alloy_eips::eip4895::Withdrawal]) -> Vec<u8> {
    let mut w = bw::BoundedWriter::new(black_box(1 << 20));
    let _ = serde_json::to_writer(&mut w, v);
    w.into_bytes()
}

#[inline(never)]
pub fn bounded_a(v: &[alloy_eips::eip7702::SignedAuthorization]) -> Vec<u8> {
    let mut w = bw::BoundedWriter::new(black_box(1 << 20));
    let _ = serde_json::to_writer(&mut w, v);
    w.into_bytes()
}

#[inline(never)]
pub fn bounded(v: &AccessList) -> Vec<u8> {
    let mut w = bw::BoundedWriter::new(black_box(1 << 20));
    let _ = serde_json::to_writer(&mut w, v);
    w.into_bytes()
}

fn main() {
    if let Some(v) = black_box(None::<AccessList>) {
        black_box(bounded(&v));
    }
    black_box(device::boxed as fn(_) -> _);
    black_box(bounded_w(black_box(&[])));
    black_box(bounded_a(black_box(&[])));
    black_box(device::ev(black_box(&[])));
    if let Some(v) = black_box(None::<AccessList>) {
        black_box(access_list(&v));
    }
    if let Some(v) = black_box(None::<TxEip4844>) {
        black_box(blob_tx(&v));
    }
}
