//! RE-011 issue 3917: serializes a 15-field model of the Bridge2 state with rmp_serde::to_vec_named.
//! Field names and order come from the node 115 serializer 0x44d2370; most field types are stand-ins.
use l1::Bridge;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn enc(b: &Bridge) -> Vec<u8> {
    rmp_serde::to_vec_named(b).unwrap()
}

fn main() {
    let mut b = Bridge::default();
    b.bal = std::env::args().count() as u64;
    let v = enc(std::hint::black_box(&b));
    std::process::exit(v.len() as i32 & 1);
}
