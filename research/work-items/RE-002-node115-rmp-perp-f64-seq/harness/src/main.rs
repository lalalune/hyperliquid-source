//! A map from a market index to a list of f64, written with rmp-serde 1.3.0 (`to_vec`, `to_vec_named`).
//! Only the machine code of `collect_seq::<RingIter<Perp, Vec<f64>>>` for the `FallibleWriter` serializer is compared
//! with node #115 (0x416c890). Everything else here is a build device: each feature adds one more user of a library
//! function, or size to a codegen unit, so that rustc and LLVM take the inlining decisions seen in the node. The
//! devices say nothing about the types or crates of the node. README.md lists what each one changes.
use rmp_dated_signed::*;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Perp(pub usize);
#[cfg(feature = "ballast")]
mod ballast {
    use std::hint::black_box;
    macro_rules! w { ($($n:ident)*) => { $(
        pub struct $n(pub Vec<u8>);
        impl std::io::Write for $n {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> { self.0.extend_from_slice(b); Ok(b.len()) }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        impl $n { #[inline(never)] pub fn go(&mut self, n: u32) {
            let _ = black_box(rmp::encode::write_array_len(self, n));
            let _ = black_box(rmp::encode::write_map_len(self, n));
            let _ = black_box(rmp::encode::write_bin_len(self, n));
            let _ = black_box(rmp::encode::write_str_len(self, n));
            let _ = black_box(rmp::encode::write_ext_meta(self, n, 1));
        } }
    )* } }
    include!("ballast_names.rs");
}
#[cfg(feature = "sink")]
mod sink {
    use std::hint::black_box;
    #[derive(Clone, Copy, PartialEq)]
    pub struct T<const N: usize>(pub [u8; N]);
    #[inline(never)]
    pub fn b<const N: usize>(v: &mut Vec<T<N>>, s: &mut [T<N>], o: &[T<N>]) {
        v.reserve(3);
        v.push(T([0; N]));
        s.copy_from_slice(o);
        v.insert(0, T([1; N]));
        v.dedup_by(|a, b| a == b);
        v.retain(|a| a.0.len() > 1);
        v.extend_from_slice(o);
        v.truncate(1);
        let _ = black_box(v.try_reserve(2));
    }
    include!("sink_names.rs");
}
type Map = RingMap<Perp, Vec<f64>>;
#[inline(never)]
fn direct<T: Serialize>(v: &T) {
    let mut s = rmp_serde::Serializer::new(Vec::new());
    let _ = black_box(v.serialize(&mut s));
    black_box(s.into_inner());
}
fn main() {
    // The same map through `Serializer<Vec<u8>>`: the pair writer for the buffered path gets a second user and stays a call.
    #[cfg(feature = "direct")]
    black_box(direct::<Plain<Map>> as fn(&Plain<Map>));
    // Another f64 writer: the f64 element step is shared and is opened at each of its three sites.
    #[cfg(feature = "f64s")]
    black_box(write::<Plain<f64>> as fn(&Plain<f64>));
    // Size for the units of `rmp::encode` and of `alloc::vec`, `alloc::raw_vec`, `core::slice`: they are not merged into the unit of `collect_seq`.
    #[cfg(feature = "ballast")]
    ballast::all();
    #[cfg(feature = "sink")]
    sink::all();
    // Another map with the same key: the tuple element writer for the key stays a call.
    #[cfg(feature = "keyr")]
    black_box(write::<RingMap<Perp, u64>> as fn(&RingMap<Perp, u64>));
    // Second user of `UnknownLengthCompound::from` outside the unit of `collect_seq`: configuration and depth are read after the allocation.
    #[cfg(feature = "byhand")]
    black_box(write::<ByHand> as fn(&ByHand));
    // Second user of the tree iterator step: it stays a call inside the ring iterator step, which is then opened in `collect_seq`.
    #[cfg(feature = "bt")]
    black_box(<std::collections::btree_map::Iter<'static, Perp, Vec<f64>> as Iterator>::next as fn(&mut std::collections::btree_map::Iter<'static, Perp, Vec<f64>>) -> Option<(&'static Perp, &'static Vec<f64>)>);
    // A pair whose key reference is loaded from memory: the key element writer takes the key by pointer, not by value.
    #[cfg(feature = "kref")]
    black_box(write::<Vec<(&'static Perp, u64)>> as fn(&Vec<(&'static Perp, u64)>));
    write(&black_box(Plain::<Map> { a: Default::default(), b: Default::default() }));
}
