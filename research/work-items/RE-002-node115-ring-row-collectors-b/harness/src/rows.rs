// Vectors collected from ring buffers, one stand-in row type per layout. Compiled, never run.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub use std::collections::{BTreeMap, BTreeSet, VecDeque};
pub use std::hint::black_box as b;
pub use std::num::{NonZeroI32, NonZeroU32, NonZeroU64};
pub type A20 = [u8; 20];
pub type A16 = [u8; 16];
pub type A32 = [u8; 32];
/// Borrowed rows of a tree, as a parallel iterator over a tree collects them first.
fn borrowed<K, V>(d: &'static BTreeMap<K, V>) -> Vec<(&'static K, &'static V)> { d.iter().collect() }
fn borrowed_again<K, V>(d: &'static BTreeMap<K, V>) -> Vec<(&'static K, &'static V)> { b(1u8); d.iter().collect() }
/// Ring or tree map: the layout and drop glue of the node's `L1Map`.
pub enum L1<K, V> { Ring(VecDeque<(K, V)>), Tree(BTreeMap<K, V>) }
/// A field X at word offset A, with Z words after it.
#[repr(C)]
pub struct P<const A: usize, X, const Z: usize>([u64; A], X, [u64; Z]);

/// Plain integer code, so that the module with the callers is the largest unit and the library generics share the other.
macro_rules! x8 { ($($s:tt)*) => { $($s)* $($s)* $($s)* $($s)* $($s)* $($s)* $($s)* $($s)* }; }
macro_rules! rows {
    ($($k:ty, $v:ty;)*; $($f:ident $w:literal)*) => {
        pub mod callers {
            use crate::*;
            $(pub fn $f(mut x: u64, y: u64) -> u64 {
                x8!{ x8!{ x8!{ x ^= y.rotate_left($w); x = x.wrapping_mul($w * 2 + 1); } } }
                x
            })*
            #[inline(never)]
            pub fn keep() {
                b(borrowed::<A20, [u64; 10]> as fn(_) -> _); b(borrowed_again::<A20, [u64; 10]> as fn(_) -> _);
                b(borrowed::<A20, [u64; 11]> as fn(_) -> _); b(borrowed_again::<A20, [u64; 11]> as fn(_) -> _);
                $(b($f as fn(u64, u64) -> u64);)*
                $(
                    b((|d: VecDeque<($k, $v)>| -> Vec<($k, $v)> { d.into_iter().collect() }) as fn(_) -> _);
                    b((|d: VecDeque<($k, $v)>| -> Vec<($k, $v)> { b(1u8); d.into_iter().collect() }) as fn(_) -> _);
                )*
            }
        }
    };
}
rows! {
    u64, f64;
    A32, ();
    A32, bool;
    u64, bool;
    u32, u64;
    NonZeroI32, u64;
    u64, u64;
    A20, Vec<u64>;
    String, A20;
    A20, String;
    A20, Vec<u8>;
    u64, Vec<u64>;
    u32, Vec<u64>;
    A20, [u8; 2];
    A20, (bool, bool);
    u64, P<4, Vec<[u64; 3]>, 8>;
    A20, P<2, Vec<[u64; 3]>, 8>;
    A20, BTreeMap<u64, u64>;
    A20, Vec<String>;
    A20, Vec<Vec<u64>>;
    A20, BTreeSet<A20>;
    u64, P<0, L1<u64, [u64; 11]>, 5>;
    u64, P<0, L1<A20, (Vec<u64>, [u64; 6])>, 5>;
    u64, P<0, L1<u64, L1<u64, [u64; 11]>>, 5>;
    A20, P<0, L1<u64, [u64; 4]>, 3>;
    A20, P<0, L1<A20, [u64; 2]>, 3>;
    A20, P<0, L1<u64, u64>, 7>;
    A20, P<0, BTreeMap<u64, u64>, 8>;
    A20, P<0, Vec<String>, 8>;
    u64, P<0, L1<u64, u64>, 9>;
    ;
    w0 1 w1 2 w2 3 w3 4 w4 5 w5 6 w6 7 w7 8 w8 9 w9 10 w10 11 w11 12 w12 13 w13 14 w14 15 w15 16 w16 17 w17 18 w18 19 w19 20 w20 21 w21 22 w22 23 w23 24
    w24 25 w25 26 w26 27 w27 28 w28 29 w29 30 w30 31 w31 32 w32 33 w33 34 w34 35 w35 36 w36 37 w37 38 w38 39 w39 40 w40 41 w41 42 w42 43 w43 44 w44 45 w45 46 w46 47 w47 48
}
