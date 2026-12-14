#![forbid(unsafe_code)]
//! Drop glue of std tuples that carry the field types, in declaration order, of rsc_f_drop's repr(C)
//! stand-ins S and T: S = (HashMap with 32-byte buckets, u64, LazyLock<Vec<[u64; 32]>>), [S; 4] and
//! T = (40 bytes of POD, HashMap with 20-byte buckets, u64, LazyLock<Vec<[u64; 32]>>, [S; 4]).
//! A repr(Rust) tuple uses the struct field-reordering algorithm; T's leading 40-byte POD field is
//! (Duration, [u64; 3]) so that its niche keeps it at offset 0 (as in the repr(C) stand-in).
//! Only std drop glue is instantiated, taken as function pointers.
use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::BuildHasherDefault;
use std::hint::black_box;
use std::sync::LazyLock;
use std::time::Duration;

pub type H = BuildHasherDefault<DefaultHasher>;
pub type S = (HashMap<[u64; 2], [u64; 2], H>, u64, LazyLock<Vec<[u64; 32]>>);
pub type T = ((Duration, [u64; 3]), HashMap<u32, [u32; 4], H>, u64, LazyLock<Vec<[u64; 32]>>, [S; 4]);

pub static DROP_S: unsafe fn(*mut S) = core::ptr::drop_in_place::<S>;
pub static DROP_S4: unsafe fn(*mut [S; 4]) = core::ptr::drop_in_place::<[S; 4]>;
pub static DROP_T: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
pub static BOX_T: fn(Box<T>) = core::mem::drop::<Box<T>>;

pub fn run_all(n: usize) -> usize {
    let mut k = n;
    k ^= black_box(DROP_S as usize) ^ black_box(DROP_S4 as usize) ^ black_box(DROP_T as usize);
    k ^= black_box(BOX_T as usize);
    k
}
