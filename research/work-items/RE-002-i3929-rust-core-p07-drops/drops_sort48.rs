//! rust-core-p07: stable slice::sort helpers for 48-byte rows, built alone (codegen-units 16) so that adding them does not
//! move the codegen-unit split of drops.rs. Same flags as drops.rs; see build.sh.

/// 0x435a270 median3_rec (531 B), 0x43672a0 sort4_stable (858 B), 0x438af30 small_sort_general_with_scratch (2084 B) and
/// 0x4363500 insert_tail (377 B): the stable slice::sort helpers for 48-byte elements with a derived Ord over
/// (20-byte array compared by memcmp, a two-variant enum { A, B(u64) } compared by discriminant then payload, i64).
/// The enum is a user type, not core Option: core Option<u64> gives a 464 B median3_rec (constant orderings, no
/// discriminant subtraction). The sort is reached from 0x451e9b0 (collect then sort, unowned), called only by the assets
/// account selector 0x4479a20. Field names are stand-ins; the layout and ordering are read from the #115 compare code.
pub mod t435a270 {
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct User(pub [u8; 20]);
    #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub enum E { A, B(u64) }
    #[derive(Clone, PartialEq, Eq, PartialOrd, Ord)] pub struct K { pub user: User, pub a: E, pub b: i64 }
    #[inline(never)] pub fn sort(v: &mut [K]) { v.sort() }
    pub fn run() { let mut v: Vec<K> = std::hint::black_box(Vec::new()); sort(&mut v); }
}

fn main() {
    t435a270::run();
}
