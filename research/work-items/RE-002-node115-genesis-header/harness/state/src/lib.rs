//! The state root of the genesis accounts, as #115 0x5bcf8c0 computes it: `state_root_ref_unhashed` of alloy-trie.
//!
//! rustc divides a crate into codegen units by size, and the division decides what is inlined. Everything here except
//! `genesis_state_root` only gives the units of this crate their sizes. It is a build device and no claim about the node.
#[macro_export]
macro_rules! filler { ($($name:ident $n:literal)*) => {
    $(#[inline(never)] pub fn $name(v: &mut [u64]) -> u64 { let mut s: u64 = $n; for x in v { *x = x.wrapping_mul($n) ^ s; s = s.wrapping_mul(*x | 1) + 1; } s })*
} }
pub mod rest {
    pub fn genesis_state_root(genesis: &genesis::Genesis) -> alloy_primitives::B256 {
        alloy_trie::root::state_root_ref_unhashed(&genesis.alloc)
    }
    crate::filler! { f0 10000 f1 20001 f2 30002 f3 40003 f4 50004 f5 60005 f6 70006 f7 80007 f8 90008 f9 100009 f10 110010 f11 120011 f12 130012 f13 140013 f14 150014 f15 160015 f16 170016 f17 180017 f18 190018 f19 200019 }
    pub fn keep() -> Vec<fn(&mut [u64]) -> u64> { vec![f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14, f15, f16, f17, f18, f19] }
}
/// Other users of vectors in the same crate. They make the unit of the vector methods larger.
pub mod vecs {
    pub fn row<const N: usize>(v: &mut Vec<[u64; N]>, x: [u64; N]) { v.retain(|y| y[0] != x[0]); v.insert(0, x); v.dedup_by(|a, b| a[0] == b[0]); v.truncate(3); }
    pub fn keep() -> Vec<*const ()> { vec![row::<1> as *const (), row::<2> as *const (), row::<3> as *const (), row::<4> as *const (), row::<5> as *const (), row::<6> as *const (), row::<7> as *const (), row::<8> as *const (), row::<9> as *const (), row::<10> as *const (), row::<11> as *const (), row::<12> as *const (), row::<13> as *const (), row::<14> as *const (), row::<15> as *const (), row::<16> as *const ()] }
}
pub fn keep() -> usize { 0 + rest::keep().len()+ vecs::keep().len() }
