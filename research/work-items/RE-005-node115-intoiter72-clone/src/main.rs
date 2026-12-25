//! Stand-in for the 72-byte element type whose vec::IntoIter<T>::clone is node #115 0x27881a0.
//! Layout recovered from the target body (see README). Type names are stand-ins. MIT.
#![allow(dead_code)]
#[global_allocator]
static G: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(Clone)]
pub enum K<Y> { A, B, C(Y) }

#[derive(Clone)]
pub struct In<Y> { pub c: u64, pub d: u8, pub k: K<Y> }

/// Generic over the offset-0 field: that keeps T::clone polymorphic in MIR, so the Option/K matches
/// reach LLVM as branches (the conditional payload copies of the target).
#[derive(Clone)]
pub struct T<X> {
    pub i: In<[u8; 6]>,
    pub s: Option<X>,
    pub a: u64,
    pub b: u64,
    pub f: bool,
    pub g: bool,
    pub h: Option<[u8; 16]>,
}

pub type TT = T<u64>;

#[inline(never)]
pub fn intoiter_clone(it: &std::vec::IntoIter<TT>) -> std::vec::IntoIter<TT> {
    it.clone()
}

fn main() {
    let v: Vec<TT> = Vec::with_capacity(std::hint::black_box(0));
    let it = v.into_iter();
    std::hint::black_box(intoiter_clone(std::hint::black_box(&it)));
}
