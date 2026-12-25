//! Error envelope, account key and the list of perp DEX states: they live outside the crate of the wrapper.
#![allow(dead_code)]
mod err;
pub mod l1_map;
pub mod period;
pub use err::L1Err;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct User(pub [u8; 20]);
/// One write of the 20 bytes without a length, as the address types of the Ethereum crates do.
impl std::hash::Hash for User { fn hash<H: std::hash::Hasher>(&self, state: &mut H) { state.write(&self.0) } }
impl std::fmt::Debug for L1Err {
    #[inline(never)]
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("e") }
}
/// State of one perp DEX (0x510 bytes); the word at +0x58 is its collateral token.
#[repr(C)] pub struct Dex { pub a: [u64; 12], pub z: [u64; (0x510 - 0x60) / 8] }
/// `l1/src/dex_registry/clearinghouses.rs`
pub struct Dexs(pub Vec<Dex>);
impl Dexs {
    pub fn get(&self, dex: usize) -> &Dex { self.0.get(dex).ok_or(L1Err::NoDex).unwrap() }
    /// The same lookup, called through a slot (0x446b370).
    #[inline(never)]
    pub fn at(&self, dex: usize) -> &Dex { if std::hint::black_box(false) { panic!() } &std::hint::black_box(self).0[dex] }
}
