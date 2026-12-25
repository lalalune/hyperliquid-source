//! Spot ledger: the fields that the function reads, and the boundaries of its callees.
use base::L1Map;
use std::hint::black_box;

/// 20-byte account address, hashed as one 20-byte write.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct User(pub [u8; 20]);
impl std::hash::Hash for User {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) { state.write(&self.0); }
}

/// Token row (0x158 bytes); +0x30 is the name.
#[repr(C)]
pub struct Token { _p: [u64; 6], pub name: String, _q: [u8; 0x158 - 0x48] }
#[repr(C)]
pub struct SpotMeta { pub pairs: Vec<[u64; 4]>, pub tokens: Vec<Token> }
#[repr(C)]
pub struct Ledger {
    _p: [u64; 2],
    pub meta: SpotMeta,
    _q: [u64; 162],
    /// Token amounts per user, at +0x550.
    pub balances: L1Map<User, L1Map<usize, u64>>,
    _r: [u64; 111],
}
const _: [(); 0x550] = [(); std::mem::offset_of!(Ledger, balances)];
#[repr(C)]
pub struct Books { pub words: [u64; 2] }

/// Balance change (0x3bfa910 in the node).
#[inline(never)]
pub(crate) fn record(ledger: &mut Ledger, mut user: User, token: usize, kind: u32, amount: u64, px: Option<&u64>) {
    black_box(&mut user);
    black_box((ledger as *mut _ as usize, token, kind, amount, px));
}
/// Price of a token (0x3bf61d0 in the node). Public, so it is called through the GOT.
#[inline(never)]
pub fn token_px<'a>(ledger: &Ledger, token: usize, books: &'a Books) -> Option<&'a u64> {
    black_box((ledger as *const _ as usize, token));
    black_box(books.words.first())
}
/// Value of an amount (0x434f790 in the node). Public, so it is called through the GOT.
#[inline(never)]
pub fn amount_ntl(amount: u64, token: usize, px: &u64, up: bool, meta: &SpotMeta) -> Option<u64> {
    black_box((amount, token, px, up, meta as *const _ as usize));
    black_box(Some(amount))
}

#[inline(never)]
pub fn keep() {
    black_box(record as fn(_, _, _, _, _, _));
    black_box(token_px as for<'a> fn(&'a Ledger, usize, &'a Books) -> Option<&'a u64>);
    black_box(amount_ntl as fn(_, _, &u64, _, &SpotMeta) -> _);
}
