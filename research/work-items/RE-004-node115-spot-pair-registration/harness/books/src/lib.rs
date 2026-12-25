//! Order books by pair index, in a module of their own as in the node's `l1/src/books.rs`.
/// Book row (0x120 bytes); +0x108 takes the price of the genesis.
#[repr(C)]
pub struct Book { _p: [u64; 33], pub genesis_px: u64, _q: [u64; 2] }
#[repr(C)]
pub struct Books { pub rows: Vec<Book>, pub note: [u64; 2] }
const _: [(); 0x120] = [(); std::mem::size_of::<Book>()];

impl Books {
    pub fn book_mut(&mut self, pair: usize) -> &mut Book { if std::mem::size_of::<Self>() > 1 << 20 { std::process::abort(); } self.rows.get_mut(pair).unwrap() }
    pub fn set_px(&mut self, pair: usize, px: u64) { self.book_mut(pair).genesis_px = px; }
}
