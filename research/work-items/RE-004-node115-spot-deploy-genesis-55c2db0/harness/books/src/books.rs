// SPDX-License-Identifier: MIT
//! Order books by pair index, in a module of their own as in the node's `l1/src/books.rs`.
/// Book row (0x120 bytes); +0x108 takes the price of the genesis.
#[repr(C)]
pub struct Book { _p: [u64; 33], pub genesis_px: u64, _q: [u64; 2] }
#[repr(C)]
pub struct Books { pub rows: Vec<Book> }
const _: [(); 0x120] = [(); std::mem::size_of::<Book>()];








impl Books {
    pub fn book_mut(&mut self, pair_no: usize) -> &mut Book {
        let book = self.rows.get_mut(pair_no).unwrap();
        book
    }
}
