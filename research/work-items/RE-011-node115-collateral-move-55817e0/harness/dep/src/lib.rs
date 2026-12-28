#![forbid(unsafe_code)]

pub type Address = [u8; 20];

#[repr(C)]
pub struct Books(pub [u64; 11]);

#[inline(never)]
pub fn eligible(books: &Books, account: &mut Address, key: u64, mode: u8) -> bool {
    std::hint::black_box((books, account, key, mode));
    books.0[0] != 0
}
