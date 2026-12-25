//! Spot books and the orders of one user on one side of a list of books.
//! The iterator types are those of RE-006-node115-user-side-flatmap (0x5b838c0, 0x5b293d0, 0x5b1b100).
use meta::User;
use std::collections::BTreeMap;

#[repr(C)]
pub struct Slot {
    pub state: u32,
    gap: [u8; 172],
    a: u64,
    skip: [u8; 26],
    pub flag: bool,
    skip2: [u8; 13],
    b: u64,
    skip3: u64,
    pub c: u64,
    pub user: User,
}
#[repr(C)]
pub struct Book {
    index: [u64; 16],
    slots: Vec<Slot>,
    rest: [u64; 15],
    pub pair: usize,
    tail: u64,
}
const _: [(); 0x120] = [(); std::mem::size_of::<Book>()];
const _: [(); 0x110] = [(); std::mem::offset_of!(Book, pair)];

struct ByUser<'a>(&'a Book, User);
impl<'a> ByUser<'a> {
    fn get(&self, id: u64) -> Option<&'a Slot> {
        let book = self.0;
        let user = self.1;
        let order = book.slots.get(id as usize)?;
        if order.state == 2 || order.user != user {
            return None;
        }
        Some(order)
    }
}
#[inline(never)]
pub fn lookup<'a>(book: &'a Book, user: User) -> Option<impl Iterator<Item = &'a Slot> + 'a> {
    std::hint::black_box(None::<BTreeMap<u64, ()>>).map(move |m| {
        let by = ByUser(book, user);
        m.into_iter().filter_map(move |(id, _)| by.get(id))
    })
}
/// Orders on the side of a book that spends the token `v`.
pub struct Sided<I> {
    pub it: I,
    pub sides: [usize; 2],
    pub v: usize,
    pub x: usize,
}
impl<'a, I: Iterator<Item = &'a Slot>> Iterator for Sided<I> {
    type Item = (usize, u64);
    fn next(&mut self) -> Option<(usize, u64)> {
        let s = self.it.find(|s| self.sides[!s.flag as usize] == self.v)?;
        Some((self.x, s.c))
    }
}
