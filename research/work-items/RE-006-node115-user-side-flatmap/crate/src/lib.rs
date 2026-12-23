//! RE-006 user-side FlatMap: a FlatMap over (entry index, book) pairs whose inner iterator is a
//! side filter (Sided) over the flattened Option of a book's user-filtered id map. It reproduces
//! the std/alloc instances behind node #115 0x5b838c0 (collect), 0x5b293d0 (and_then_or_clear),
//! 0x5b1b100 (drop of the inner iterator) and 0x5b0e280 (drop of the FlatMap). Book, Slot and
//! ByUser are the RE-006-i3915-user-slot-extend layout model; lookup is an opaque stand-in for
//! the out-of-line 0x58ef290 and is not compared. Names are not established. Static analysis
//! only; never run. MIT.
use hl_i3908_b11_one::{spot_index, FastMap};
use std::collections::BTreeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type User = [u8; 20];
#[repr(C)]
pub struct Slot {
    state: u32,
    gap: [u8; 172],
    a: u64,
    skip: [u8; 26],
    pub flag: bool,
    skip2: [u8; 13],
    b: u64,
    skip3: u64,
    pub c: u64,
    user: User,
}
#[repr(C)]
pub struct Book {
    index: FastMap<usize>,
    skip: [u8; 128 - std::mem::size_of::<FastMap<usize>>()],
    slots: Vec<Slot>,
}
#[repr(C)]
struct ByUser<'a>(&'a Book, User);
impl<'a> ByUser<'a> {
    #[inline(always)]
    fn get(&self, id: u64) -> Option<&'a Slot> {
        let book = self.0;
        let user = self.1;
        let i = *spot_index(&book.index, &id)?;
        let order = book.slots.get(i)?;
        if order.state == 2 || order.user != user {
            return None;
        }
        Some(order)
    }
}
pub struct Entry {
    sides: [u64; 2],
    rest: [u64; 2],
}
#[inline(never)]
pub fn lookup<'a>(book: &'a Book, user: User) -> Option<impl Iterator<Item = &'a Slot> + 'a> {
    std::hint::black_box(None::<BTreeMap<u64, ()>>).map(move |m| {
        let by = ByUser(book, user);
        m.into_iter().filter_map(move |(id, _)| by.get(id))
    })
}
#[inline]
pub fn make<'a>(book: &'a Book, user: User, sides: [u64; 2], v: u64, x: u64) -> Sided<impl Iterator<Item = &'a Slot> + 'a> {
    Sided { it: lookup(book, user).into_iter().flatten(), sides, v, x }
}
#[no_mangle]
pub fn probe3(book: &Book, user: User) {
    sided::discard(make(book, user, [0; 2], 0, 0))
}
pub fn rows<'a>(
    pairs: Vec<(usize, &'a Book)>,
    entries: &'a Vec<Entry>,
    user: &'a User,
    v: &'a u64,
) -> impl Iterator<Item = (u64, u64)> + 'a {
    pairs.into_iter().flat_map(move |(i, k)| {
        let sides = entries[i].sides;
        Sided { it: lookup(k, *user).into_iter().flatten(), sides, v: *v, x: i as u64 }
    })
}
#[no_mangle]
pub fn probe<'a>(pairs: Vec<(usize, &'a Book)>, entries: &'a Vec<Entry>, user: &'a User, v: &'a u64) -> Vec<(u64, u64)> {
    rows(pairs, entries, user, v).collect()
}
#[no_mangle]
pub fn probe2<'a>(pairs: Vec<(usize, &'a Book)>, entries: &'a Vec<Entry>, user: &'a User, v: &'a u64) -> Vec<(u64, u64)> {
    rows(pairs, entries, user, v).collect()
}

pub mod sided {
    use super::Slot;
    #[inline(never)]
    pub fn discard<T>(t: T) {
        drop(t)
    }
    pub struct Sided<I> {
        pub it: I,
        pub sides: [u64; 2],
        pub v: u64,
        pub x: u64,
    }
    impl<'a, I: Iterator<Item = &'a Slot>> Iterator for Sided<I> {
        type Item = (u64, u64);
        fn next(&mut self) -> Option<(u64, u64)> {
            let s = self.it.find(|s| self.sides[!s.flag as usize] == self.v)?;
            Some((self.x, s.c))
        }
    }
}
use sided::Sided;
