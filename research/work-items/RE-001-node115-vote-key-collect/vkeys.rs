//! MIT adaptation of RE-010-i3919-exchange-vote-fold/probe/exch/src/lib.rs for #115 0x5ba6e50.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::collections::{btree_map, vec_deque};
use std::mem::ManuallyDrop;

// Only the TooLong tag is identified here. The remaining payloads constrain
// the error carrier and permit one out-of-line destructor for the whole enum.
#[repr(u16)]
pub enum Error {
    Owned(ManuallyDrop<String>),
    TooLong = 0x158,
    Wide([u128; 6]) = 417,
}
unsafe extern "Rust" {
    fn discard(error: &mut Error);
}
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { discard(self) }
    }
}

pub struct Unvalidated(pub String);
impl Unvalidated {
    fn short(self) -> Result<String, Error> {
        if self.0.len() <= 100 {
            Ok(self.0)
        } else {
            Err(Error::TooLong)
        }
    }
}

pub enum Rows {
    Small(vec_deque::IntoIter<(Unvalidated, u8)>),
    Large(btree_map::IntoIter<Unvalidated, u8>),
}
impl Iterator for Rows {
    type Item = (Unvalidated, u8);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(i) => i.next(),
            Self::Large(i) => i.next(),
        }
    }
}

const _: () = assert!(size_of::<Rows>() == 72 && size_of::<Error>() == 112);

#[unsafe(no_mangle)]
pub fn votes(rows: Rows) -> Result<Vec<(String, u8)>, Error> {
    rows.map(|(key, value)| Ok((key.short()?, value))).collect()
}
fn main() {
    std::hint::black_box(votes as *const ());
}
