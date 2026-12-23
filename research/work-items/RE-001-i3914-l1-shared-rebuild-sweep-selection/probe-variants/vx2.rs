use indexmap::{IndexMap, IndexSet};
use rayon::prelude::*;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub type Address = [u8; 20];

#[derive(Clone, Copy)]
pub struct Row { pub a: [u64; 8] }


#[repr(C)]
pub struct Exchange {
    pub pad: [u8; 0x968],
    pub rows: IndexMap<Address, Row>,
    pub pad2: [u8; 0x3c58 - 0x968 - core::mem::size_of::<IndexMap<Address, Row>>()],
    pub listed: Lookup,
}

use ext::{value as v0, lookup};
pub use ext::Lookup;
#[inline(always)]
fn value(ex: &Exchange, tag: u8, user: &Address) -> u64 { v0(&ex.pad, tag, user) }

#[inline(never)]
pub fn owners(ex: &Exchange, counter: u64) -> IndexSet<Address> {
    let keep = |user: &Address| -> bool {
        let tail = u64::from_le_bytes(user[12..20].try_into().unwrap());
        let u = *user;
        tail % 40 != counter
            || (0..5).any(|tag| value(ex, tag, &u) != 0)
            || lookup(&ex.listed, *user).is_some()
    };
    ex.rows.par_iter().filter_map(|(k, _)| keep(k).then(|| *k)).collect()
}

fn main() {
    let ex: Box<Exchange> = unsafe { Box::new_zeroed().assume_init() };
    let _ = std::hint::black_box(owners(std::hint::black_box(&ex), 3));
    std::mem::forget(ex);
}
