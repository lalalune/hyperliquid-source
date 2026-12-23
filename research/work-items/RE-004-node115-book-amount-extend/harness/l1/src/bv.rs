//! RE-004 (issue 3908) clean-room model of node 115 FDE 0x37bfc90: a Range map/extend fold that turns
//! per-dex asset indices into amounts looked up in a hybrid sorted book. Names are inferred; MIT.
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;

/// Small books are a sorted VecDeque of (key, value); large books a BTreeMap. The niche of the enum is the
/// deque capacity (isize::MIN marks Large), as in the target.
pub enum Book {
    Small(VecDeque<(u64, u64)>),
    Large(BTreeMap<u64, u64>),
}

impl Book {
    pub fn get(&self, k: &u64) -> Option<&u64> {
        match self {
            Book::Small(d) => {
                let i = d.binary_search_by(|(x, _)| x.cmp(k)).ok()?;
                d.get(i).map(|(_, v)| v)
            }
            Book::Large(m) => m.get(k),
        }
    }
}

#[repr(C)]
pub struct Meta {
    pub pad: [u64; 10],
    pub dex: u64,
}

#[repr(C)]
pub struct St {
    pub pad: [u64; 30],
    pub book: Book,
}

#[inline(never)]
pub fn amounts(meta: &Meta, st: &St, n: u64) -> Vec<u64> {
    (0..n)
        .map(|i| crate::asset::pdi::encode(meta.dex, i))
        .map(|a| st.book.get(&a).copied().unwrap_or(0))
        .collect()
}

pub fn anchor_bv(m: &Meta, s: &St) {
    black_box(amounts(black_box(m), black_box(s), black_box(5)));
}
