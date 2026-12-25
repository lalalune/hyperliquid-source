//! Referrer states keyed by user.
use crate::{Address, l1_map::L1Map};

pub struct Referred {
    pub levels: L1Map<u64, [u64; 3]>,
    pub totals: [u64; 7],
}

pub enum Referrer {
    NeedToTrade,
    NeedToCreateCode,
    Ready { code: String, referred: Vec<Referred>, rewards: u64 },
}

pub struct Rows(pub [usize; 4]);
impl Iterator for Rows {
    type Item = (Address, Referrer);
    #[inline(never)]
    fn next(&mut self) -> Option<Self::Item> {
        std::hint::black_box(self);
        std::hint::black_box(None)
    }
}

pub fn load(rows: Rows) -> L1Map<Address, Referrer> {
    rows.collect()
}
