//! Per-asset tables built from a local index range (`asset/pdi.rs:32`).
//!
//! Target `0x3dafb40..0x3dafc91` (337 B) is the `Vec::from_iter` body of
//! `(start..end).map(|i| pdi * 10_000 + i).map(|asset| (asset, <empty>))`:
//! 0x28-byte rows `{asset, 0, 8, 0, 0}` (an empty deque image), iterator
//! `{&meta, start, end}`. It is a sysroot (`alloc`) generic monomorphized over
//! the reconstructed closures and is tagged as such, not as first-party code.
use crate::meta::PerpMeta;
use std::collections::VecDeque;
use std::hint::black_box;
use std::ops::Range;

/// Queue element with an out-of-crate destructor (node #115's element drop
/// can unwind: the `from_iter` cleanup path at `0x3dafc7e` has an abort edge).
pub struct Queued(pub Vec<u64>);

impl Drop for Queued {
    fn drop(&mut self) {
        hl_cl_assets_ext::opaque_drop(&mut self.0);
    }
}

pub type Queues = Vec<(usize, VecDeque<Queued>)>;

impl PerpMeta {
    /// One empty queue per global asset id of `locals`.
    #[inline(never)]
    pub fn empty_queues(&self, locals: Range<usize>) -> Queues {
        locals.map(|i| self.asset(i)).map(|asset| (asset, VecDeque::new())).collect()
    }

    /// Second user of the same iterator type (the node collects such tables
    /// from several call sites, which keeps `from_iter` out of line).
    #[inline(never)]
    pub fn empty_queues2(&self, a: Range<usize>, b: Range<usize>) -> (Queues, Queues) {
        let f = |i| self.asset(i);
        let g = |asset| (asset, VecDeque::new());
        (a.map(f).map(g).collect(), b.map(f).map(g).collect())
    }

    /// pdi.rs:32 -- global asset ids for a local index range.
    #[inline(never)]
    pub fn asset_ids(&self, locals: Range<usize>) -> Vec<usize> {
        locals.map(|i| self.asset(i)).collect()
    }

    #[inline(never)]
    pub fn asset_ids2(&self, a: Range<usize>, b: Range<usize>) -> (Vec<usize>, Vec<usize>) {
        let f = |i| self.asset(i);
        (a.map(f).collect(), b.map(f).collect())
    }
}

#[inline(never)]
pub fn anchor() {
    black_box(PerpMeta::empty_queues as fn(&PerpMeta, Range<usize>) -> Queues);
    black_box(PerpMeta::empty_queues2 as fn(&PerpMeta, Range<usize>, Range<usize>) -> (Queues, Queues));
    black_box(PerpMeta::asset_ids as fn(&PerpMeta, Range<usize>) -> Vec<usize>);
    black_box(PerpMeta::asset_ids2 as fn(&PerpMeta, Range<usize>, Range<usize>) -> (Vec<usize>, Vec<usize>));
}
