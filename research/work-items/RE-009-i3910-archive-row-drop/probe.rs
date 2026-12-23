//! RE-009 #3910 probe (MIT): instantiate the drop glue of `(u64, CheckedArchiveRow)` from the
//! production src/node115-db/archive-block types so it can be compared with #115 0x26b51d0.
//! #115 builds that pair at 0x26983a7 and drops it from the landing pad at 0x26984f8 of the range
//! scan 0x2698000. `pairs::push` has the same shape: the pair is built, then `Vec::push` may unwind in
//! grow_one and drops it. The other users in `pairs` only set the inlining context of the glue's
//! codegen unit: the TransactionWire users keep that drop out of
//! `Vec<SystemTxWire>::drop` (as 0x2327e80 calls 0x23097b0), so that function stays out of the pair
//! glue; the IntoIter users keep the IntoIter drop (0x24812e0) out of `BTreeMap::drop`, which is then
//! inlined into the pair glue. Without each group logged control in controls.log differs.
//! Nothing here runs on a real block; `main` only reaches the users through `black_box(None)`.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use node115_archive_block::checked::CheckedArchiveRow;
use std::hint::black_box;

pub mod pairs {
    use super::CheckedArchiveRow;
    use alloy_primitives::Address;
    use node115_archive_block::wire::{
        ReadPrecompileInput, ReadPrecompileResult, SystemTxWire, UniqueMap,
    };
    #[inline(never)]
    pub fn push(v: &mut Vec<(u64, CheckedArchiveRow)>, h: u64, r: CheckedArchiveRow) {
        v.push((h, r));
    }
    #[inline(never)]
    pub fn push_row(v: &mut Vec<CheckedArchiveRow>, r: CheckedArchiveRow) {
        v.push(r);
    }
    #[inline(never)]
    pub fn tx(v: node115_archive_block::transaction::TransactionWire) -> usize {
        std::mem::size_of_val(&std::hint::black_box(v))
    }
    #[inline(never)]
    pub fn txs(v: Vec<node115_archive_block::transaction::TransactionWire>) -> usize {
        std::hint::black_box(v).len()
    }
    pub type Entries = std::collections::btree_map::IntoIter<
        Address,
        UniqueMap<ReadPrecompileInput, ReadPrecompileResult>,
    >;
    #[inline(never)]
    pub fn entries(v: Entries) -> usize {
        std::hint::black_box(v).len()
    }
    #[inline(never)]
    pub fn entries2(v: Option<Entries>) -> usize {
        std::hint::black_box(v).map_or(0, |v| v.len())
    }
    #[inline(never)]
    pub fn system_txs(v: Vec<SystemTxWire>) -> usize {
        std::hint::black_box(v).len()
    }
}

fn main() {
    if let Some(p) = black_box(None::<Box<(u64, CheckedArchiveRow)>>) {
        let mut v = Vec::new();
        let h = p.0;
        pairs::push(&mut v, h, p.1);
        black_box(&v);
    }
    if let Some(r) = black_box(None::<Box<CheckedArchiveRow>>) {
        let mut v = Vec::new();
        pairs::push_row(&mut v, *r);
        black_box(&v);
    }
    pairs::system_txs(black_box(Vec::new()));
    pairs::txs(black_box(Vec::new()));
    pairs::entries(black_box(std::collections::BTreeMap::new().into_iter()));
    pairs::entries2(black_box(None));
    if let Some(t) = black_box(None) {
        pairs::tx(t);
    }
    println!("{}", std::mem::size_of::<(u64, CheckedArchiveRow)>());
}
