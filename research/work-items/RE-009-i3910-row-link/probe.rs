//! RE-009 #3910. Instantiate the in-place Vec projection in BlockReader::scan.
//! Retained users adapt the MIT archive-pair-drop and archive-cleanup probes.
//! They shape the Rust compiler's inlining decisions, without reading any rows.
#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use node115_archive_block::checked::CheckedArchiveRow;

pub mod pairs {
    use super::CheckedArchiveRow;
    use alloy_primitives::Address;
    use node115_archive_block::wire::{
        ReadPrecompileInput, ReadPrecompileResult, SystemTxWire, UniqueMap,
    };
    #[inline(never)]
    pub fn project(rows: Vec<(u64, CheckedArchiveRow)>) -> Vec<CheckedArchiveRow> {
        let iter = rows.into_iter().map(|(_, row)| row);
        dispatch(iter)
    }
    #[inline(never)]
    fn dispatch<I: Iterator<Item = CheckedArchiveRow>>(iter: I) -> Vec<CheckedArchiveRow> {
        Vec::from_iter(iter)
    }
    #[inline(never)]
    pub fn push(v: &mut Vec<(u64, CheckedArchiveRow)>, h: u64, r: CheckedArchiveRow) {
        v.push((h, r));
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
    functions::retain();
}
pub mod functions {
    use super::*;
    pub fn retain() {
        use alloy_primitives::Address;
        use node115_archive_block::wire::{
            ReadPrecompileCalls, ReadPrecompileInput as Input, ReadPrecompileResult as Output,
            UniqueMap,
        };
        use std::{
            collections::{BTreeMap, btree_map::IntoIter},
            hint::black_box,
            ptr::drop_in_place,
        };

        type Inner = UniqueMap<Input, Output>;

        black_box(drop_in_place::<[(Address, Inner)]> as *const ());
        black_box(drop_in_place::<IntoIter<Address, Inner>> as *const ());
        black_box(<IntoIter<Address, Inner> as Iterator>::next as *const ());
        black_box(drop_in_place::<BTreeMap<Address, Inner>> as *const ());
        black_box(drop_in_place::<ReadPrecompileCalls> as *const ());
        black_box(<IntoIter<Input, Output> as Iterator>::next as *const ());
        black_box(drop_in_place::<IntoIter<Input, Output>> as *const ());
        black_box(drop_in_place::<BTreeMap<Input, Output>> as *const ());
        black_box(drop_in_place::<[(Input, Output)]> as *const ());

        if let Some(p) = black_box(None::<Box<(u64, CheckedArchiveRow)>>) {
            let mut v = Vec::new();
            let h = p.0;
            pairs::push(&mut v, h, p.1);
            black_box(pairs::project(v));
        }
        pairs::system_txs(black_box(Vec::new()));
        pairs::txs(black_box(Vec::new()));
        pairs::entries(black_box(std::collections::BTreeMap::new().into_iter()));
        pairs::entries2(black_box(None));
        if let Some(t) = black_box(None) {
            pairs::tx(t);
        }
        assert_eq!(std::mem::size_of::<(u64, CheckedArchiveRow)>(), 1000);
        assert_eq!(std::mem::size_of::<CheckedArchiveRow>(), 992);
    }
}
