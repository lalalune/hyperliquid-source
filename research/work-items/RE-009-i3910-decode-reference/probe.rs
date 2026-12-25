#![allow(dead_code)]
pub mod admission;
use alloy_primitives::Address;
use node115_archive_block::wire::{ReadPrecompileCalls, ReceiptWire, SealedBlockWire};
use serde::{Deserialize, Deserializer};
use std::hint::black_box;

#[derive(Deserialize)]
pub struct EvmArchiveBlock {
    pub block: admission::SealedBlock,
    pub receipts: Vec<Item<ReceiptWire>>,
    #[serde(default)]
    pub system_txs: Vec<SystemTxWire>,
    #[serde(default)]
    pub read_precompile_calls: ReadPrecompileCalls,
    pub highest_precompile_address: Option<Address>,
}
type Archive = EvmArchiveBlock;
const _: () = assert!(std::mem::size_of::<Archive>() == 992);

#[inline(never)]
fn decode<'a, T: Deserialize<'a>>(input: &'a [u8]) {
    let mut de = rmp_serde::Deserializer::from_read_ref(input);
    de.set_max_depth(32);
    let _ = black_box(T::deserialize(&mut de));
}

pub fn exercise_all() {
    functions::retain();
    let _ = black_box(rmp_serde::from_slice::<(
        admission::SealedBlock,
        admission::SealedBlock,
    )>(&[]));
    let data = black_box(&[][..]);
    decode::<Archive>(data);
    decode::<Vec<Archive>>(data);
    decode::<Vec<SystemTxWire>>(data);
    decode::<SystemTxWire>(data);
    decode::<SealedBlockWire>(data);
    decode::<Option<SealedBlockWire>>(data);
    decode::<node115_archive_block::wire::TransactionSignedWire>(data);
    let mut de = rmp_serde::Deserializer::from_read_ref(data);
    let _ = black_box((&mut de).deserialize_seq(serde::de::IgnoredAny));
}

use Archive as CheckedArchiveRow;
pub mod pairs {
    use super::CheckedArchiveRow;
    use super::SystemTxWire;
    use alloy_primitives::Address;
    use node115_archive_block::wire::{ReadPrecompileInput, ReadPrecompileResult, UniqueMap};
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

// Keep the item release boundary seen at 0x183ed4d and 0x183ee8c.
// This transparent wrapper tests compiler inlining. It adds no wire fields.
#[repr(transparent)]
pub struct Item<T>(std::mem::ManuallyDrop<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Item<T> {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        T::deserialize(d).map(|value| Self(std::mem::ManuallyDrop::new(value)))
    }
}

impl<T> Drop for Item<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: The only constructor initializes the value. The private
        // field is never moved out or released before this exclusive drop.
        // ManuallyDrop prevents a second release, including on unwind.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}

#[derive(Deserialize)]
pub struct SystemTxWire {
    pub tx: Item<node115_archive_block::transaction::TransactionWire>,
    pub receipt: Option<Item<ReceiptWire>>,
    #[serde(default)]
    pub from: Option<Address>,
}
