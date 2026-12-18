#![forbid(unsafe_code)]
use alloy_primitives::Address;
use node115_archive_block::wire::{
    ReadPrecompileCalls, ReadPrecompileInput as Input, ReadPrecompileResult as Output, UniqueMap,
};
use std::{
    collections::{BTreeMap, btree_map::IntoIter},
    hint::black_box,
    ptr::drop_in_place,
};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Inner = UniqueMap<Input, Output>;

fn main() {
    black_box(drop_in_place::<[(Address, Inner)]> as *const ());
    black_box(drop_in_place::<IntoIter<Address, Inner>> as *const ());
    black_box(<IntoIter<Address, Inner> as Iterator>::next as *const ());
    black_box(drop_in_place::<BTreeMap<Address, Inner>> as *const ());
    black_box(drop_in_place::<ReadPrecompileCalls> as *const ());
    black_box(<IntoIter<Input, Output> as Iterator>::next as *const ());
    black_box(drop_in_place::<IntoIter<Input, Output>> as *const ());
    black_box(drop_in_place::<BTreeMap<Input, Output>> as *const ());
    black_box(drop_in_place::<[(Input, Output)]> as *const ());
}
