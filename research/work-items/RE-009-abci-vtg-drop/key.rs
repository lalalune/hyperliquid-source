// MIT. Static comparison of cleanup paths only.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

mod action;
mod l1_map;
use action::*;
use std::collections::{btree_map, btree_set};

const _: () = {
    assert!(size_of::<ValidatorL1VoteAction>() == 176);
    assert!(size_of::<Option<ValidatorL1VoteAction>>() == 176);
    assert!(align_of::<Option<ValidatorL1VoteAction>>() == 8);
    assert!(size_of::<VoteGlobalAction>() == 240);
    assert!(align_of::<VoteGlobalAction>() == 8);
    assert!(size_of::<Option<VoteGlobalAction>>() == 240);
};

fn keep<T>() {
    std::hint::black_box(std::ptr::drop_in_place::<T> as *const ());
}

fn main() {
    keep::<VoteGlobalAction>();
    keep::<ValidatorL1VoteAction>();
    keep::<Option<Text>>();
    keep::<Option<Unvalidated<DecimalString>>>();
    keep::<Option<Unvalidated<DurationString>>>();
    keep::<CValidatorProfile>();
    keep::<std::collections::BTreeMap<OutcomeSettlement, ()>>();
}

// Expose the actual consuming iterator steps so the tree drop loops
// and the same monomorphizations can be compared in a single build.
macro_rules! step {
    ($name:ident, $k:ty, $v:ty) => {
        #[unsafe(no_mangle)]
        pub fn $name(it: &mut btree_map::IntoIter<$k, $v>) -> Option<($k, $v)> {
            it.next()
        }
    };
}
step!(step_address, Address, bool);
step!(step_index, Index, bool);
step!(step_amount, Address, u64);
step!(step_hash, Hash, bool);

#[unsafe(no_mangle)]
pub fn step_set(it: &mut btree_set::IntoIter<u32>) -> Option<u32> {
    it.next()
}
