//! RE-002 (11389), MIT: keep drop_in_place::<Option<ValidatorL1VoteAction>> and the vote drop it tail-calls in the
//! linked image for static comparison with node 115 0x46e91d0.
use node115_alt_trading_action_deserialize::{outcome::OutcomeDeployOperation, vote_global::ValidatorL1VoteAction};
use std::{hint::black_box, ptr::drop_in_place};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Slot = Option<ValidatorL1VoteAction>;

fn main() {
    black_box(drop_in_place::<ValidatorL1VoteAction> as unsafe fn(*mut ValidatorL1VoteAction));
    black_box(drop_in_place::<Slot> as unsafe fn(*mut Slot));
    // Companions from RE-005-node115-wire-high-vote-drop: they keep the outcome destructor out of the vote drop.
    black_box(drop_in_place::<OutcomeDeployOperation> as unsafe fn(*mut OutcomeDeployOperation));
    type SettlementMap = std::collections::BTreeMap<node115_alt_trading_action_deserialize::outcome::SettleOutcomeArgs, ()>;
    black_box(drop_in_place::<SettlementMap> as unsafe fn(*mut SettlementMap));
    // The node 115 vtable at 0x64940f0 that holds 0x46e91d0 records size 0xb0 and align 8.
    assert_eq!((std::mem::size_of::<Slot>(), std::mem::align_of::<Slot>()), (0xb0, 8));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn slot_layout_and_none_drop() {
        assert_eq!(std::mem::size_of::<Slot>(), 0xb0);
        let mut none: Slot = None;
        unsafe { drop_in_place(&mut none as *mut Slot) };
        std::mem::forget(none);
    }
}
