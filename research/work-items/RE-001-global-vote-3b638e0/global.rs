#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[path = "../../../research/work-items/RE-001-node115-l1map-sampler/jem.rs"]
mod jem;
#[path = "../../../research/work-items/RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
#[path = "../../../research/work-items/RE-001-node115-alt-vote-maps/src/l1_map.rs"]
mod l1_map;

fn keep<T>() {
    std::hint::black_box(std::ptr::drop_in_place::<T> as *const ());
}

fn main() {
    use action::*;
    keep::<VoteGlobalAction>();
    keep::<ValidatorL1VoteAction>();
    #[cfg(not(control))]
    {
        keep::<Option<UnvalidatedString>>();
        keep::<Option<Unvalidated<DecimalString>>>();
    }
}

const _: () = assert!(size_of::<action::VoteGlobalAction>() == 240);
