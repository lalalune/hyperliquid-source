#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    num::NonZeroU8,
    ptr::drop_in_place,
};

#[derive(Clone)]
struct Word(u64);

// This model instantiates the copy paths only. The prefix meaning is unknown.
#[repr(C)]
struct Tier {
    prefix: Option<Word>,
    deduction: Word,
    leverage: NonZeroU8,
}

impl Clone for Tier {
    fn clone(&self) -> Self {
        Self {
            leverage: self.leverage,
            deduction: self.deduction.clone(),
            #[cfg(not(control))]
            prefix: self.prefix.as_ref().map(|value| value.clone()),
            #[cfg(control)]
            prefix: self.prefix.clone(),
        }
    }
}

type Map = BTreeMap<u64, Tier>;
const _: () = assert!(size_of::<Tier>() == 32 && std::mem::offset_of!(Tier, leverage) == 24);

fn main() {
    black_box(Map::clone as *const ());
    black_box(drop_in_place::<Map> as *const ());
    black_box(VecDeque::<(u64, Tier)>::clone as *const ());
}
