#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
mod jem;

use std::{
    collections::{BTreeMap, VecDeque},
    hint::black_box,
    num::NonZeroU32,
    ptr::drop_in_place,
};

#[derive(Clone, Copy)]
pub struct Decay(pub f64);

#[derive(Clone, Copy)]
pub struct Moment(pub NonZeroU32, pub u32, pub u32);

#[derive(Clone)]
pub struct Average {
    pub num: f64,
    pub denom: f64,
    pub duration: Decay,
    pub stamp: Option<Moment>,
    pub count: usize,
}

type Map = BTreeMap<u64, Average>;
const _: () = assert!(size_of::<Average>() == 48 && size_of::<Option<Moment>>() == 12);

fn main() {
    black_box(Map::clone as *const ());
    black_box(drop_in_place::<Map> as *const ());
    black_box(VecDeque::<(u64, Average)>::clone as *const ());
}
