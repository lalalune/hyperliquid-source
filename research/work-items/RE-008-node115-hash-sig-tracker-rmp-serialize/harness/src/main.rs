#![forbid(unsafe_code)]
use vote_tracker_rmp::*;
use rmp_serde::config::{DefaultConfig, StructMapConfig};
use serde::Serialize;
use std::fs::File;
use std::hint::black_box;
use std::io::BufWriter;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn pin<T: Serialize>() {
    type S1 = rmp_serde::Serializer<Vec<u8>, StructMapConfig<DefaultConfig>>;
    type S2<'a> = rmp_serde::Serializer<&'a mut BufWriter<File>, StructMapConfig<DefaultConfig>>;
    black_box(<T as Serialize>::serialize::<&'static mut S1> as fn(&T, &'static mut S1) -> Result<(), _>);
    black_box(<T as Serialize>::serialize::<&'static mut S2<'static>> as fn(&T, &'static mut S2<'static>) -> Result<(), _>);
    black_box(rmp_serde::to_vec_named::<T> as fn(&T) -> Result<Vec<u8>, _>);
}

fn main() {
    pin::<HashSigTracker<T72, B96>>();
    pin::<HashSigTracker<T72b, B64>>();
    pin::<ValueState<B32, B20, ()>>();
    pin::<ValueState<B32, B12, ()>>();
    pin::<ValueState<B104, B96, ()>>();
    pin::<ValueState<B20, B20, ()>>();
    pin::<ValueState<B104, B72, ()>>();
    pin::<ValueState<B32, NoVoter, ()>>();
    pin::<UniqueKeyState<(), B32, B20, ()>>();
    pin::<UniqueKeyState<B32, B32, B20, ()>>();
    pin::<UniqueKeyState<Hash, B32, B20, ()>>();
    pin::<UniqueKeyState<UserUsd, B32, B20, ()>>();
    pin::<UniqueKeyStateC<V134, B32, B20, ()>>();
    pin::<VoteTrackerInner<NoopHardQuorumPolicy, (), V134, B32, B20, ()>>();
    pin::<VoteTrackerInnerDirect<NoopHardQuorumPolicy, (), B64>>();
    pin::<HardQuorumPolicy>();
    pin::<VoteTrackerInnerDirect<HardQuorumPolicy, (), B40>>();
}
