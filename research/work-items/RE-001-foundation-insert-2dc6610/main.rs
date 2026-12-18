// MIT. Static layout model for the twapStates builder. Do not run.
#![allow(dead_code)]
mod allocator;
#[path = "base/src/l1_map/mod.rs"]
mod l1_map;

#[repr(C)]
pub struct Trigger {
    px: f64,
    above: bool,
}

#[repr(C)]
pub struct Value {
    stop_px: Option<f64>,
    coin: String,
    trigger: Option<Trigger>,
    size: f64,
    executed_size: f64,
    executed_notional: f64,
    minutes: u64,
    timestamp: u64,
    user: [u8; 20],
    side: u8,
    reduce_only: bool,
    randomize: bool,
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Value>() == 120 && size_of::<Option<Value>>() == 120);
    assert!(size_of::<(u64, Value)>() == 128);
    assert!(offset_of!(Value, stop_px) == 0);
    assert!(offset_of!(Value, coin) == 16);
    assert!(offset_of!(Value, trigger) == 40 && offset_of!(Trigger, above) == 8);
    assert!(offset_of!(Value, size) == 56 && offset_of!(Value, executed_size) == 64);
    assert!(offset_of!(Value, executed_notional) == 72);
    assert!(offset_of!(Value, minutes) == 80 && offset_of!(Value, timestamp) == 88);
    assert!(offset_of!(Value, user) == 96 && offset_of!(Value, side) == 116);
    assert!(offset_of!(Value, reduce_only) == 117 && offset_of!(Value, randomize) == 118);
};

fn main() {
    std::hint::black_box(l1_map::L1Map::<u64, Value>::insert as *const ());
}
