//! Static projection of the writer. The timestamp member type is provisional.
use base::l1_map::L1Map;
use chrono::NaiveDateTime as Time;
use std::collections::btree_map::IntoIter;
use std::mem::{size_of, offset_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Key = [u8; 20];

struct Value {
    time: Time,
    index: u32,
    members: L1Map<Key, Time>,
}

#[repr(C)]
pub struct State {
    prefix: [u64; 33],
    inner: L1Map<u64, Value>,
}

#[repr(C)]
pub struct Packet {
    prefix: [u64; 15],
    key: u64,
    extra: [u32; 9],
    index: u32,
}

const _: () = {
    assert!(offset_of!(State, inner) == 0x108);
    assert!(offset_of!(Packet, key) == 0x78 && offset_of!(Packet, index) == 0xa4);
    assert!(size_of::<Value>() == 48 && offset_of!(Value, members) == 0);
    assert!(offset_of!(Value, time) == 32 && offset_of!(Value, index) == 44);
    assert!(size_of::<(Key, Time)>() == 32);
};

#[unsafe(no_mangle)]
pub fn record(state: &mut State, packet: &Packet) {
    let map = &mut state.inner;
    let key = packet.key;
    let index = packet.index;
    map.insert(key, Value {
        index,
        time: chrono::Utc::now().naive_utc(),
        members: L1Map::new(),
    });
}

// A separate iterator consumer keeps the shared tree step out of line.
#[inline(never)]
fn step(input: &mut IntoIter<Key, Time>) -> Option<(Key, Time)> {
    input.next()
}

fn main() {
    std::hint::black_box((record as *const (), step as *const ()));
}
