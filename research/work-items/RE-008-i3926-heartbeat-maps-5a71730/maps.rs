//! Static #115 comparison only. Field and method names are local interpretations.
use base::l1_map::L1Map;
use chrono::NaiveDateTime as Time;
use std::mem::{offset_of, size_of};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Key = [u8; 20];

#[repr(C)]
struct Row {
    pair: (u64, u64),
    num: u64,
}

// Only the size and alignment of this value matter for membership.
// The adjacent writer is a separate, incomplete comparison.
#[repr(C)]
struct Value {
    members: L1Map<Key, Time>,
    time: Time,
    index: u32,
}

#[repr(C)]
pub struct State {
    fields: [u64; 33],
    inner: L1Map<u64, Value>,
    latest: L1Map<Key, Row>,
}

#[repr(C)]
pub struct Packet {
    head: [u64; 15],
    key: u64,
    extra: [u32; 9],
    index: u32,
}

const _: () = {
    assert!(offset_of!(State, inner) == 0x108);
    assert!(offset_of!(State, latest) == 0x128);
    assert!(size_of::<Value>() == 48 && size_of::<(u64, Value)>() == 56);
    assert!(size_of::<Row>() == 24 && offset_of!(Row, num) == 16);
    assert!(size_of::<(Key, Row)>() == 48 && offset_of!((Key, Row), 1) == 24);
    assert!(offset_of!(Packet, key) == 0x78 && offset_of!(Packet, index) == 0xa4);
};

#[unsafe(no_mangle)]
pub fn has(s: &State, k: u64) -> bool {
    match &s.inner {
        L1Map::Small(d) => d.binary_search_by(|(i, _)| i.cmp(&k)).is_ok(),
        L1Map::Large(m) => m.contains_key(&k),
    }
}

#[unsafe(no_mangle)]
pub fn advance(s: &mut State, k: &Key, n: u64, x: (u64, u64)) -> bool {
    if let Some(row) = s.latest.get(k) {
        if row.num >= n {
            return false;
        }
    }
    // Construct the counter before assigning the accompanying pair.
    let mut r = Row { num: n, pair: (0, 0) };
    r.pair = x;
    s.latest.insert(*k, r);
    true
}

#[unsafe(no_mangle)]
pub fn record(s: &mut State, p: &Packet) {
    let index = p.index;
    s.inner.insert(p.key, Value {
        index,
        time: chrono::Utc::now().naive_utc(),
        members: L1Map::new(),
    });
}

fn main() {
    std::hint::black_box((advance as *const (), has as *const (), record as *const ()));
}
