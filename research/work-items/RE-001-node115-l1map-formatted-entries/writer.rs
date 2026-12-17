// MIT. Node #115 validator latency entry.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod base;
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
#[cfg(not(test))]
mod jem;
use base::{Entry, VacantEntry};
use deps::{Address, Writer};
use std::hint::black_box;
#[unsafe(no_mangle)]
pub fn writer<'a>(e: Entry<'a, Address, Writer>, addr: Address) -> &'a mut Writer {
    apply(e, || {
        Writer::daily(&{ std::fmt::format(format_args!("validator_latency/{addr}")) }).hourly()
    })
}
fn apply<'a, F: FnOnce() -> Writer>(e: Entry<'a, Address, Writer>, f: F) -> &'a mut Writer {
    black_box(
        Entry::<'a, Address, Writer>::or_insert_with::<F>
            as fn(Entry<'a, Address, Writer>, F) -> &'a mut Writer,
    )(e, f)
}
#[unsafe(no_mangle)]
pub fn insert(e: Entry<'_, Address, Writer>, s: Writer) {
    black_box(e.or_insert(s));
}
#[unsafe(no_mangle)]
pub fn vacant(e: VacantEntry<'_, Address, Writer>, s: Writer) {
    black_box(e.insert(s));
}

#[test]
fn validator_miss_then_hit() {
    use std::mem::size_of;
    assert_eq!(size_of::<Writer>(), 176);
    assert_eq!(size_of::<(Address, Writer)>(), 200);
    for mut map in [base::L1Map::new(), base::L1Map::Large(Default::default())] {
        let key = || Address([0xff; 20]);
        let w = writer(map.entry(key()), key());
        assert_eq!(w.0, format!("validator_latency/0x{}", "ff".repeat(20)));
        w.0.clear();
        assert!(writer(map.entry(key()), key()).0.is_empty());
    }
}

#[test]
#[should_panic(expected = "Out of bounds access")]
fn ring_end() {
    let mut ring = Default::default();
    writer(
        Entry::Occupied(base::OccupiedEntry::Small {
            map: &mut ring,
            idx: 0,
        }),
        Address([0; 20]),
    );
}
