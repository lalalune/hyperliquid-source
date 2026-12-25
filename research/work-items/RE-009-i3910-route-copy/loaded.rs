// MIT. Layout witnesses for the loaded EVM tables. Their keys and values
// represent entry strides, and are not proposed concrete domain types.
use crate::{dbm, routes};
use std::{collections::BTreeMap, hint::black_box, mem::*, ptr, sync::Arc};

#[repr(C)]
struct Accumulator {
    hash: [u8; 2048],
    elements: u64,
    bytes: u64,
}

#[repr(C)]
struct Loaded<const N: usize> {
    route: routes::Route<N>,
    state: Accumulator,
}

#[repr(C)]
struct Group {
    accounts: Loaded<5>,
    contracts: Loaded<8>,
    storage: Loaded<14>,
    hub: Arc<dbm::Db>,
}

pub fn check() {
    type Storage = Loaded<14>;
    type Route = routes::Route<14>;
    assert_eq!(size_of::<Accumulator>(), 0x810);
    assert_eq!(size_of::<Storage>(), 0x908);
    assert_eq!(offset_of!(Storage, state), 0xf8);
    assert_eq!(offset_of!(Route, pending), 0);
    assert_eq!(offset_of!(Route, table), 32);
    assert_eq!(offset_of!(Route, writer), 72);
    assert_eq!(offset_of!(routes::Table, db), 24);
    assert_eq!(offset_of!(Group, contracts), 0x908);
    assert_eq!(offset_of!(Group, storage), 0x1210);
    assert_eq!(offset_of!(Group, hub), 0x1b18);
    assert_eq!(size_of::<Group>(), 0x1b20);
    black_box(ptr::drop_in_place::<Storage> as *const ());
    black_box(ptr::drop_in_place::<Loaded<5>> as *const ());
    black_box(ptr::drop_in_place::<Loaded<8>> as *const ());
    // Keep the writer release available in this codegen unit.
    black_box(ptr::drop_in_place::<node115_base::daily_liner::DailyLiner> as *const ());
    let db = dbm::open();
    for tracked in [false, true] {
        let mut pending = tracked.then(BTreeMap::new);
        if let Some(map) = &mut pending {
            for i in 0..24 {
                map.insert([i; 4], [i; 14]);
            }
        }
        let value = Storage {
            route: routes::Route {
                table: routes::Table {
                    prefix: b"Es".to_vec(),
                    db: Arc::clone(&db),
                    kind: 28,
                },
                writer: routes::Writer::Disabled,
                pending,
            },
            state: Accumulator { hash: [0; 2048], elements: 0, bytes: 0 },
        };
        assert_eq!(Arc::strong_count(&db), 2);
        drop(black_box(value));
        assert_eq!(Arc::strong_count(&db), 1);
    }
    println!("loaded layout and two synthetic releases passed");
}
