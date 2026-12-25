//! Layout and behaviour checks for node #115 0x3c0f670 (status), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod st;

use indexmap::IndexMap;
use st::{status, Book, Row, Slot, State, Status};
use std::collections::BTreeSet;
use std::mem::offset_of;

fn state() -> State {
    State {
        head: [0; 2],
        slots: vec![Slot { key: 5, rest: [0; 3] }, Slot { key: 6, rest: [0; 3] }],
        mid: [0; 6],
        book: Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), assets: IndexMap::new() },
        gap: [0; 19],
        held: BTreeSet::new(),
    }
}

#[test]
fn layouts_match_target_offsets() {
    assert_eq!(offset_of!(State, slots), 0x10); // ptr +0x18, len +0x20
    assert_eq!(offset_of!(State, book), 0x58); // ids hasher +0x90, rows +0xe8
    assert_eq!(offset_of!(State, book) + offset_of!(Book, rows), 0xe8);
    assert_eq!(offset_of!(State, held), 0x210); // root +0x210, height +0x218
}

#[test]
fn status_paths() {
    let mut s = state();
    assert_eq!(status(&s, 0), Status::NoId);
    s.book.ids.insert(5, 50);
    assert_eq!(status(&s, 0), Status::Held); // id but no row
    s.book.rows.insert(50, Row { wide: 0, rest: [0; 16] });
    assert_eq!(status(&s, 0), Status::Live);
    s.held.insert(5);
    assert_eq!(status(&s, 0), Status::Held); // set wins over the maps
    for k in 100..200 {
        s.held.insert(k * 3);
        s.book.ids.insert(k, k);
    }
    s.book.ids.insert(6, 60);
    assert_eq!(status(&s, 1), Status::Held);
    s.book.rows.insert(60, Row { wide: 0, rest: [0; 16] });
    assert_eq!(status(&s, 1), Status::Live);
    s.held.insert(6);
    assert_eq!(status(&s, 1), Status::Held);
}

#[test]
#[should_panic]
fn slot_index_out_of_bounds_panics() {
    let s = state();
    let _ = status(&s, 2);
}
