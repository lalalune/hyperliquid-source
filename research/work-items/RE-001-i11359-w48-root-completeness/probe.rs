// SPDX-License-Identifier: MIT
mod reference;
use reference::{compose, names, Error};
use node115_abci::abci_hash::{CaptureSlot, ReductionNode, encode_reduction_tree,
    compact_exchange::compact_exchange_rows};
use std::io::{self, Read};
fn hex(b: &[u8]) -> String { b.iter().map(|b| format!("{b:02x}")).collect() }
fn main() {
    // All 59 singleton omissions must report their exact native position/name.
    for missing in 0..59 {
        let mut slots = std::array::from_fn(|_| Some(CaptureSlot::Empty));
        slots[missing] = None;
        match compose(slots) {
            Err(Error::Missing(rows)) => {
                assert_eq!(rows.len(), 1);
                assert_eq!((rows[0].index, rows[0].field), (missing, names()[missing]));
            },
            _ => panic!("missing slot accepted"),
        }
    }
    match compose(std::array::from_fn(|_| None)) {
        Err(Error::Missing(rows)) => assert_eq!(rows.len(), 59),
        _ => panic!("unknown capture accepted"),
    }
    let empty = compose(std::array::from_fn(|i| Some(if i%2==0 {
        CaptureSlot::Empty } else { CaptureSlot::Omitted }))).unwrap();
    assert_eq!(encode_reduction_tree(&empty.rows).unwrap(), [0x90]);
    // Empty nested nodes are values, including final native index 58.
    let mut slots = std::array::from_fn(|_| Some(CaptureSlot::Omitted));
    slots[0] = Some(CaptureSlot::Value(ReductionNode::Nested(vec![])));
    slots[58] = Some(CaptureSlot::Value(ReductionNode::Nested(vec![])));
    let sparse = compose(slots).unwrap();
    assert_eq!(encode_reduction_tree(&sparse.rows).unwrap(), [0x92,0x92,0,0x90,0x92,58,0x90]);

    let mut image = Vec::new(); io::stdin().read_to_end(&mut image).unwrap();
    let rows = compact_exchange_rows(&image, 41).unwrap();
    let mut slots = std::array::from_fn(|_| None);
    for row in rows { slots[row.index as usize] = Some(CaptureSlot::Value(row.value)); }
    let missing = match compose(slots.clone()) {
        Err(Error::Missing(rows)) => rows,
        _ => panic!("partial compact image accepted"),
    };
    assert_eq!(missing.len(), 46);
    println!("{}", missing.iter().map(|m| format!("{}:{}", m.index,m.field)).collect::<Vec<_>>().join(","));
    // Explicit synthetic completion ONLY: no assertion these fields are absent
    // in a real state. This exercises composition over actual known layouts.
    for slot in &mut slots { if slot.is_none() { *slot=Some(CaptureSlot::Empty); } }
    let full = compose(slots).unwrap();
    println!("{}", hex(&encode_reduction_tree(&full.rows).unwrap()));
    println!("{}", hex(&full.digest));
    println!("{}", names().join(","));
}
