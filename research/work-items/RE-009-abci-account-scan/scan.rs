use std::collections::btree_map;
use up::Map;
type Address = [u8; 20];
#[repr(C)]
pub struct Row {
    before: [u64; 14],
    address: Address,
    tail: [u8; 28],
}
#[repr(C)]
pub struct State {
    before: [u64; 115],
    rows: Map<u64, Row>,
}
const _: () = assert!(
    size_of::<Row>() == 160
        && size_of::<(u64, Row)>() == 168
        && std::mem::offset_of!(Row, address) == 112
        && std::mem::offset_of!(State, rows) == 920
);

#[unsafe(no_mangle)]
pub fn member(state: &State, address: &Address) -> bool {
    for (_, row) in state.rows.iter() {
        if *address == row.address {
            return true;
        }
    }
    false
}

// Keep the BTreeMap iterator independently addressable.
#[unsafe(no_mangle)]
pub fn expose<'a>() -> fn(&mut btree_map::Iter<'a, u64, Row>) -> Option<(&'a u64, &'a Row)> {
    Iterator::next
}
