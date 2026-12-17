#![allow(dead_code, non_camel_case_types, non_snake_case)]
#[path = "../RE-001-node115-alt-vote-ordering/src/action.rs"]
mod action;
#[path = "../RE-001-node115-alt-vote-maps/src/l1_map.rs"]
mod l1_map;
use action::{Address, VoteGlobalAction as Vote};
use l1_map::L1Map;
pub struct Pair(L1Map<[u8; 32], ()>, L1Map<Address, ()>);
pub type Row = (Vote, Pair);
#[unsafe(no_mangle)]
pub fn slot() -> unsafe fn(*mut Row) {
    std::ptr::drop_in_place::<Row>
}
#[unsafe(no_mangle)]
pub fn fields() -> (unsafe fn(*mut Vote), unsafe fn(*mut Pair)) {
    (
        std::ptr::drop_in_place::<Vote>,
        std::ptr::drop_in_place::<Pair>,
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn row_layout() {
        assert_eq!(size_of::<Vote>(), 240);
        assert_eq!(size_of::<Pair>(), 64);
        assert_eq!(size_of::<Row>(), 304);
        assert_eq!(std::mem::offset_of!(Row, 1), 240);
        assert_eq!(std::mem::offset_of!(Pair, 1), 32);
    }
}
