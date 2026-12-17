include!("../RE-009-node115-abci-round-outcome-map/probe/alloc.rs");
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
use std::{collections::btree_map::IntoIter, hint::black_box as b, ptr::drop_in_place as drop};
type Block = [u64; 9];
pub struct Other(Block);
type K = [u8; 20];
type A = L1Map<K, Other>;
type B = L1Map<K, Block>;
#[repr(C)]
pub struct Pair(u64, A, B, [u64; 4]);
fn main() {
    b(drop::<Pair> as unsafe fn(_));
    b(IntoIter::<K, Block>::next as fn(&mut _) -> _);
}

const _: () = {
    assert!(size_of::<Pair>() == 104);
    assert!(std::mem::offset_of!(Pair, 1) == 8);
    assert!(std::mem::offset_of!(Pair, 2) == 40);
    assert!(size_of::<(K, Block)>() == 96);
};
