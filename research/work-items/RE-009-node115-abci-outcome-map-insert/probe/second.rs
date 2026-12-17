//! Tree insertion of a round bundle that holds the outcome type of the earlier round packets.
include!("alloc.rs");
use std::collections::btree_map::VacantEntry;

#[allow(dead_code)]
pub enum Detail { A([u8; 40]), B, C, D, E(String) }
#[allow(dead_code)]
pub enum Row {
    A(Vec<Detail>), B(Vec<Option<String>>), C([u8; 56]), D(Vec<u64>), E(Option<String>), F(Option<String>),
    G, H, I, J, K, L, M(Vec<String>), N, O,
}
#[repr(C)]
pub struct Bundle { head: [u8; 32], items: Vec<Result<Row, String>> }
fn main() {
    use std::hint::black_box as b;
    b(VacantEntry::<u64, Bundle>::insert_entry as fn(_, _) -> _);
    b(std::ptr::drop_in_place::<Bundle> as unsafe fn(_));
}
