#![allow(dead_code)]
extern crate alloc;
#[path = "logical.rs"]
mod logical;
pub use logical::{Address, BlockingRecord, Status, Validator};
#[path = "representation_unregister.rs"]
pub mod recovery;
#[path = "retirement_transition.rs"]
pub mod retirement_transition;

#[unsafe(no_mangle)]
#[inline(never)]
pub fn remove_aux(rows: &mut recovery::Rows<[u64; 2]>, key: &Address) -> Option<[u64; 2]> {
    rows.remove(key)
}
