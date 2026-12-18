use alloy_primitives::{Address, U256};
pub mod rowerror;
use rowerror::Error;

#[derive(Clone)]
pub struct SlotKey {
    pub slot: U256,
    pub address: Address,
}

pub type Row = (SlotKey, Result<U256, Error>);
const _: () = assert!(std::mem::size_of::<Row>() == 96);

pub fn append(rows: &mut Vec<Row>, item: Row) {
    rows.push(item)
}

/// # Safety
/// The caller gives up its only live owner of an initialized error.
pub unsafe fn release_error(e: *mut Error) {
    std::ptr::drop_in_place(e)
}
