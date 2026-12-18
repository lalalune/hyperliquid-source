use alloy_primitives::{Address, U256};
pub mod rowerror;
use rowerror::Error;

#[derive(Clone)]
pub struct SlotKey {
    pub slot: U256,
    pub address: Address,
}

#[repr(C, u64)]
pub enum Value<V, E> {
    Present(V),
    Failed(E),
}

#[repr(C)]
pub struct Entry<E>(pub SlotKey, pub Value<U256, E>);
pub type Row = Entry<Error>;

pub fn append(rows: &mut Vec<Row>, item: Row) {
    rows.push(item)
}

/// # Safety
/// The caller gives up its only live owner of an initialized error.
pub unsafe fn release_error(e: *mut Error) {
    std::ptr::drop_in_place(e)
}
