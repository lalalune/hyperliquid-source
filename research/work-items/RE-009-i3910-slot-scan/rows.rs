use alloy_primitives::{Address, U256};
pub mod rowerror;
use rowerror::Error;

pub struct Holder(pub ManuallyDrop<Error>);
impl Drop for Holder {
    #[inline(always)]
    fn drop(&mut self) {
        // The wrapper owns the error and suppresses automatic destruction.
        {
            let err = &mut self.0;
            unsafe { release_error(&mut **err) }
        }
    }
}

use rowerror::release_error;
use std::mem::ManuallyDrop;
pub struct SlotKey {
    pub slot: U256,
    pub address: Address,
}

pub type Row = (SlotKey, Result<U256, Holder>);
#[cfg_attr(local_push, inline)]
pub fn append(rows: &mut Vec<Row>, item: Row) {
    rows.push(item)
}
