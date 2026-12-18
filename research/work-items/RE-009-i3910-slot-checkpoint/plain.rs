use alloy_primitives::{Address, U256};
pub struct SlotKey {
    pub slot: U256,
    pub address: Address,
}
pub fn append(v: &mut Vec<(SlotKey, U256)>, item: (SlotKey, U256)) {
    v.push(item)
}
