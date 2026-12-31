use std::sync::Arc;
#[repr(C)]
pub struct Item {
    pub key: [u64; 4],
    pub data: Arc<Vec<u8>>,
}
const _: () = assert!(std::mem::offset_of!(Item, data) == 32);
pub type Txs = Vec<Item>;

#[inline(never)]
pub fn release(x: Arc<Txs>) {
    drop(x);
}
