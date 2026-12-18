use bytes::Bytes;
use std::collections::BTreeMap;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Account {
    pub nonce: Option<u64>,
    pub balance: [u64; 4],
    pub code: Option<Bytes>,
    pub storage: Option<BTreeMap<[u8; 32], [u8; 32]>>,
    pub extra: Option<[u8; 32]>,
}
type Accounts = BTreeMap<[u8; 20], Account>;
type Row = ([u8; 32], Account);
#[no_mangle]
pub static DROP_ACCOUNTS: unsafe fn(*mut Accounts) = std::ptr::drop_in_place;
#[no_mangle]
pub static DROP_VEC: unsafe fn(*mut Vec<Row>) = std::ptr::drop_in_place;
#[no_mangle]
pub static DROP_ITER: unsafe fn(*mut std::vec::IntoIter<Row>) = std::ptr::drop_in_place;
#[no_mangle]
pub static DROP_STORAGE: unsafe fn(*mut BTreeMap<[u8; 32], [u8; 32]>) = std::ptr::drop_in_place;
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Account>() == 152);
    assert!(size_of::<Row>() == 184);
    assert!(offset_of!(Account, storage) == 16);
    assert!(offset_of!(Account, code) == 80);
};
