use std::hint::black_box;

use parking_lot::Mutex;
#[repr(C)]
struct Store {
    data: Mutex<[usize; 99]>,
    sample: u8,
}
use rpc_probe::Value;
impl rpc_block::BlockStore<Value> for [usize; 99] {
    #[inline(never)]
    #[track_caller]
    fn insert(&mut self, mut key: [u8; 32], mut payload: Value) {
        black_box((&mut key, self, &mut payload, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
    }
}
#[path = "node/src/consensus/rpc.rs"]
mod rpc_block;
mod rpc_store;
#[inline(never)]
fn store((d, k, v): (&Store, &[u8; 32], Box<Value>)) {
    rpc_block::store_block(|| d.data.lock(), k, v, &d.sample, rpc_probe::sample);
}
#[no_mangle]
pub fn retain() {
    black_box(store as *const ());
    black_box(<[usize; 99] as rpc_block::BlockStore<Value>>::insert as *const ());
    black_box(rpc_probe::release_box as *const ());
}
mod allocator;
