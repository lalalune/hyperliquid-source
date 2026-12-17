use std::hint::black_box;

use parking_lot::Mutex;
use std::sync::Arc;
#[repr(C)]
struct Store {
    data: Mutex<[usize; 99]>,
    sample: u8,
}
use rpc_probe::Value;
impl rpc_store::TransactionStore<Value> for [usize; 99] {
    #[inline(never)]
    #[track_caller]
    fn insert(&mut self, mut key: [u8; 32], payload: Arc<Value>) {
        black_box((&mut key, self, payload, std::panic::Location::caller()));
        if black_box(false) {
            panic!()
        }
    }
}
#[path = "node/src/consensus/rpc.rs"]
mod rpc_store;
#[inline(never)]
fn store((d, k, v): (&Store, &[u8; 32], Arc<Value>)) {
    rpc_store::store_transaction(|| d.data.lock(), k, v, &d.sample, rpc_probe::sample);
}
fn main() {
    black_box(store as *const ());
    black_box(<[usize; 99] as rpc_store::TransactionStore<Value>>::insert as *const ());
    black_box(rpc_probe::release_arc as *const ());
}
