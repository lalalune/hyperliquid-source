//! Independently authored Rust reconstruction of node #115 bounded profiled-mutex
//! consensus RPC store insert wrapper (`0x4fbb4c0..0x4fbb62a`, 362 B). MIT.
use std::hint::black_box;
use parking_lot::Mutex;

#[repr(C)]
struct Inner {
    pad0: [usize; 3],
    len: usize,
    rest: [usize; 89],
}

impl Inner {
    #[inline(never)]
    fn insert(&mut self, mut key: [u8; 32], mut val: u64) {
        black_box((self, &mut key, &mut val));
        if black_box(false) { panic!(); }
    }
}

#[repr(C)]
struct Store {
    data: Mutex<Inner>,
    sample: u8,
}

mod rpc_store;

#[inline(never)]
#[no_mangle]
fn store_4fbb4c0((d, k, v): (&Store, &[u8; 32], &u64)) {
    let val = *v;
    rpc_store::timed(
        || d.data.lock(),
        move |data| {
            if data.len < 1_000_000 {
                data.insert(*k, val);
            }
        },
        &d.sample,
        rpc_probe::sample,
    );
}

#[no_mangle]
pub fn retain() {
    black_box(store_4fbb4c0 as *const ());
}
