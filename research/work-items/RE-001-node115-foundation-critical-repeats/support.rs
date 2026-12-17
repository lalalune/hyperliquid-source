#![forbid(unsafe_code)]
#![allow(dead_code)]

mod cadence;
use node115_base::{crit_msg, lock_id, time};

mod repeat_throttle {
    include!("body.rs");

    #[inline(never)]
    pub fn retain() {
        use std::hint::black_box;
        black_box(Rows::try_reserve as *const ());
        black_box(Rows::entry as *const ());
        black_box(HashMap::<u64, String>::try_reserve as *const ());
        black_box(HashMap::<CodeLocation, u32>::try_reserve as *const ());
        black_box(HashMap::<CodeLocation, String>::try_reserve as *const ());
    }
}

pub use repeat_throttle::retain;
