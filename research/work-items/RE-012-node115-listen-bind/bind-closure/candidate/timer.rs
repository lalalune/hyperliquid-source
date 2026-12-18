//! The inlined listener at 0x5a5e290 has direct calls to both timer
//! futures. Keep both poll addresses reachable without exporting them.
use net_utils::tcp::{ACCEPT_RETRY_SLEEP_SECS, asynchronous};
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
#[path = "../../../../src/net-utils/src/tcp/incoming.rs"]
mod incoming;

#[allow(dead_code)]
mod listener {
    include!("../../../../src/net-utils/src/tcp/listener.rs");

    fn poll<F: Future>(_: &F) -> *const () {
        F::poll as *const ()
    }

    pub fn timers(seconds: f64) -> [*const (); 2] {
        [poll(&sleep_seconds(seconds)), poll(&wait(seconds))]
    }
}

fn main() {
    black_box(listener::timers as *const ());
}
