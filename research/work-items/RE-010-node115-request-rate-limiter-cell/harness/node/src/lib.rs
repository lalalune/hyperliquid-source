//! info_server handle_request: the `handle_request_rate_limiter` observer cell (node #115 0x2f19520).
use hl_re010_rrl_base::Observer;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::LazyLock;

/// Locked observer at cell +0x0 and the sampling stride `N` at cell +0x268,
/// which the record wrapper 0x15494d0 reads before it takes the lock.
pub struct Sampled {
    pub observer: Mutex<Observer>,
    pub stride: AtomicU64,
}

pub static HANDLE_REQUEST_RATE_LIMITER: LazyLock<Sampled> = LazyLock::new(|| {
    let observer = {
        let mut o = Observer::new(false, "handle_request_rate_limiter", 0.001);
        o.set_secondary(2.0);
        o
    };
    let mut m = Mutex::new(observer);
    m.get_mut().capacity = 6000;
    Sampled { observer: m, stride: AtomicU64::new(1) }
});

#[inline(never)]
pub fn record_request() -> u64 {
    let s = &*HANDLE_REQUEST_RATE_LIMITER;
    s.observer.lock().rest() + s.stride.load(Ordering::Relaxed)
}
