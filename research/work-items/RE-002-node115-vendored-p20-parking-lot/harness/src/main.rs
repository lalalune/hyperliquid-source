use std::hint::black_box;
use std::time::Duration;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let rw = black_box(parking_lot::RwLock::new(1u64));
    { let r = rw.read(); black_box(*r); }
    { let mut w = rw.write(); *w += 1; }
    let m = black_box(parking_lot::Mutex::new(0u32));
    let c = parking_lot::Condvar::new();
    { let mut g = m.lock(); black_box(c.wait_for(&mut g, Duration::from_millis(1))); c.notify_all(); c.notify_one(); }
}
