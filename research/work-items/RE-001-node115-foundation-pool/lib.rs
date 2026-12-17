#![allow(dead_code)]
#[path = "../../../src/node115-base/src/build_mode.rs"]
mod build_mode;
#[path = "../../../src/node115-base/src/worker_pool.rs"]
mod worker_pool;

#[inline(never)]
pub fn make_pool(a: usize, b: usize) -> rayon_core::ThreadPool {
    worker_pool::build_worker_pool(a, b, |count| {
        rayon_core::ThreadPoolBuilder::new()
            // A zero passed to Rayon would trigger its automatic sizing.
            // Keep the lower bound explicit at the adapter too.
            .num_threads(count.max(1))
            .build()
    })
}

pub fn retain() {
    std::hint::black_box(make_pool as fn(usize, usize) -> _);
}

// Retain the public pointer ABI for error destruction.
#[used]
static KEEP: unsafe fn(*mut std::io::Error) = std::ptr::drop_in_place;

#[test]
fn local_pool() {
    let pool = make_pool(0, 0);
    assert_eq!(pool.current_num_threads(), 1);
    assert_eq!(pool.install(rayon_core::current_num_threads), 1);
    let pool = make_pool(16, 3);
    let expected = std::thread::available_parallelism().map_or(3, |n| (n.get() / 2).clamp(3, 16));
    assert_eq!(pool.current_num_threads(), expected);
    assert_eq!(pool.install(rayon_core::current_num_threads), expected);
}
