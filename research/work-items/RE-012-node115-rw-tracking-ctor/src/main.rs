#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Rest(pub [u64; 319]);

impl Drop for Rest {
    fn drop(&mut self) {
        std::hint::black_box(&mut self.0);
    }
}

fn lock(name: &str) -> model::ProfiledRwLock<Rest> {
    model::ProfiledRwLock {
        reads: Default::default(),
        writes: Default::default(),
        name: std::hint::black_box(name.to_owned()),
        tracking: None,
        rest: Rest(std::hint::black_box([0; 319])),
    }
}

fn main() {
    // The node reaches 0x567bc40 from one call in a large caller that does not
    // inline it; the harness keeps the instance out of line through a pointer.
    let track: fn(model::ProfiledRwLock<Rest>) -> model::ProfiledRwLock<Rest> =
        std::hint::black_box(model::ProfiledRwLock::with_tracking);
    boundary::keep(track(lock("a")));
    // DailyLiner values are dropped at many sites in the node; one more here
    // keeps the stand-in drop glue shared rather than single-use.
    drop(std::hint::black_box(boundary::start("b")));
}
