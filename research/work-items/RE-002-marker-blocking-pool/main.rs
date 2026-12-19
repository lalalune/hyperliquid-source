use blocking_probe::{discard, make, Request};
use std::hint::black_box;
use tokio::task::{spawn_blocking, JoinHandle};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub fn keep(p: Request) -> JoinHandle<anyhow::Result<()>> {
    spawn_blocking(make(p))
}

pub fn ignore(p: Request) -> JoinHandle<()> {
    spawn_blocking(discard(p))
}

fn main() {
    retain(make(Request::default()));
    retain(discard(Request::default()));
    black_box(keep as *const ());
    black_box(ignore as *const ());
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}

fn retain<F, T>(f: F)
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    black_box(spawn_blocking::<F, T> as *const ());
    drop(f);
}
