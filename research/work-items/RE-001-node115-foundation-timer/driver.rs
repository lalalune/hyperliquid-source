#![forbid(unsafe_code)]
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
mod scheduled {
    include!("scheduled.rs");

    fn poll<F: Future>(_: &F) -> *const () {
        F::poll as *const ()
    }

    pub fn timers(seconds: f64) -> [*const (); 2] {
        [
            poll(&wait(seconds, tokio::time::sleep)),
            poll(&timer_wait(seconds, tokio::time::sleep)),
        ]
    }
}

fn main() {
    std::hint::black_box(scheduled::timers as *const ());
}
