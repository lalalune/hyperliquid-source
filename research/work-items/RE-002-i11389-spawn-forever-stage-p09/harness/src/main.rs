//! RE-002 #11389 project-authored harness (MIT): the repository's node115-base worker `handoff` (feature
//! tokio-supervision), instantiated once for the traced and once for the plain worker, as the node #115 caller
//! crate does. The task drop glue of the traced worker (`CoreStage<Measured<Instrumented<Task>>>`) is compiled here.
use node115_base::worker::{Observers, SchedulingObserver, handoff};
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Sink(Vec<(u64, f64)>);
impl SchedulingObserver for Sink {
    fn create(name: &str, _t: f64, _s: f64) -> Self { black_box(name); Sink(Vec::new()) }
    fn record(&mut self, count: u64, seconds: f64) { self.0.push((count, seconds)); }
}
static OBSERVERS: Observers<Sink> = Observers::new();

fn main() {
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    let _g = rt.enter();
    let n = black_box(std::env::args().count());
    for trace in [n > 5, n > 7] {
        handoff("w", trace, Box::pin(async move { tokio::task::yield_now().await; }), || &OBSERVERS,
            |m| eprintln!("{m}"), |c| std::process::exit(c));
    }
}
