//! Build harness: compiles the limiter source inside a PIE binary crate under
//! ThinLTO with jemalloc as the global allocator, the configuration under which the
//! node #115 body is reproduced. The harness adds no limiter logic of its own.
//!
//! `main` also calls the tracker stand-in's reload check once from here. Without a
//! second call site LLVM specialises that placeholder for its single caller and
//! drops the `Location` argument that the target passes to the real, separately
//! compiled callee.
use std::hint::black_box;
use std::sync::Arc;
use tikv_jemallocator::Jemalloc;
use tokio::sync::Semaphore;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

#[path = "../../../../../src/node115-evm-rpc-expensive-call-limiter/src/lib.rs"]
mod limiter;

use limiter::{ExpensiveCallKind, ExpensiveCallLimiter, ExpensiveCallLimiterConfig, FileModTimeTracker};

fn main() {
    let mut value = ExpensiveCallLimiter {
        config: FileModTimeTracker {
            head: [0; 3],
            value: ExpensiveCallLimiterConfig {
                max_concurrent_expensive_calls: 4,
                expensive_call_time_limit: 1.0,
                max_concurrent_get_logs_calls: 2,
                get_logs_time_limit: 2.0,
            },
            middle: [0; 3],
            last_error: None,
            tail: [0; 2],
        },
        semaphores: [(Arc::new(Semaphore::new(4)), 4), (Arc::new(Semaphore::new(2)), 2)],
    };
    black_box(black_box(&mut value).config.reload_if_modified());
    let f: fn(&mut ExpensiveCallLimiter, ExpensiveCallKind) -> (Arc<Semaphore>, f64) =
        ExpensiveCallLimiter::semaphore_and_time_limit;
    let kind = if std::env::args().count() > 1 { ExpensiveCallKind::GetLogs } else { ExpensiveCallKind::Expensive };
    let (semaphore, limit) = black_box(f)(black_box(&mut value), kind);
    println!("{} {}", semaphore.available_permits(), limit);
}
