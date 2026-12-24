//! The runner constructor in its own module (its codegen unit is named after this module).
use crate::slow::{Budget, Engine, Lock, Runner, limits};
use boundary::{Secs, build_worker_pool};

impl Runner {
    #[inline(never)]
    pub fn new(engine: Engine, name: &str) -> Self {
        let pool = build_worker_pool(3, 16, "SlowAbciThreadPool::new");
        let engine = engine;
        let primary = Some(limits(0.05));
        let secondary = Some(limits(Secs(0.35)));
        Runner { lock: Lock::with_thresholds(engine, name, primary, secondary), pool, budget: Budget::new() }
    }
}


