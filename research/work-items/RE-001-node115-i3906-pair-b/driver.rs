// MIT. Instantiate the integrated Foundation guard without running it.
#![allow(dead_code)]

#[path = "../../../src/node115-base/src/limited_display.rs"]
mod limited_display;
#[path = "../../../src/node115-base/src/lock_id.rs"]
mod lock_id;
#[path = "../../../src/node115-base/src/occurrences.rs"]
mod occurrences;

pub fn force(lock: &lock_id::LockId, allow: bool, worker: fn() -> bool, run: fn()) {
    lock.worker_scope(run, allow, worker)
}
