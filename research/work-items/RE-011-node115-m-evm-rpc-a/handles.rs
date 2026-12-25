// MIT. Force a shared Arc slow path in a separate compilation unit.
use std::sync::Arc;
pub struct Semaphore(pub [u64; 5]);
pub fn release(handle: Arc<Semaphore>) {
    drop(handle)
}
