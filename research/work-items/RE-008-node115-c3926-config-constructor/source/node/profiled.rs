//! A read/write lock that reports who waits for it.
use base::*;
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub struct RwLock<T: ?Sized> { raw: AtomicU64, data: UnsafeCell<T> }
impl<T> RwLock<T> {
    pub const fn new(value: T) -> Self { Self { raw: AtomicU64::new(0), data: UnsafeCell::new(value) } }
}
#[derive(Clone, Copy)]
pub struct Stamp { a: [u64; 31], at: Duration }
pub struct ProfiledRwLock<T> {
    lock: RwLock<T>, name: String, timing: bool, held: Option<u64>, id: LockId, read: Observers, write: Observers, last: Option<Stamp>,
}
impl<T> ProfiledRwLock<T> {
    #[inline]
    #[track_caller]
    pub fn new(value: T, name: &str) -> Self { Self::with(value, name, (None, None)) }
    #[inline]
    #[track_caller]
    pub fn with(value: T, name: &str, (primary, secondary): (Option<Primary>, Option<Secondary>)) -> Self {
        Self {
            lock: RwLock::new(value),
            name: name.to_string(),
            timing: TIMING.load(Ordering::Relaxed),
            held: None,
            id: LockId::new(name.to_string()),
            read: observers(name, true, primary.clone(), secondary.clone()),
            write: observers(name, false, primary, secondary),
            last: None,
        }
    }
}
