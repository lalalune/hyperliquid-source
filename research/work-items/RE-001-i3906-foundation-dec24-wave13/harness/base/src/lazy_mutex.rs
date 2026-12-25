//! Model of the lazily filled mutex. `with` is a stand-in for 0x14c2b50.
use crate::{lock_id::LockId, occurrences::Site};
use parking_lot::Mutex;
use std::sync::OnceLock;

/// This thread already holds the lock.
pub struct Refused;

#[repr(C)]
pub struct LazyMutex<T> {
    init: fn() -> T,
    name: &'static str,
    id: OnceLock<LockId>,
    value: Mutex<Option<T>>,
}
impl<T> LazyMutex<T> {
    pub const fn new(name: &'static str, init: fn() -> T) -> Self {
        Self { init, name, id: OnceLock::new(), value: Mutex::new(None) }
    }
    /// True if this thread already holds the lock; the change is then dropped.
    pub(crate) fn with<R>(&self, change: impl FnOnce(&mut T) -> R) -> Result<R, Refused> {
        let name = self.name;
        let id = self.id.get_or_init(move || LockId::new(name));
        if id.is_held() {
            eprintln!("lazy mutex: {}", self.name);
            return Err(Refused);
        }
        id.tracked(true, Site { fln: file!(), line: 46 }, move || apply(change, self))
    }
}

#[inline]
fn apply<T, R>(change: impl FnOnce(&mut T) -> R, lock: &LazyMutex<T>) -> Result<R, Refused> {
    let mut value = lock.value.lock();
    Ok(change(value.get_or_insert_with(lock.init)))
}
