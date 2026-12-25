//! Model of the lazily filled mutex. `with` is a stand-in for 0x14c2b50.
use crate::lock_id::LockId;
use parking_lot::Mutex;
use std::sync::OnceLock;

#[repr(C)]
pub struct LazyMutex<T> {
    init: fn() -> T,
    name: &'static str,
    id: OnceLock<LockId>,
    value: Mutex<Option<T>>,
}
pub struct Reentrant;
impl<T> LazyMutex<T> {
    pub const fn new(name: &'static str, init: fn() -> T) -> Self {
        Self { init, name, id: OnceLock::new(), value: Mutex::new(None) }
    }
    /// An error if this thread already holds the lock; the change is then dropped.
    pub(crate) fn with<R>(&self, change: impl FnOnce(&mut T) -> R) -> Result<R, Reentrant> {
        let name = self.name;
        let lock_id = self.id.get_or_init(move || LockId::new(name));
        if lock_id.is_held() {
            eprintln!("lazy mutex: {}", self.name);
            return Err(Reentrant);
        }




















        lock_id.tracked(move || {
            Ok(change(self.value.lock().get_or_insert_with(self.init)))
        }, true)
    }
}
