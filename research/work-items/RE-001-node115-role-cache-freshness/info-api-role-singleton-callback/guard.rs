#![no_main]
use std::cell::UnsafeCell;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU8, Ordering::*};
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
struct Registry {
    state: AtomicU8,
    keys: UnsafeCell<BTreeSet<String>>,
}
unsafe impl Sync for Registry {}
static REG: Registry = Registry {
    state: AtomicU8::new(0),
    keys: UnsafeCell::new(BTreeSet::new()),
};
extern "Rust" {
    #[cold]
    fn acquire(p: &AtomicU8, timeout: Option<std::time::Instant>) -> bool;
    #[cold]
    fn unlock(p: &AtomicU8, fair: bool);
}
struct Held;
impl Drop for Held {
    fn drop(&mut self) {
        if REG.state.compare_exchange(1, 0, Release, Relaxed).is_err() {
            slow()
        }
    }
}
#[inline(never)]
fn remove(set: &mut BTreeSet<String>, key: &String) -> bool {
    set.remove(key)
}
#[repr(C)]
pub struct Guard {
    value: String,
    group: &'static str,
    extra: usize,
}
#[no_mangle]
pub fn release(g: &mut Guard) {
    let key = Printed(join(g.group, g.value.as_str()));

    if !lock().erase(&key.0) {
        panic!("Singleton never created: {}", key);
    }
}
impl Held {
    #[inline(always)]
    fn erase(&mut self, key: &String) -> bool {
        unsafe { remove(&mut *REG.keys.get(), &key) }
    }
}
#[inline(always)]
fn lock() -> Held {
    if REG
        .state
        .compare_exchange_weak(0, 1, Acquire, Relaxed)
        .is_err()
    {
        unsafe {
            acquire(&REG.state, None);
        }
    }

    Held
}
#[cold]
#[inline(always)]
fn slow() {
    unsafe { unlock(&REG.state, false) }
}
#[no_mangle]
pub fn take(set: &mut BTreeSet<String>, key: &str) -> Option<String> {
    set.take(key)
}
#[no_mangle]
pub fn another(set: &mut BTreeSet<String>, key: &String) -> bool {
    remove(set, key)
}
#[inline(always)]
fn join(group: &str, value: &str) -> String {
    format!("{}::{}", Printed(group), Printed(value))
}
#[repr(transparent)]
struct Printed<T>(T);
impl<T: AsRef<str>> std::fmt::Display for Printed<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(self.0.as_ref())
    }
}
