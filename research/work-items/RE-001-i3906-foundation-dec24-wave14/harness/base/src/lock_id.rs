//! Stand-ins for the lock identity and its tracking scope (0x154c4e0).
use crate::{limited::LimitedDisplay, occurrences::*};
use std::{cell::RefCell, panic::Location, thread::LocalKey, time::Instant};
pub struct LockId {
    data: [u64; 4],
    tracked: bool,
}
pub struct Held(u64);
thread_local! { static HELD: RefCell<Vec<[u64; 7]>> = const { RefCell::new(Vec::new()) }; }
impl Drop for Held {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(self.0); }
}
#[inline(never)]
fn held() -> Vec<[u64; 7]> { std::hint::black_box(Vec::new()) }
#[inline(never)]
fn acquire(id: &LockId, site: &Site) -> Held { std::hint::black_box((id.data[0], site.line)); Held(1) }
#[inline(never)]
fn probe(key: &'static LocalKey<RefCell<Vec<[u64; 7]>>>, id: &LockId) -> bool {
    key.with(|h| h.borrow().iter().any(|row| row[..4] == id.data))
}
impl LockId {
    #[inline(never)]
    pub fn new(name: &str) -> LockId { LockId { data: [name.len() as u64; 4], tracked: true } }
    #[inline]
    pub fn is_held(&self) -> bool {
        self.tracked && probe(&HELD, self)
    }
    #[track_caller]
    #[inline(never)]
    pub fn tracked<R>(&self, f: impl FnOnce() -> R, quiet: bool) -> R {
        if !self.tracked {
            return f();
        }
        let site = Site::from(Location::caller());
        let _held = acquire(self, &site);
        if !quiet && std::hint::black_box(true) {
            let all = held();
            if let Some(n) = occurrence(site, Instant::now()) {
                eprintln!("[error] {} n_occurrences={}", LimitedDisplay(all.len()), n);
            }
        }
        f()
    }
}
