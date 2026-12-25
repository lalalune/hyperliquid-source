//! Stand-ins for the lock identity and its tracking scope (0x154c4e0).
use crate::{limited::LimitedDisplay, occurrences::*};
use std::time::Instant;
pub struct LockId {
    data: [u64; 4],
    tracked: bool,
}
pub struct Held(u64);
impl Drop for Held {
    #[inline(never)]
    fn drop(&mut self) { std::hint::black_box(self.0); }
}
#[inline(never)]
fn held() -> Vec<[u64; 7]> { std::hint::black_box(Vec::new()) }
#[inline(never)]
fn acquire(id: &LockId, site: &Site) -> Held { std::hint::black_box((id.data[0], site.line)); Held(1) }
impl LockId {
    #[inline(never)]
    pub fn new(name: &str) -> LockId { LockId { data: [name.len() as u64; 4], tracked: true } }
    #[inline(never)]
    pub fn is_held(&self) -> bool { std::hint::black_box(self.data[0]) == 1 }
    pub fn tracked<R>(&self, quiet: bool, site: Site, f: impl FnOnce() -> R) -> R {
        if !self.tracked {
            return f();
        }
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
