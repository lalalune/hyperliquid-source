//! MIT: independent pending-removal operation; comparison scope is the pending remove_kv_tracking call route.
use chrono::NaiveDateTime as DT;
use indexmap::IndexMap;
use std::alloc::{GlobalAlloc, Layout};
use std::collections::BTreeSet;
use std::hint::black_box;

struct Jemalloc;
#[inline(always)]
fn flags(l: Layout) -> i32 {
    if l.align() <= 16 && l.align() <= l.size() { 0 } else { l.align().trailing_zeros() as i32 }
}
unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = flags(l);
        if f == 0 { found::je_malloc(l.size()) } else { found::je_mallocx(l.size(), f) }
    }
    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        found::je_sdallocx(p, l.size(), flags(l))
    }
}
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

pub use found::Address;

pub struct Tracker { pending: IndexMap<Address, BTreeSet<(Address, DT)>> }
impl Tracker {
 #[inline(never)]
 pub fn clean(&mut self, now: &DT) -> BTreeSet<Address> {
  let ctx = &now;
  let mut gone = BTreeSet::new();
  self.pending.retain(|_, set| {
   let mut removed=Vec::new();
   set.retain(|(address, until)| {
    if *until <= **ctx { removed.push(*address); false } else { true }
   });
   gone.extend(removed);
   !set.is_empty()
  });
  gone
 }
}
fn main() { let mut t=Tracker{pending:IndexMap::new()}; let clean: fn(&mut Tracker, &DT)->BTreeSet<Address> = black_box(Tracker::clean); found::push_address(&mut Vec::new(), Address([0;20])); black_box(clean(black_box(&mut t),black_box(&DT::default()))); }

#[cfg(test)]
#[path = "../../tests.rs"]
mod tests;
