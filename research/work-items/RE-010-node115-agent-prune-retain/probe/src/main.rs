//! Probe for the node #115 agent prune closure 0x3da7d60 (names are inferred).
use chrono::NaiveDateTime as DT;
use indexmap::{IndexMap, IndexSet};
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

pub use found::{Address, Agent};

pub struct Ctx<'a> { users: &'a IndexSet<Address>, now: &'a DT }
impl Ctx<'_> {
    #[inline]
    fn active(&self, user: &Address) -> bool { index_of(self.users, user).is_some() }
    #[inline]
    fn expired(&self, a: &Agent) -> bool { a.until.is_some_and(|t| t < *self.now) }
}

/// Out-of-line IndexSet<Address>::get_index_of (node #115 0x4716520 role).
#[inline(never)]
fn index_of(set: &IndexSet<Address>, a: &Address) -> Option<usize> {
    set.get_index_of(a)
}

pub struct Tracker {
    agents: IndexMap<Address, Vec<Agent>>,
}
impl Tracker {
    #[inline(never)]
    pub fn prune(&mut self, users: &IndexSet<Address>, now: &DT) -> BTreeSet<Address> {
        let ctx = Ctx { users, now };
        let mut gone = BTreeSet::new();
        self.agents.retain(|user, agents| {
            let active = ctx.active(user);
            let removed: Vec<Address> = if active {
                let mut r = Vec::new();
                agents.retain(|a| if ctx.expired(a) { r.push(a.address); false } else { true });
                r
            } else {
                agents.iter().map(|a| a.address).collect()
            };
            gone.extend(removed);
            active && !agents.is_empty()
        });
        gone
    }
}

fn main() {
    found::push_address(&mut Vec::new(), Address([0; 20]));
    let prune: fn(&mut Tracker, &IndexSet<Address>, &DT) -> BTreeSet<Address> = black_box(Tracker::prune);
    let mut t = Tracker { agents: IndexMap::new() };
    let u1 = Address([1; 20]);
    let u2 = Address([2; 20]);
    let now = DT::default();
    let old = now - chrono::TimeDelta::seconds(5);
    let ag = |n: u8, until| Agent { name: format!("a{n}"), until, address: Address([n; 20]) };
    t.agents.insert(u1, vec![ag(3, Some(old)), ag(4, None), ag(5, Some(now))]);
    t.agents.insert(u2, vec![ag(6, None)]);
    let mut users = IndexSet::new();
    users.insert(u1);
    let gone = prune(black_box(&mut t), &users, &now);
    assert_eq!(gone.into_iter().collect::<Vec<_>>(), vec![Address([3; 20]), Address([6; 20])]);
    assert_eq!(t.agents.len(), 1);
    assert_eq!(t.agents[&u1].iter().map(|a| a.address.0[0]).collect::<Vec<_>>(), vec![4, 5]);
    println!("ok");
}
