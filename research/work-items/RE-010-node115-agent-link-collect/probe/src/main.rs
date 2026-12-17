//! Probe for the node 115 agent passes: links 0x3d973d0 (this packet), agents/nonces retain (names are inferred).
use chrono::NaiveDateTime as DT;
use indexmap::{IndexMap, IndexSet};
use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeSet, VecDeque};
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
    nonces: IndexMap<Address, VecDeque<u64>>,
    agent_to_user: IndexMap<Address, Address>,
}

pub struct Gone<'a> { users: &'a IndexSet<Address>, main: &'a BTreeSet<Address>, agents: &'a BTreeSet<Address> }
impl Gone<'_> {
    #[inline]
    fn hit(self: &&Self, agent: &Address, user: &Address) -> bool {
        index_of(self.users, user).is_none() || self.main.contains(agent) || self.agents.contains(agent)
    }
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

    #[inline(never)]
    pub fn collect_links(&mut self, gone: &Gone) -> BTreeSet<(Address, Address)> {
        let mut out = BTreeSet::new();
        self.agent_to_user.retain(|agent, user| {
            if let Some(p) = gone.hit(agent, user).then_some((*agent, *user)) {
                out.insert(p);
            }
            true
        });
        out
    }

    #[inline(never)]
    pub fn prune_nonces(&mut self, floor: u64) {
        self.nonces.retain(|_, q| {
            while q.front().map_or(false, |n| *n < floor) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }
}

fn main() {
    found::push_address(&mut Vec::new(), Address([0; 20]));
    let prune: fn(&mut Tracker, &IndexSet<Address>, &DT) -> BTreeSet<Address> = black_box(Tracker::prune);
    let mut t = Tracker { agents: IndexMap::new(), nonces: IndexMap::new(), agent_to_user: IndexMap::new() };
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
    let prune_nonces: fn(&mut Tracker, u64) = black_box(Tracker::prune_nonces);
    t.nonces.insert(u1, VecDeque::from(vec![1, 2, 7, 3]));
    t.nonces.insert(u2, VecDeque::from(vec![1, 2]));
    prune_nonces(&mut t, 3);
    assert_eq!(t.nonces.len(), 1);
    assert_eq!(t.nonces[&u1].iter().copied().collect::<Vec<_>>(), vec![7, 3]);
    let links: fn(&mut Tracker, &Gone) -> BTreeSet<(Address, Address)> = black_box(Tracker::collect_links);
    let a = |n: u8| Address([n; 20]);
    t.agent_to_user.insert(a(10), u1);
    t.agent_to_user.insert(a(11), u2);
    t.agent_to_user.insert(a(12), u1);
    t.agent_to_user.insert(a(13), u1);
    let (m, g) = (BTreeSet::from([a(12)]), BTreeSet::from([a(13)]));
    let out = links(&mut t, &Gone { users: &users, main: &m, agents: &g });
    assert_eq!(out.into_iter().collect::<Vec<_>>(), vec![(a(11), u2), (a(12), u1), (a(13), u1)]);
    assert_eq!(t.agent_to_user.len(), 4);
    println!("ok");
}
