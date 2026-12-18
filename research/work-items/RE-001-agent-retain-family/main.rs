use chrono::NaiveDateTime as DT;
use indexmap::{IndexMap, IndexSet};
use pending_prune::{Address, Key};
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use pending_prune::{Agent, Primary};
pub struct Ctx<'a> {
    users: &'a IndexSet<Address>,
    now: &'a DT,
}
#[inline(always)]
fn index_of(set: &IndexSet<Address>, a: &Address) -> Option<usize> {
    set.get_index_of(a)
}
pub struct Tracker {
    agents: IndexMap<Address, Vec<Agent>>,
}
impl Ctx<'_> {
    #[inline(always)]
    fn prune_row(&self, user: &Address, agents: &mut Vec<Agent>) -> (bool, Option<Vec<Address>>) {
        let Self { users, now } = *self;
        if index_of(users, user).is_some() {
            let expired = |a: &Agent| {
                let other = *now;
                a.until.is_some_and(|t| t < other)
            };
            let mut removed = Vec::new();
            agents.retain(|a| {
                if expired(a) {
                    removed.push(a.address);
                    false
                } else {
                    true
                }
            });
            (!agents.is_empty(), Some(removed))
        } else {
            (false, Some(agents.iter().map(|a| a.address).collect()))
        }
    }
}
impl Tracker {
    #[inline(never)]
    pub fn prune(&mut self, users: &IndexSet<Address>, now: &DT) -> BTreeSet<Address> {
        let ctx = Ctx { users, now };
        let mut gone = BTreeSet::new();
        self.agents.retain(|user, agents| {
            let (keep, removed) = ctx.prune_row(user, agents);
            if let Some(addresses) = removed {
                gone.extend(addresses);
            }
            keep
        });
        gone
    }
}

#[inline(never)]
pub fn lookup<const N: usize>(users: &IndexSet<Key<N>>, key: &Key<N>) -> Option<usize> {
    users.get_index_of(key)
}
fn main() {
    black_box(pending_prune::retain_large_sets as fn(&mut Deadlines, usize));
    black_box(prune as fn(&mut Deadlines, &DT) -> BTreeSet<Address>);
    black_box(sweep as fn(&mut Rows, u64));
    black_box(pending_prune::filter_nonce);
    black_box(
        prune_main
            as fn(&mut IndexMap<Address, Primary>, &IndexSet<Address>, &DT) -> BTreeSet<Address>,
    );
    black_box(
        collect_links as fn(&mut IndexMap<Address, Address>, &Gone) -> BTreeSet<(Address, Address)>,
    );
    black_box(pending_prune::filter_named);
    black_box(pending_prune::filter_main);
    black_box(pending_prune::filter_links);
    black_box(lookup::<16> as fn(&IndexSet<Key<16>>, &Key<16>) -> Option<usize>);
    black_box(lookup::<32> as fn(&IndexSet<Key<32>>, &Key<32>) -> Option<usize>);

    black_box(merge as fn(&mut BTreeSet<Address>, Vec<Address>));
    black_box(pending_prune::append as fn(&mut Vec<u64>, u64));
    black_box(pending_prune::add as fn(&mut Vec<Address>, Address));
    black_box(Tracker::prune as fn(&mut Tracker, &IndexSet<Address>, &DT) -> BTreeSet<Address>);
}
#[inline(never)]
pub fn merge(to: &mut BTreeSet<Address>, removed: Vec<Address>) {
    to.extend(removed);
}
pub struct Owners<'a> {
    users: &'a IndexSet<Address>,
    now: &'a DT,
}
impl Owners<'_> {
    fn remove(&self, user: &Address, agent: &Primary) -> Option<Address> {
        let Self { users, now } = *self;
        let remove = if users.get_index_of(user).is_none() {
            true
        } else {
            agent.until? < *now
        };
        remove.then_some(agent.address)
    }
}
#[inline(never)]
pub fn prune_main(
    rows: &mut IndexMap<Address, Primary>,
    users: &IndexSet<Address>,
    now: &DT,
) -> BTreeSet<Address> {
    let ctx = Owners { users, now };
    let filter = |u: &Address, a: &Primary| ctx.remove(u, a);
    let mut gone = BTreeSet::new();
    rows.retain(|user, agent| {
        if let Some(a) = filter(user, agent) {
            gone.insert(a);
            false
        } else {
            true
        }
    });
    gone
}

pub struct Gone<'a> {
    users: &'a IndexSet<Address>,
    main: &'a BTreeSet<Address>,
    agents: &'a BTreeSet<Address>,
}

impl Gone<'_> {
    #[inline]
    fn hit(self: &&Self, agent: &Address, user: &Address) -> bool {
        index_of(self.users, user).is_none()
            || self.main.contains(agent)
            || self.agents.contains(agent)
    }
}
#[inline(never)]
pub fn collect_links(
    rows: &mut IndexMap<Address, Address>,
    gone: &Gone,
) -> BTreeSet<(Address, Address)> {
    let mut out = BTreeSet::new();
    rows.retain(|agent, user| {
        if let Some(p) = gone.hit(agent, user).then_some((*agent, *user)) {
            out.insert(p);
        }
        true
    });
    out
}
use std::collections::VecDeque;
type Rows = indexmap::IndexMap<[u8; 20], VecDeque<u64>>;
#[inline(never)]
pub fn sweep(rows: &mut Rows, floor: u64) {
    rows.retain(|_, q| {
        trim(q, floor);
        !q.is_empty()
    });
}

fn trim(q: &mut VecDeque<u64>, floor: u64) {
    while q.front().map_or(false, |n| *n < floor) {
        q.pop_front();
    }
}

type Pending = BTreeSet<(Address, DT)>;
type Deadlines = IndexMap<Address, Pending>;

#[inline(never)]
pub fn prune(rows: &mut Deadlines, now: &DT) -> BTreeSet<Address> {
    let expire_row = |set: &mut Pending| expire(set, now);
    let mut gone = BTreeSet::new();
    rows.retain(|_, set| {
        let (keep, removed) = expire_row(set);
        if let Some(keys) = removed {
            gone.extend(keys);
        }
        keep
    });
    gone
}
#[inline]
fn expire(set: &mut Pending, now: &DT) -> (bool, Option<Vec<Address>>) {
    let mut removed = Vec::new();
    set.retain(|&(address, until)| {
        if until > *now {
            true
        } else {
            removed.push(address);
            false
        }
    });
    let keep = !set.is_empty();
    (keep, Some(removed))
}
