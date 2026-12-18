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
#[repr(C)]
pub struct Tracker {
    primary: IndexMap<Address, Primary>,
    agents: IndexMap<Address, Vec<Agent>>,
    links: IndexMap<Address, Address>,
    nonces: Rows,
    pending: Deadlines,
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
    #[inline(always)]
    pub fn prune(
        rows: &mut IndexMap<Address, Vec<Agent>>,
        users: &IndexSet<Address>,
        now: &DT,
    ) -> BTreeSet<Address> {
        let ctx = Ctx { users, now };
        let mut gone = BTreeSet::new();
        rows.retain(|user, agents| {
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
    black_box(expiry::sweep as *const ());
    black_box(expiry::drop_nonce as *const ());
    black_box(expiry::usage as *const ());
    black_box(expiry::touch as *const ());

    black_box(combine as *const ());
    black_box(update as *const ());
    black_box(clean as *const ());
    black_box(bound::<Address> as *const ());
    black_box(bound::<(Address, Address)> as *const ());
    black_box(pending_prune::prepare as *const ());
    black_box(pending_prune::stage as *const ());
    black_box(lookup_main as *const ());
    black_box(lookup_named as *const ());
    black_box(lookup_owner as *const ());
    black_box(queue as *const ());
    black_box(get as *const ());
    black_box(pending_prune::retain_large_sets as fn(&mut Deadlines, usize));
    black_box(prune as fn(&mut Deadlines, &DT) -> BTreeSet<Address>);
    black_box(pending_prune::filter_named);
    black_box(pending_prune::filter_main);
    black_box(pending_prune::filter_links);
    black_box(lookup::<16> as fn(&IndexSet<Key<16>>, &Key<16>) -> Option<usize>);
    black_box(lookup::<32> as fn(&IndexSet<Key<32>>, &Key<32>) -> Option<usize>);

    black_box(merge as fn(&mut BTreeSet<Address>, Vec<Address>));
    black_box(pending_prune::append as fn(&mut Vec<u64>, u64));
    black_box(pending_prune::add as fn(&mut Vec<Address>, Address));
    black_box(maintain as fn(&mut Tracker, &IndexSet<Address>, u64, &DT));
    black_box(pending_prune::filter_nonce);
    black_box(pending_prune::deadline as fn(&DT, f64) -> DT);
}
#[inline(always)]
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
#[inline(always)]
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
#[inline(always)]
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
type Rows = indexmap::IndexMap<Address, VecDeque<u64>>;
type Pending = BTreeSet<(Address, DT)>;
type Deadlines = IndexMap<Address, Pending>;

#[inline(always)]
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

mod maintenance {
    use super::*;
    #[inline(never)]
    pub fn maintain(t: &mut Tracker, users: &IndexSet<Address>, floor: u64, now: &DT) {
        let main = prune_main(&mut t.primary, users, now);
        let agents = Tracker::prune(&mut t.agents, users, now);
        let links = collect_links(
            &mut t.links,
            &Gone {
                users,
                main: &main,
                agents: &agents,
            },
        );
        for pair in links.into_iter().filter(|_| true) {
            pending_prune::schedule(&mut t.pending, pair, now);
        }
        t.nonces.retain(|_, q| {
            trim(q, floor);
            !q.is_empty()
        });
    }
}
use maintenance::maintain;
#[inline(never)]
fn get(t: &Tracker, user: &Address) -> bool {
    t.pending.contains_key(user)
}

#[inline(never)]
fn queue(v: &mut Pending, user: Address, now: DT) {
    v.insert((user, now));
}

#[inline(never)]
fn lookup_owner(t: &Tracker, a: &Address) -> bool {
    t.links.contains_key(a)
}

#[inline(never)]
fn lookup_named(t: &Tracker, a: &Address) -> bool {
    t.agents.contains_key(a)
}

#[inline(never)]
fn lookup_main(t: &Tracker, a: &Address) -> bool {
    t.primary.contains_key(a)
}

#[inline(never)]
fn bound<T: Ord + Copy>(s: &BTreeSet<T>, k: &T) {
    black_box(s.range(k..).last());
}

#[inline(never)]
pub fn clean(v: BTreeSet<Address>) {
    drop(v.into_iter());
}

#[inline(never)]
pub fn update(to: &mut BTreeSet<Address>, from: &mut BTreeSet<Address>) {
    to.append(from);
}

#[inline(never)]
pub fn combine(to: &mut BTreeSet<Address>, mut keys: Vec<Address>, _n: usize) {
    to.extend(keys.drain(..));
}

use pending_prune::trim;

type Protected = IndexMap<Address, [u64; 8]>;

mod expiry {
    use super::*;

    fn protected(m: &Protected, user: Address) -> bool {
        m.contains_key(&user)
    }

    fn clear(t: &mut Tracker, user: Address, m: &Protected) {
        if !protected(m, user) {
            t.nonces.swap_remove(&user);
        }
    }

    #[inline(never)]
    pub fn sweep(t: &mut Tracker, now: &DT, m: &Protected) {
        let expired = prune(&mut t.pending, now);
        for agent in expired {
            t.links.swap_remove(&agent);
            clear(t, agent, m);
        }
    }

    #[inline(never)]
    pub fn drop_nonce(t: &mut Tracker, user: &Address) -> Option<VecDeque<u64>> {
        t.nonces.swap_remove(user)
    }

    #[inline(never)]
    pub fn touch(m: &mut Protected, user: Address, data: [u64; 8]) {
        m.insert(user, data);
    }
    #[inline(never)]
    pub fn usage<'a>(m: &'a Protected, user: &Address) -> Option<&'a [u64; 8]> {
        m.get(user)
    }
}
