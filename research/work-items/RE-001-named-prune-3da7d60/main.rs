use chrono::NaiveDateTime as DT;
use indexmap::{IndexMap, IndexSet};
use pending_prune::Address;
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Agent {
    pub name: String,
    pub until: Option<DT>,
    pub address: Address,
}
pub struct Ctx<'a> {
    users: &'a IndexSet<Address>,
    now: &'a DT,
}
#[inline(never)]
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
            let expired = |a: &Agent| a.until.is_some_and(|t| t < *now);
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
fn main() {
    black_box(merge as fn(&mut BTreeSet<Address>, Vec<Address>));
    black_box(pending_prune::append as fn(&mut Vec<u64>, u64));
    black_box(pending_prune::add as fn(&mut Vec<Address>, Address));
    black_box(Tracker::prune as fn(&mut Tracker, &IndexSet<Address>, &DT) -> BTreeSet<Address>);
}
#[inline(never)]
pub fn merge(to: &mut BTreeSet<Address>, removed: Vec<Address>) {
    to.extend(removed);
}
