use chrono::NaiveDateTime as DT;
use indexmap::{IndexMap, IndexSet};
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Address([u8; 20]);
impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
pub struct Agent {
    until: Option<DT>,
    address: Address,
}
pub struct Ctx<'a> {
    users: &'a IndexSet<Address>,
    now: &'a DT,
}
impl Ctx<'_> {
    fn remove(&self, user: &Address, agent: &Agent) -> Option<Address> {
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
pub fn prune(
    rows: &mut IndexMap<Address, Agent>,
    users: &IndexSet<Address>,
    now: &DT,
) -> BTreeSet<Address> {
    let ctx = Ctx { users, now };
    let filter = |u: &Address, a: &Agent| ctx.remove(u, a);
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
fn main() {
    black_box(
        prune as fn(&mut IndexMap<Address, Agent>, &IndexSet<Address>, &DT) -> BTreeSet<Address>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;

    fn addr(i: u8) -> Address {
        Address([i; 20])
    }

    #[test]
    fn stable_rows_across_expiry_and_missing_owners() {
        let now = DT::default();
        let earlier = now - TimeDelta::nanoseconds(1);
        let later = now + TimeDelta::nanoseconds(1);
        for mask in 0..64 {
            let mut rows = IndexMap::new();
            let mut users = IndexSet::new();
            for (i, until) in [
                None,
                Some(earlier),
                Some(now),
                Some(later),
                Some(earlier),
                None,
            ]
            .into_iter()
            .enumerate()
            {
                if mask & (1 << i) != 0 {
                    users.insert(addr(i as u8));
                }
                rows.insert(
                    addr(i as u8),
                    Agent {
                        until,
                        address: addr([7, 8, 2, 3, 8, 1][i]),
                    },
                );
            }
            let removed = prune(&mut rows, &users, &now);
            let survives = |i: &u8| mask & (1 << i) != 0 && !matches!(*i, 1 | 4);
            let expected: BTreeSet<_> = (0..6)
                .filter(|i| !survives(i))
                .map(|i| [7, 8, 2, 3, 8, 1][i as usize])
                .collect();
            assert_eq!(
                removed.iter().map(|a| a.0[0]).collect::<Vec<_>>(),
                expected.into_iter().collect::<Vec<_>>()
            );
            assert_eq!(
                rows.keys().map(|k| k.0[0]).collect::<Vec<_>>(),
                (0..6).filter(survives).collect::<Vec<_>>()
            );
            assert!(prune(&mut rows, &users, &now).is_empty());
        }
    }
    #[test]
    fn multiple_tree_nodes_and_signed_dates() {
        let now = chrono::NaiveDate::from_ymd_opt(-1, 12, 31)
            .unwrap()
            .and_hms_opt(23, 59, 59)
            .unwrap();
        let mut rows = IndexMap::new();
        let mut users = IndexSet::new();
        for i in 0..=255 {
            users.insert(addr(i));
            let until = if i % 2 == 0 {
                now - TimeDelta::seconds(1)
            } else {
                now + TimeDelta::seconds(1)
            };
            rows.insert(
                addr(i),
                Agent {
                    until: Some(until),
                    address: addr(255 - i),
                },
            );
        }
        let removed = prune(&mut rows, &users, &now);
        assert_eq!(removed.len(), 128);
        for i in 0..=255 {
            assert_eq!(removed.contains(&addr(i)), i % 2 == 1);
            assert_eq!(rows.contains_key(&addr(i)), i % 2 == 1);
        }
    }
}
