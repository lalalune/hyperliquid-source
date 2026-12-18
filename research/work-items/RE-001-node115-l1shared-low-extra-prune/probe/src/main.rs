use chrono::NaiveDateTime as DT;
use extra_prune::Address;
use indexmap::{IndexMap, IndexSet};
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
pub struct Agent {
    pub name: String,
    pub until: Option<DT>,
    pub address: Address,
}
type Rows = IndexMap<Address, Vec<Agent>>;
pub struct Ctx<'a> {
    users: &'a IndexSet<Address>,
    now: &'a DT,
}
impl Ctx<'_> {
    #[inline]
    fn expire(&self, user: &Address, agents: &mut Vec<Agent>) -> (bool, Option<Vec<Address>>) {
        let Self { users, now } = *self;
        if users.get_index_of(user).is_none() {
            return (false, Some(agents.iter().map(|a| a.address).collect()));
        }
        let mut removed = Vec::new();
        agents.retain(|a| {
            fn expired(a: &Agent, now: DT) -> bool {
                a.until.is_some_and(|until| until < now)
            }
            if expired(a, *now) {
                removed.push(a.address);
                false
            } else {
                true
            }
        });
        (!agents.is_empty(), Some(removed))
    }
}
#[inline(never)]
pub fn prune(rows: &mut Rows, users: &IndexSet<Address>, now: &DT) -> BTreeSet<Address> {
    let ctx = Ctx { users, now };
    let mut gone = BTreeSet::new();
    rows.retain(|u, agents| {
        let (keep, removed) = ctx.expire(u, agents);
        if let Some(keys) = removed {
            gone.extend(keys);
        }
        keep
    });
    gone
}
fn main() {
    black_box(extra_prune::append as fn(&mut Vec<u64>, u64));
    black_box(extra_prune::add as fn(&mut Vec<Address>, Address));
    black_box(prune as fn(&mut Rows, &IndexSet<Address>, &DT) -> BTreeSet<Address>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    fn addr(n: u8) -> Address {
        Address([n; 20])
    }
    fn agent(n: u8, until: Option<DT>) -> Agent {
        Agent {
            name: "named agent with allocated storage".repeat(3),
            until,
            address: addr(n),
        }
    }

    #[test]
    fn owner_absence_expiry_niche_and_stable_compaction() {
        let now = DT::default();
        let dates = [
            None,
            Some(now - TimeDelta::nanoseconds(1)),
            Some(now),
            Some(now + TimeDelta::nanoseconds(1)),
        ];
        for owner_mask in 0..64 {
            let mut rows = Rows::new();
            let mut owners = IndexSet::new();
            let mut expected = BTreeSet::new();
            for i in 0..6 {
                if owner_mask & (1 << i) != 0 {
                    owners.insert(addr(i));
                }
                rows.insert(
                    addr(i),
                    dates
                        .into_iter()
                        .enumerate()
                        .map(|(n, t)| agent((i + n as u8) % 7, t))
                        .collect(),
                );
                for n in 0..4 {
                    if owner_mask & (1 << i) == 0 || n == 1 {
                        expected.insert(addr((i + n) % 7));
                    }
                }
            }
            let removed = prune(&mut rows, &owners, &now);
            assert!(removed == expected);
            assert_eq!(
                rows.keys().map(|a| a.0[0]).collect::<Vec<_>>(),
                (0..6)
                    .filter(|i| owner_mask & (1 << i) != 0)
                    .collect::<Vec<_>>()
            );
            for (key, agents) in &rows {
                assert_eq!(
                    agents.iter().map(|a| a.address.0[0]).collect::<Vec<_>>(),
                    [key.0[0] % 7, (key.0[0] + 2) % 7, (key.0[0] + 3) % 7]
                );
                assert!(agents.iter().all(|a| !a.name.is_empty()));
            }
            assert!(prune(&mut rows, &owners, &now).is_empty());
        }
    }

    #[test]
    fn empty_owners_and_all_expired_names() {
        let now = DT::default();
        let mut rows = Rows::new();
        rows.insert(addr(4), vec![]);
        rows.insert(addr(3), vec![agent(8, Some(now - TimeDelta::days(1)))]);
        rows.insert(addr(2), vec![agent(8, Some(now)), agent(7, None)]);
        rows.insert(addr(1), vec![]);
        let owners = IndexSet::from([addr(4), addr(3), addr(2)]);
        assert!(prune(&mut rows, &owners, &now) == BTreeSet::from([addr(8)]));
        assert_eq!(rows.keys().map(|a| a.0[0]).collect::<Vec<_>>(), [2]);
        assert_eq!(rows[&addr(2)].len(), 2);
    }

    #[test]
    fn signed_date_seconds_and_fraction_boundaries() {
        for now in [
            chrono::NaiveDate::from_ymd_opt(-1, 12, 31)
                .unwrap()
                .and_hms_opt(23, 59, 59)
                .unwrap(),
            chrono::NaiveDate::from_ymd_opt(2024, 3, 1)
                .unwrap()
                .and_hms_nano_opt(0, 0, 1, 1)
                .unwrap(),
        ] {
            let mut rows = Rows::new();
            let times = [
                now - TimeDelta::days(1),
                now - TimeDelta::seconds(1),
                now - TimeDelta::nanoseconds(1),
                now,
                now + TimeDelta::nanoseconds(1),
                now + TimeDelta::seconds(1),
                now + TimeDelta::days(1),
            ];
            rows.insert(
                addr(0),
                times
                    .into_iter()
                    .enumerate()
                    .map(|(n, t)| agent(n as u8, Some(t)))
                    .collect(),
            );
            let gone = prune(&mut rows, &IndexSet::from([addr(0)]), &now);
            assert_eq!(gone.iter().map(|a| a.0[0]).collect::<Vec<_>>(), [0, 1, 2]);
            assert_eq!(
                rows[&addr(0)]
                    .iter()
                    .map(|a| a.address.0[0])
                    .collect::<Vec<_>>(),
                [3, 4, 5, 6]
            );
        }
    }

    #[test]
    fn vector_growth_and_multiple_tree_nodes() {
        let now = DT::default();
        let mut rows = Rows::new();
        rows.insert(
            addr(0),
            (0..=255)
                .map(|i| {
                    agent(
                        i,
                        Some(if i % 2 == 0 {
                            now - TimeDelta::nanoseconds(1)
                        } else {
                            now
                        }),
                    )
                })
                .collect(),
        );
        let gone = prune(&mut rows, &IndexSet::from([addr(0)]), &now);
        assert_eq!(gone.len(), 128);
        assert_eq!(rows[&addr(0)].len(), 128);
        for i in 0..=255 {
            assert_eq!(gone.contains(&addr(i)), i % 2 == 0);
        }
    }
}
