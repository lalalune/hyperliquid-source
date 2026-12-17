use chrono::NaiveDateTime as DT;
use indexmap::IndexMap;
use pending_prune::Address;
use std::collections::BTreeSet;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
type Pending = BTreeSet<(Address, DT)>;
type Rows = IndexMap<Address, Pending>;

#[inline(never)]
pub fn prune(rows: &mut Rows, now: &DT) -> BTreeSet<Address> {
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
fn main() {
    black_box(pending_prune::append as fn(&mut Vec<u64>, u64));
    black_box(pending_prune::add as fn(&mut Vec<Address>, Address));
    black_box(prune as fn(&mut Rows, &DT) -> BTreeSet<Address>);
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    fn addr(a: u8) -> Address {
        Address([a; 20])
    }

    #[test]
    fn inclusive_cutoff_empty_rows_and_duplicates() {
        let now = DT::default();
        let old = now - TimeDelta::nanoseconds(1);
        let next = now + TimeDelta::nanoseconds(1);
        let mut rows = Rows::new();
        rows.insert(addr(4), Pending::new());
        rows.insert(addr(2), Pending::from([(addr(1), now)]));
        rows.insert(
            addr(8),
            Pending::from([(addr(3), next), (addr(3), now), (addr(1), old)]),
        );
        rows.insert(addr(6), Pending::from([(addr(7), next)]));
        let removed = prune(&mut rows, &now);
        assert_eq!(removed.iter().map(|k| k.0[0]).collect::<Vec<_>>(), [1, 3]);
        assert_eq!(rows.keys().map(|k| k.0[0]).collect::<Vec<_>>(), [8, 6]);
        assert!(rows[&addr(8)] == Pending::from([(addr(3), next)]));
        assert!(prune(&mut rows, &now).is_empty());
        assert!(prune(&mut rows, &next) == BTreeSet::from([addr(3), addr(7)]));
        assert!(rows.is_empty());
    }
    #[test]
    fn ordered_tree_and_two_phase_compaction() {
        let now = chrono::NaiveDate::from_ymd_opt(2024, 3, 1)
            .unwrap()
            .and_hms_opt(0, 0, 0)
            .unwrap();
        let later = now + TimeDelta::seconds(1);
        let mut rows = Rows::new();
        for owner in 0..8 {
            let mut keys = Pending::new();
            for agent in 0..=255 {
                let time = if owner % 2 == 0 && agent % 2 == 0 {
                    later
                } else {
                    now - TimeDelta::seconds(1)
                };
                keys.insert((addr(agent), time));
            }
            rows.insert(addr(owner), keys);
        }
        assert_eq!(prune(&mut rows, &now).len(), 256);
        assert_eq!(
            rows.keys().map(|k| k.0[0]).collect::<Vec<_>>(),
            [0, 2, 4, 6]
        );
        for keys in rows.values() {
            assert_eq!(keys.len(), 128);
            assert!(keys.iter().all(|(a, t)| a.0[0] % 2 == 0 && *t == later));
        }
        assert_eq!(prune(&mut rows, &later).len(), 128);
        assert!(rows.is_empty());
    }
}
