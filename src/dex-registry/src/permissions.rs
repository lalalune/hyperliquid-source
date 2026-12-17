use crate::Address;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Owned storage alternatives selected at #115 0x469e170.
/// Ring entries must be sorted by selector, with at most one row per key.
pub enum PermissionTable<K> {
    Ring(VecDeque<(K, BTreeSet<Address>)>),
    Tree(BTreeMap<K, BTreeSet<Address>>),
}

impl<K: Ord> PermissionTable<K> {
    #[inline(always)]
    pub fn users(&self, key: &K) -> Option<&BTreeSet<Address>> {
        match self {
            Self::Ring(rows) => {
                let Ok(index) = rows.binary_search_by(|(k, _)| k.cmp(key)) else {
                    return None;
                };
                let Some(row) = rows.get(index) else {
                    std::hint::cold_path();
                    return None;
                };
                Some(&row.1)
            }
            Self::Tree(map) => map.get(key),
        }
    }

    /// Check only explicit membership. The deployer bypass is in the caller.
    #[inline(always)]
    pub fn contains(&self, user: &Address, key: K) -> bool {
        match self.users(&key) {
            Some(set) => set.contains(user),
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sub_deployers::{Hip3DeployAction as Action, SubDeployers};

    #[test]
    fn split_ring_and_tree_match_explicit_grants() {
        let mut grants = SubDeployers::default();
        for action in Action::ALL {
            if action != Action::SetOracle {
                for suffix in 0..64 {
                    let mut user = [action as u8; 20];
                    user[19] = suffix;
                    grants.grant(action, user);
                }
            }
        }
        let mut ring = VecDeque::with_capacity(grants.permissions.len());
        for _ in 0..11 {
            ring.push_back((Action::DisableDex, BTreeSet::new()));
            ring.pop_front();
        }
        ring.extend(grants.permissions.iter().map(|(&k, v)| (k, v.clone())));
        assert!(!ring.as_slices().1.is_empty());
        let deployer = [255; 20];
        for table in [
            PermissionTable::Ring(ring),
            PermissionTable::Tree(grants.permissions.clone()),
        ] {
            for action in Action::ALL {
                for suffix in [0, 31, 63, 64] {
                    let mut user = [action as u8; 20];
                    user[19] = suffix;
                    assert_eq!(
                        table.contains(&user, action),
                        action != Action::SetOracle && suffix < 64
                    );
                }
                assert!(!table.contains(&deployer, action));
                assert!(grants.is_authorized(&deployer, action, &deployer));
            }
        }
    }

    #[test]
    fn empty_table_and_empty_set_deny() {
        let key = Action::Hip3StarCancel;
        for table in [
            PermissionTable::Ring(VecDeque::new()),
            PermissionTable::Tree(BTreeMap::new()),
            PermissionTable::Ring(VecDeque::from([(key, BTreeSet::new())])),
            PermissionTable::Tree(BTreeMap::from([(key, BTreeSet::new())])),
        ] {
            assert!(!table.contains(&[0; 20], key));
        }
    }
}
