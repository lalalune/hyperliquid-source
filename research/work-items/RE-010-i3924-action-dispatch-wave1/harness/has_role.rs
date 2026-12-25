#![forbid(unsafe_code)]
#![allow(dead_code)]

use ext_abi::{Addr, RoleKey};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hint::black_box;

#[cfg(not(test))]
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub mod other_cgu {
    use super::*;

    #[inline(never)]
    pub fn find_role(d: &VecDeque<(RoleKey, BTreeSet<Addr>)>, k: &RoleKey) -> Result<usize, usize> {
        if black_box(false) {
            panic!("oob");
        }
        d.binary_search_by(|(x, _)| x.cmp(k))
    }
}

pub mod l1_map {
    use super::*;

    impl L1Map<RoleKey, BTreeSet<Addr>> {
        pub fn get_role_val(&self, key: RoleKey) -> Option<&BTreeSet<Addr>> {
            match self {
                Self::Small(rows) => other_cgu::find_role(rows, &key)
                    .ok()
                    .and_then(|i| rows.get(i).map(|r| &r.1)),
                Self::Large(tree) => tree.get(&key),
            }
        }
    }
}

pub mod handler {
    use super::*;

    #[inline(never)]
    pub(crate) fn has_role(
        map: &L1Map<RoleKey, BTreeSet<Addr>>,
        addr: &Addr,
        key: RoleKey,
    ) -> bool {
        map.get_role_val(key).is_some_and(|s| s.contains(addr))
    }

    #[inline(never)]
    pub fn call_has_role(
        map: &L1Map<RoleKey, BTreeSet<Addr>>,
        addr: &Addr,
        key: RoleKey,
    ) -> bool {
        black_box(has_role(map, addr, key))
    }
}

#[cfg(not(test))]
fn main() {
    black_box(handler::call_has_role as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn has_role_small_and_large_semantics() {
        let a1 = Addr([1; 20]);
        let a2 = Addr([2; 20]);
        let mut s = BTreeSet::new();
        s.insert(a1);

        let mut vd = VecDeque::new();
        vd.push_back((RoleKey::B, s.clone()));
        let small = L1Map::Small(vd);
        assert!(handler::has_role(&small, &a1, RoleKey::B));
        assert!(!handler::has_role(&small, &a2, RoleKey::B));
        assert!(!handler::has_role(&small, &a1, RoleKey::A));

        let mut bt = BTreeMap::new();
        bt.insert(RoleKey::C, s);
        let large = L1Map::Large(bt);
        assert!(handler::has_role(&large, &a1, RoleKey::C));
        assert!(!handler::has_role(&large, &a2, RoleKey::C));
        assert!(!handler::has_role(&large, &a1, RoleKey::D));
    }
}
