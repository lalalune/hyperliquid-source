// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]

use node115_ob_vdbt_dep_w6::{Val128, bt_dep_128};
use std::collections::{BTreeMap, VecDeque};
use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static ALLOC: Jemalloc = Jemalloc;

/// Orderbook small-map promotion from `VecDeque<(u64, Val128)>` to `BTreeMap<u64, Val128>`.
#[inline(never)]
pub fn ob_bt_from_vd(vd: VecDeque<(u64, Val128)>) -> BTreeMap<u64, Val128> {
    BTreeMap::from_iter(vd)
}

pub fn retain_all() {
    black_box(bt_dep_128 as fn(Vec<(u64, Val128)>) -> BTreeMap<u64, Val128>);
    black_box(ob_bt_from_vd as fn(VecDeque<(u64, Val128)>) -> BTreeMap<u64, Val128>);
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_ob_vdbt_dep_w6::E2;

    fn mk_val(tag: u64, label: &str) -> Val128 {
        Val128 {
            e: if tag % 2 == 0 { E2::A } else { E2::B },
            v: vec![label.to_string()],
            m: BTreeMap::new(),
            s: format!("ord-{tag}"),
            rest: [tag; 6],
        }
    }

    #[test]
    fn empty_and_small_vecdeque_promotion() {
        assert!(ob_bt_from_vd(VecDeque::new()).is_empty());
        let mut vd = VecDeque::new();
        vd.push_back((30, mk_val(1, "first")));
        vd.push_back((10, mk_val(2, "second")));
        vd.push_back((30, mk_val(3, "override")));
        let m = ob_bt_from_vd(vd);
        assert_eq!(m.len(), 2);
        assert_eq!(m[&10].rest[0], 2);
        assert_eq!(m[&30].rest[0], 3);
    }

    #[test]
    fn large_vecdeque_promotion_exercises_driftsort() {
        let mut vd = VecDeque::new();
        for i in (0u64..64).rev() {
            vd.push_back((i * 7 % 64, mk_val(i, "bulk")));
        }
        let m = ob_bt_from_vd(vd);
        assert_eq!(m.len(), 64);
        assert_eq!(m.keys().copied().collect::<Vec<_>>(), (0u64..64).collect::<Vec<_>>());
    }
}
