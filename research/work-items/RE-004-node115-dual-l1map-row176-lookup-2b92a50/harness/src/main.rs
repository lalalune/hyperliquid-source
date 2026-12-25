//! Clean-room `#![forbid(unsafe_code)]` reconstruction of node #115 FDE
//! `0x2b92a50..0x2b92be6` (`406 B`, FDE index `37515`, FDE VA `0xd81d54`,
//! `CIE 0xca6ed8`, `LSDA = None`, part of #3908 `assets` / #3929 `info-api` /
//! #3906 `foundation`).
//!
//! Models the dual-map lookup helper called uniquely from `0x296ba1e` inside
//! FDE `33726` (`0x296a390..0x296cf96`, `11,270 B`):
//! - Queries the inline primary `L1Map<KeyA, Row176>` at `[rsi+0x00..+0x20]`
//!   (inlined B-tree search on the `Large` branch; direct `call 0x24cb0a0`
//!   `VecDeque::binary_search_by` on the `Small` branch, entry stride `0xb8`).
//! - On miss, dereferences the fallback `&L1Map<KeyB, Row176>` at `[rsi+0x20]`
//!   and queries it via out-of-line `call 0x35bf460` (`NodeRef::search_tree`)
//!   on the `Large` branch or direct `call 0x4556410` (`VecDeque::binary_search_by`)
//!   on the `Small` branch.
//! - Returns `Ok(&Row176)` (`[sret] = 0`, `[sret+0x8] = ptr`) or
//!   `Err(LookupErr::V9)` (`[sret] = 1`, `[sret+0x1] = 0x09`) via sret `rdi`.
//!
//! All crate, type, field, and function names are descriptive placeholders
//! grounded in observed offsets, strides, and call edges, not recovered
//! private identifiers.

#![forbid(unsafe_code)]

use base::{KeyA, KeyB, L1Map, LookupErr, Row176};
use std::hint::black_box;

/// 40-byte dual-map receiver (`primary` inline at `+0x00`, `fallback` ref at `+0x20`).
#[repr(C)]
#[derive(Debug, Clone)]
pub struct DualMap<'a> {
    pub primary: L1Map<KeyA, Row176>,
    pub fallback: &'a L1Map<KeyB, Row176>,
}

/// Reconstructed node #115 FDE `0x2b92a50..0x2b92be6` (`406 B`).
#[inline(never)]
pub fn lookup_row<'a>(dual: &'a DualMap<'a>, key: KeyA) -> Result<&'a Row176, LookupErr> {
    if let Some(v) = dual.primary.get(&key) {
        return Ok(v);
    }
    base::m1::get_fallback(dual.fallback, KeyB(key.0))
}

fn main() {
    black_box(lookup_row as *const ());
    black_box(base::m2::touch_b1 as *const ());
    black_box(base::m3::touch_b2 as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, VecDeque};
    use std::mem::{align_of, offset_of, size_of};

    fn make_row(tag: u64, val: u64) -> Row176 {
        let mut words = [0u64; 22];
        words[0] = tag;
        words[1] = val;
        words[21] = tag ^ val;
        Row176(words)
    }

    #[test]
    fn native_layouts_match_observed_offsets_and_strides() {
        assert_eq!(size_of::<Row176>(), 0xb0);
        assert_eq!(align_of::<Row176>(), 8);
        assert_eq!(size_of::<(KeyA, Row176)>(), 0xb8);
        assert_eq!(size_of::<(KeyB, Row176)>(), 0xb8);
        assert_eq!(size_of::<L1Map<KeyA, Row176>>(), 0x20);
        assert_eq!(size_of::<L1Map<KeyB, Row176>>(), 0x20);
        assert_eq!(offset_of!(DualMap<'_>, primary), 0x00);
        assert_eq!(offset_of!(DualMap<'_>, fallback), 0x20);
        assert_eq!(size_of::<DualMap<'_>>(), 0x28);
        assert_eq!(size_of::<Result<&Row176, LookupErr>>(), 24);
    }

    #[test]
    fn primary_hit_shadows_fallback_across_small_and_large_modes() {
        let prim_row = make_row(1, 100);
        let fall_row = make_row(2, 200);
        let fb_small = L1Map::Small(VecDeque::from([(KeyB(42), fall_row)]));
        let fb_large = L1Map::Large(BTreeMap::from([(KeyB(42), fall_row)]));

        for fb in [&fb_small, &fb_large] {
            let d_small = DualMap {
                primary: L1Map::Small(VecDeque::from([(KeyA(42), prim_row)])),
                fallback: fb,
            };
            let d_large = DualMap {
                primary: L1Map::Large(BTreeMap::from([(KeyA(42), prim_row)])),
                fallback: fb,
            };
            assert_eq!(lookup_row(&d_small, KeyA(42)), Ok(&prim_row));
            assert_eq!(lookup_row(&d_large, KeyA(42)), Ok(&prim_row));
        }
    }

    #[test]
    fn primary_miss_falls_back_through_wrapped_vecdeque_and_multilevel_btree() {
        let mut dq = VecDeque::with_capacity(4);
        for k in 0u64..4 {
            dq.push_back((KeyB(k), make_row(10, k)));
        }
        dq.pop_front();
        dq.pop_front();
        dq.push_back((KeyB(10), make_row(10, 10)));
        dq.push_back((KeyB(11), make_row(10, 11)));
        assert!(!dq.as_slices().1.is_empty());

        let fb_wrapped = L1Map::Small(dq);
        let dual_wrapped = DualMap {
            primary: L1Map::Small(VecDeque::from([(KeyA(99), make_row(1, 99))])),
            fallback: &fb_wrapped,
        };
        assert_eq!(lookup_row(&dual_wrapped, KeyA(0)), Err(LookupErr::V9));
        assert_eq!(lookup_row(&dual_wrapped, KeyA(2)), Ok(&make_row(10, 2)));
        assert_eq!(lookup_row(&dual_wrapped, KeyA(11)), Ok(&make_row(10, 11)));

        let mut bt = BTreeMap::new();
        for k in 0u64..150 {
            bt.insert(KeyB(k * 3), make_row(20, k));
        }
        let fb_tree = L1Map::Large(bt);
        let dual_tree = DualMap {
            primary: L1Map::Large(BTreeMap::from([(KeyA(1), make_row(1, 1))])),
            fallback: &fb_tree,
        };
        assert_eq!(lookup_row(&dual_tree, KeyA(1)), Ok(&make_row(1, 1)));
        assert_eq!(lookup_row(&dual_tree, KeyA(240)), Ok(&make_row(20, 80)));
        assert_eq!(lookup_row(&dual_tree, KeyA(241)), Err(LookupErr::V9));
    }

    #[test]
    fn empty_maps_and_boundary_u64_keys_behave_consistently() {
        let empty_fb = L1Map::Large(BTreeMap::new());
        let empty_dual = DualMap {
            primary: L1Map::Small(VecDeque::new()),
            fallback: &empty_fb,
        };
        assert_eq!(lookup_row(&empty_dual, KeyA(0)), Err(LookupErr::V9));
        assert_eq!(lookup_row(&empty_dual, KeyA(u64::MAX)), Err(LookupErr::V9));

        let min_row = make_row(7, 0);
        let max_row = make_row(8, u64::MAX);
        let fb = L1Map::Large(BTreeMap::from([(KeyB(u64::MAX), max_row)]));
        let dual = DualMap {
            primary: L1Map::Small(VecDeque::from([(KeyA(0), min_row)])),
            fallback: &fb,
        };
        assert_eq!(lookup_row(&dual, KeyA(0)), Ok(&min_row));
        assert_eq!(lookup_row(&dual, KeyA(u64::MAX)), Ok(&max_row));
        assert_eq!(lookup_row(&dual, KeyA(u64::MAX - 1)), Err(LookupErr::V9));
    }

    #[test]
    fn multilevel_primary_btree_resolves_interior_and_missing_keys() {
        let mut bt = BTreeMap::new();
        for k in 0u64..130 {
            bt.insert(KeyA(k * 2), make_row(30, k));
        }
        let fb = L1Map::Small(VecDeque::from([(KeyB(5), make_row(40, 5))]));
        let dual = DualMap {
            primary: L1Map::Large(bt),
            fallback: &fb,
        };
        assert_eq!(lookup_row(&dual, KeyA(0)), Ok(&make_row(30, 0)));
        assert_eq!(lookup_row(&dual, KeyA(128)), Ok(&make_row(30, 64)));
        assert_eq!(lookup_row(&dual, KeyA(5)), Ok(&make_row(40, 5)));
        assert_eq!(lookup_row(&dual, KeyA(7)), Err(LookupErr::V9));
    }
}
