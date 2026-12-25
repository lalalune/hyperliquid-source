#![forbid(unsafe_code)]

mod single_dex;
mod rows;
mod proj;

use std::hint::black_box;
use ext::DispatchError;
use tikv_jemallocator::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let m: &ext::L1Map<u64, rows::Source> = black_box(Box::leak(Box::new(ext::L1Map::Small(Default::default()))));
    black_box(proj::project(m));
    black_box(rows::all_users());
    black_box(rows::tag_sum as fn(&std::collections::BTreeMap<u64, rows::Source>) -> u64);
    black_box(single_dex::keep_drop_err1 as fn(DispatchError));
    black_box(single_dex::keep_drop_err2 as fn(DispatchError));
    black_box(single_dex::drv_stride32());
    black_box(single_dex::drv_stride40());
    black_box(single_dex::drv_stride48());
    black_box(single_dex::drv_stride56());
    black_box(single_dex::grow_other(black_box(5)));
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{offset_of, size_of};
    use ext::{L1Map, PerpDex, Unval};
    use std::collections::{BTreeMap, VecDeque};

    #[test]
    fn entry_strides_and_dex_offset_match_node115() {
        assert_eq!(size_of::<(Unval<String>, u64)>(), 32);
        assert_eq!(size_of::<(Unval<String>, [u64; 2])>(), 40);
        assert_eq!(size_of::<(Unval<String>, [u64; 3])>(), 48);
        assert_eq!(size_of::<(Unval<String>, [u64; 4])>(), 56);
        assert_eq!(offset_of!(PerpDex, token_50), 0x50);
        assert_eq!(size_of::<DispatchError>(), 0x70);
    }

    #[test]
    fn unval_l1map_10000_boundary_matches_node115() {
        let mut small = VecDeque::new();
        for i in 0..10_000u64 {
            small.push_back((Unval(format!("c{i}")), i));
        }
        let ok_map = Unval(L1Map::Small(small));
        assert!(ok_map.validate_10000().is_ok());

        let mut over = VecDeque::new();
        for i in 0..10_001u64 {
            over.push_back((Unval(format!("c{i}")), i));
        }
        let err_map = Unval(L1Map::Small(over));
        assert!(matches!(err_map.validate_10000(), Err(DispatchError::TooLong)));
    }

    #[test]
    fn empty_small_and_large_maps_return_tag_f8() {
        let ex = single_dex::Exchange;
        let empty_small: Unval<L1Map<Unval<String>, u64>> = Unval(L1Map::Small(VecDeque::new()));
        assert!(matches!(
            single_dex::validate_map_single_dex(&ex, &empty_small),
            Err(DispatchError::TagF8)
        ));

        let empty_large: Unval<L1Map<Unval<String>, [u64; 2]>> =
            Unval(L1Map::Large(BTreeMap::new()));
        assert!(matches!(
            single_dex::validate_map_single_dex(&ex, &empty_large),
            Err(DispatchError::TagF8)
        ));
    }
}
