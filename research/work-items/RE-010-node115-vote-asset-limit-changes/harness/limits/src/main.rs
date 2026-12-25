//! Changes a map of limits by a map of optional limits (node #115 0x38b7c70). MIT.
#![allow(dead_code)]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use base::L1Map;
use std::num::NonZeroU64;
pub mod limits {
    use super::*;
    /// Second user of the map iterator.
    #[inline(never)]
    pub fn walk(rows: L1Map<usize, Option<NonZeroU64>>) { for row in rows { std::hint::black_box(&row); } }
    /// A value replaces the entry of its asset, an empty value removes it.
    #[inline(never)]
    pub fn set_limits(map: &mut L1Map<usize, NonZeroU64>, changes: L1Map<usize, Option<NonZeroU64>>) {
        for (asset, value) in changes {
            if let Some(value) = value { map.insert(asset, value); } else { map.remove(&asset); }
        }
    }
    /// The same with `match`: it compiles to the same body.
    #[inline(never)]
    pub fn set_limits_by_match(map: &mut L1Map<usize, NonZeroU64>, changes: L1Map<usize, Option<NonZeroU64>>) {
        for (asset, value) in changes {
            match value { None => map.remove(&asset), Some(value) => map.insert(asset, value) };
        }
    }
}
fn main() {
    ext::keep([limits::set_limits as fn(&mut L1Map<usize, NonZeroU64>, L1Map<usize, Option<NonZeroU64>>), limits::set_limits_by_match]);
    ext::keep(limits::walk as fn(L1Map<usize, Option<NonZeroU64>>));
    ext::keep(L1Map::<usize, NonZeroU64>::remove as fn(&mut L1Map<usize, NonZeroU64>, &usize) -> _);
    ext::keep(L1Map::<usize, NonZeroU64>::insert as fn(&mut L1Map<usize, NonZeroU64>, usize, NonZeroU64) -> _);
}
