//! Reuse the MIT L1Map and allocator probe. Instantiate the second sort upstream
//! as well so both driftsort_main references cross the crate boundary.
#[path = "../../../../RE-010-i3919-exchange-l1map-try-collect-outlined/probe/base/src/lib.rs"]
pub mod shared;
pub use shared::l1x;

#[inline(never)]
pub fn sort_outcomes(rows: &mut Vec<(u64, (u64, String))>) {
    l1x::sort_rows(rows)
}
