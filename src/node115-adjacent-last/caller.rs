//! Second collector dispatch around node #115 adjacent compaction.
use node115_adjacent_last::{compact, Record};

/// Preparation selected by the second collector before adjacent compaction.
/// The flag is the low byte of R8 at the drift sort call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortPlan {
    Skip,
    Insertion,
    Stack { flag: bool },
    Heap { bytes: usize },
    CapacityOverflow,
}

/// Linux x86-64 scratch policy at 0x4f36650. Counts outside the slice
/// domain are useful only for modeling the native layout guard.
pub fn sort_plan(rows: usize) -> SortPlan {
    match rows {
        0..=1 => SortPlan::Skip,
        2..=20 => SortPlan::Insertion,
        21..=128 => SortPlan::Stack { flag: rows <= 64 },
        _ => {
            let scratch = rows.min(250_000).max(rows.div_ceil(2));
            match scratch.checked_mul(core::mem::size_of::<Record>()) {
                Some(bytes) if bytes <= isize::MAX as usize => SortPlan::Heap { bytes },
                _ => SortPlan::CapacityOverflow,
            }
        }
    }
}

/// Output builder selected at 0x4dff177, carrying the retained row count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Storage {
    Ring(usize),
    Tree(usize),
}

/// Takes the rows in their post-sort order. The tail remains observable
/// just as in compact. No sort order or map allocation is imposed here.
pub fn compact_for_storage(records: &mut [Record]) -> Storage {
    match compact(records) {
        n @ 0..=64 => Storage::Ring(n),
        n => Storage::Tree(n),
    }
}
