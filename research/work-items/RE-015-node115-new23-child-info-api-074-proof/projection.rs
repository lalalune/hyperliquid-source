// SPDX-License-Identifier: MIT
use info_margin_table::mtinfo::{MarginTableInfo, MarginTableRef, MarginTierInfo};

#[repr(C)]
pub struct Resolved<'a> {
    pub input: MarginTableRef<'a>,
    pub metadata: u64,
}

const _: () = assert!(std::mem::offset_of!(Resolved, metadata) == 24);

impl From<Resolved<'_>> for MarginTableInfo {
    #[inline(never)]
    fn from(row: Resolved<'_>) -> Self {
        Self {
            description: row.input.description.to_string(),
            margin_tiers: row.input.tiers.iter().map(MarginTierInfo::from).collect(),
        }
    }
}

// Second use to keep the shared collector out of line.
#[no_mangle]
pub fn collect_rows(row: MarginTableRef<'_>) -> Vec<MarginTierInfo> {
    row.tiers.iter().map(MarginTierInfo::from).collect()
}
