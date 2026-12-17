//! State-load conversion of custom margin tables, #115 `0x3896d80` and the
//! table-ID map builder `0x2da0cd0`.
//!
//! Every deserialized custom table reaches the stored form through
//! `0x3896d80`, whose only reference is GOT slot `0x64e4ce8` (evidence packet
//! `RE-007-node115-margin-table-snapshot-load`). Neither function calls the
//! registration validator `0x469be20` or repeats any of its checks, so a
//! loaded table does NOT carry the registration invariants (first bound 0,
//! one to three tiers, leverage <= 50 and decreasing, increasing bounds,
//! derived deductions, description <= 250 bytes, ID > 50, at most 100
//! tables). Callers must not assume them for tables that came from state.

use crate::margin_resolver::{CustomTables, StoredTable};
use crate::margin_tiers::{TierRow, TierStorage};
use std::num::NonZeroU8;

/// Both builders keep a flat deque up to this many entries and build a tree
/// above it (`0x3cc5c0e` and `0x2da0d63`, `cmp ..., 0x40; jbe`).
pub const SNAPSHOT_FLAT_MAX: usize = 64;

/// The error text the five ID-map readers attach to a duplicate table ID
/// (`0x2796949`, `0x3742aaf`).
pub const DUPLICATE_KEY: &str = "duplicate key";

/// One 24-byte snapshot tier: bound at +0, deduction at +8, leverage at +16.
/// The JSON readers decode `max_leverage` with the nonzero-u8 decoder
/// `0x1e23ec0` / `0x3fbc390`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarginTierSerde {
    pub lower_bound: u64,
    pub max_leverage: NonZeroU8,
    pub maintenance_deduction: u64,
}

/// The snapshot table: description, tiers and a third word that defaults to
/// 0 when a sequence form omits it (`0x184c8af`). It becomes the stored
/// table's metadata word unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MarginTableSerde {
    pub description: String,
    pub margin_tiers: Vec<MarginTierSerde>,
    pub metadata: u64,
}

/// `0x3896d80`: link each tier to its successor in snapshot order
/// (`0x37c0740`: prefix `[1, next bound]`, or `[0, 0]` for the last), sort by
/// bound with a stable sort (`0x4370370` below 21 tiers), keep the last value
/// of equal bounds (`0x3d9a120` swaps the later value into the kept slot), then
/// store flat up to 64 rows (`0x3cc5bd0`). Nothing is rejected.
pub fn table_from_snapshot(table: MarginTableSerde) -> StoredTable {
    let tiers = &table.margin_tiers;
    let mut rows: Vec<(u64, TierRow)> = tiers
        .iter()
        .enumerate()
        .map(|(i, tier)| {
            let prefix = match tiers.get(i + 1) {
                Some(next) => [1, next.lower_bound],
                None => [0, 0],
            };
            let row = TierRow {
                prefix,
                deduction: tier.maintenance_deduction,
                leverage: tier.max_leverage,
            };
            (tier.lower_bound, row)
        })
        .collect();
    rows.sort_by_key(|(bound, _)| *bound);
    let mut kept: Vec<(u64, TierRow)> = Vec::with_capacity(rows.len());
    for (bound, row) in rows {
        match kept.last_mut() {
            Some((last, slot)) if *last == bound => *slot = row,
            _ => kept.push((bound, row)),
        }
    }
    let tiers = if kept.len() > SNAPSHOT_FLAT_MAX {
        TierStorage::Tree(kept.into_iter().collect())
    } else {
        TierStorage::Flat(kept.into())
    };
    StoredTable {
        name: table.description,
        tiers,
        metadata: table.metadata,
    }
}

/// `0x2da0cd0` returned its duplicate tag `0x8000000000000001`.
#[derive(Debug, PartialEq, Eq)]
pub struct DuplicateTableId;

/// `0x2da0cd0`: sort the (ID, table) pairs by ID, reject any repeated ID,
/// then store flat up to 64 entries. IDs below 51 and more than 100 tables
/// are accepted.
pub fn custom_tables_from_snapshot(
    mut entries: Vec<(u32, StoredTable)>,
) -> Result<CustomTables, DuplicateTableId> {
    entries.sort_by_key(|(id, _)| *id);
    if entries.windows(2).any(|pair| pair[0].0 == pair[1].0) {
        return Err(DuplicateTableId);
    }
    Ok(if entries.len() > SNAPSHOT_FLAT_MAX {
        CustomTables::Tree(entries.into_iter().collect())
    } else {
        CustomTables::Flat(entries.into())
    })
}
