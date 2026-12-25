//! Linked VA 0x3c41fd0. Direct rustc build with the sibling tier_meta crate.
use std::mem::MaybeUninit;
use tier_meta::{margin_tiers::TierStorage, resolve_asset_table, Meta};

const MISSING: u16 = 100;
const FOUND: u16 = 418;

/// Model only the observed output fields. The last word represents
/// unobserved space in the caller's indirect return buffer.
#[repr(C)]
pub struct Reply {
    tag: MaybeUninit<u16>,
    leverage: MaybeUninit<u8>,
    asset: MaybeUninit<u64>,
    opaque: MaybeUninit<u64>,
}

impl Reply {
    pub fn into_result(self) -> Result<u8, u64> {
        // SAFETY: only read_tier constructs this private layout. It writes
        // the discriminant and exactly the corresponding payload.
        unsafe {
            match self.tag.assume_init() {
                FOUND => Ok(self.leverage.assume_init()),
                MISSING => Err(self.asset.assume_init()),
                _ => unreachable!(),
            }
        }
    }
}

#[inline(never)]
pub fn read_tier(meta: &Meta, asset: u64) -> Reply {
    let mut reply = Reply {
        tag: MaybeUninit::uninit(),
        leverage: MaybeUninit::uninit(),
        asset: MaybeUninit::uninit(),
        opaque: MaybeUninit::uninit(),
    };
    let tag = if let Some(row) = meta.assets.get((asset % 10_000) as usize) {
        let view = resolve_asset_table(meta, row.table_id);
        let first = match view.tiers {
            TierStorage::Flat(rows) => rows.front().map(|pair| &pair.1),
            TierStorage::Tree(rows) => rows.first_key_value().map(|pair| pair.1),
        };
        reply
            .leverage
            .write(first.map_or(3, |row| row.leverage.get()));
        FOUND
    } else {
        reply.asset.write(asset);
        MISSING
    };
    reply.tag.write(tag);
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::{BTreeMap, VecDeque},
        num::NonZeroU8,
    };
    use tier_meta::{
        margin_resolver::{CustomTables, StoredTable},
        margin_tiers::TierRow,
        Asset,
    };

    fn meta(custom: CustomTables) -> Meta {
        Meta {
            assets: [0, 49, 50, 51]
                .map(|table_id| Asset {
                    prefix: [0; 3],
                    table_id,
                })
                .into(),
            opaque: [0; 3],
            custom,
            unknown: 0,
            default_metadata: 123,
        }
    }

    fn tier(value: u8) -> TierRow {
        TierRow {
            prefix: [0; 2],
            deduction: 0,
            leverage: NonZeroU8::new(value).unwrap(),
        }
    }

    fn table(tiers: TierStorage) -> StoredTable {
        StoredTable {
            name: String::new(),
            tiers,
            metadata: 0,
        }
    }

    #[test]
    fn modulo_bounds_preserve_original_id_and_no_cap() {
        let m = meta(CustomTables::Tree(BTreeMap::new()));
        assert_eq!(read_tier(&m, 10000).into_result(), Ok(3));
        assert_eq!(read_tier(&m, 10001).into_result(), Ok(49));
        for id in [4, 9999, 10004, u64::MAX] {
            assert_eq!(read_tier(&m, id).into_result(), Err(id));
        }
    }

    #[test]
    fn first_tree_leaf_and_empty_tree() {
        let rows = (0..200)
            .rev()
            .map(|i| (i, tier(if i == 0 { 255 } else { 7 })))
            .collect();
        let m = meta(CustomTables::Flat(VecDeque::from([
            (50, table(TierStorage::Tree(rows))),
            (51, table(TierStorage::Tree(BTreeMap::new()))),
        ])));
        assert_eq!(read_tier(&m, 2).into_result(), Ok(255));
        assert_eq!(read_tier(&m, 3).into_result(), Ok(3));
    }

    #[test]
    fn first_logical_row_in_wrapped_deque() {
        let mut rows = VecDeque::with_capacity(2);
        rows.push_back((0, tier(1)));
        rows.push_back((1, tier(37)));
        rows.pop_front();
        rows.push_back((2, tier(9)));
        assert!(!rows.as_slices().1.is_empty());
        let m = meta(CustomTables::Tree(BTreeMap::from([
            (50, table(TierStorage::Flat(rows))),
            (51, table(TierStorage::Flat(VecDeque::new()))),
        ])));
        assert_eq!(read_tier(&m, 10002).into_result(), Ok(37));
        assert_eq!(read_tier(&m, 3).into_result(), Ok(3));
    }
}
