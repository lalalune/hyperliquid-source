// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Node #115 risk snapshot reader (0x38b6670). See RE-007-i3916-risk-margin-reader.

use node115_risk_margin_table_serde::{MarginTable, MarginTableSerde};
use rmp_serde::decode::{Deserializer, Error, ReadRefReader};
use serde::Deserialize;

#[inline(never)]
pub fn read_table(de: &mut Deserializer<ReadRefReader<'_, [u8]>>) -> Result<MarginTable, Error> {
    MarginTableSerde::deserialize(de).map(convert)
}

#[inline(never)]
pub fn convert(s: MarginTableSerde) -> MarginTable {
    from_parts(s.description, s.margin_tiers, s.collateral_token)
}

#[inline(never)]
fn from_parts(
    description: String,
    tiers: Vec<node115_risk_margin_table_serde::MarginTierSerde>,
    collateral_token: u64,
) -> MarginTable {
    use node115_risk_margin_table_serde::{L1Map, MarginTier};
    // Link neighbours in wire order before ordering and keeping the last duplicate.
    let mut rows = std::collections::BTreeMap::new();
    for (i, tier) in tiers.iter().enumerate() {
        rows.insert(
            tier.lower_bound.get(),
            MarginTier {
                upper_bound: tiers.get(i + 1).map(|t| t.lower_bound.get()),
                max_leverage: tier.max_leverage,
                maintenance_deduction: tier.maintenance_deduction.get(),
            },
        );
    }
    MarginTable {
        description,
        tiers: if rows.len() > 64 {
            L1Map::Large(rows)
        } else {
            L1Map::Small(rows.into_iter().collect())
        },
        collateral_token,
    }
}

/// Decode without conversion, preserving tier order and duplicate bounds.
pub fn read_wire(
    de: &mut Deserializer<ReadRefReader<'_, [u8]>>,
) -> Result<MarginTableSerde, Error> {
    MarginTableSerde::deserialize(de)
}

#[cfg(test)]
mod tests {
    use super::*;
    use node115_risk_margin_table_serde::L1Map;

    fn decode(bytes: &[u8]) -> Result<MarginTable, Error> {
        read_table(&mut Deserializer::from_read_ref(bytes))
    }

    #[test]
    fn successor_precedes_sort_and_duplicate_replacement() {
        // Three positional tiers (bound, leverage, deduction), then metadata.
        let bytes = [
            0x93, 0xa1, b'x', 0x93, 0x93, 9, 2, 4, 0x93, 1, 7, 5, 0x93, 9, 100, 6, 42,
        ];
        let table = decode(&bytes).unwrap();
        assert_eq!(table.description, "x");
        assert_eq!(table.collateral_token, 42);
        let L1Map::Small(rows) = table.tiers else {
            panic!()
        };
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].0, rows[0].1.upper_bound), (1, Some(9)));
        assert_eq!((rows[1].0, rows[1].1.upper_bound), (9, None));
        assert_eq!(rows[1].1.max_leverage.get(), 100);
        assert_eq!(rows[1].1.maintenance_deduction, 6);
        for n in 0..bytes.len() {
            assert!(decode(&bytes[..n]).is_err());
        }
    }

    #[test]
    fn empty_table_default_and_error_paths() {
        assert_eq!(decode(&[0x92, 0xa0, 0x90]).unwrap().collateral_token, 0);
        assert!(decode(&[0x92, 0xa0, 0x91, 0x93, 0, 0, 0]).is_err());
        assert!(decode(&[0x01]).is_err());
    }

    #[test]
    fn storage_switch_counts_distinct_bounds() {
        for count in [64u8, 65] {
            let mut input = vec![0x92, 0xa0, 0xdc, 0, count + 1];
            for key in (0..count).chain([0]) {
                input.extend([0x93, key, 1, 0]);
            }
            match decode(&input).unwrap().tiers {
                L1Map::Small(v) => assert_eq!((count, v.len()), (64, 64)),
                L1Map::Large(m) => assert_eq!((count, m.len()), (65, 65)),
            }
        }
    }
}
