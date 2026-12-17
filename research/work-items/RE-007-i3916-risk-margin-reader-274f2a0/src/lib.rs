// SPDX-License-Identifier: MIT
//! Node #115, RE-007. Decode one MessagePack margin table (0x274f2a0).
#![forbid(unsafe_code)]

use clearinghouse::{margin_resolver::StoredTable, margin_table_snapshot as snapshot};
use node115_risk_margin_table_serde::MarginTableSerde;
use rmp_serde::decode::{Deserializer, Error, ReadRefReader};
use serde::Deserialize;
use std::mem::{self, ManuallyDrop};

/// Keep the visitor output in the same slot used by the conversion call.
/// On success take_table consumes both owned fields. On failure move the
/// original decoder error out, including any allocation it owns.
pub fn read(input: &mut Deserializer<ReadRefReader<'_, [u8]>>) -> Result<StoredTable, Error> {
    let mut decoded = ManuallyDrop::new(MarginTableSerde::deserialize(input));
    match &mut *decoded {
        Ok(table) => Ok(take_table(table)),
        Err(_) => Err(ManuallyDrop::into_inner(decoded).unwrap_err()),
    }
}

/// Model the consuming call through GOT 0x64e4ce8 using the snapshot
/// conversion (successor links before sorting, last duplicate wins).
#[inline(never)]
pub fn take_table(wire: &mut MarginTableSerde) -> StoredTable {
    let description = mem::take(&mut wire.description);
    let tiers = mem::take(&mut wire.margin_tiers);
    snapshot::table_from_snapshot(snapshot::MarginTableSerde {
        description,
        metadata: wire.collateral_token,
        margin_tiers: tiers
            .into_iter()
            .map(|tier| snapshot::MarginTierSerde {
                lower_bound: tier.lower_bound.into_inner(),
                maintenance_deduction: tier.maintenance_deduction.into_inner(),
                max_leverage: tier.max_leverage,
            })
            .collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clearinghouse::margin_tiers::TierStorage;

    fn decode(bytes: &[u8]) -> Result<StoredTable, Error> {
        read(&mut Deserializer::from_read_ref(bytes))
    }

    // Sequence fixtures use the conversion vectors from
    // src/clearinghouse/tests/margin_table_snapshot.rs (node #115 0x3896d80).
    #[test]
    fn successor_is_chosen_before_sort() {
        let table = decode(&[0x93, 0xa1, b'X', 0x92, 0x93, 100, 10, 1, 0x93, 0, 20, 2, 7]).unwrap();
        assert_eq!(table.name, "X");
        assert_eq!(table.metadata, 7);
        let TierStorage::Flat(rows) = table.tiers else {
            panic!("expected flat rows")
        };
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].0, rows[0].1.prefix), (0, [0, 0]));
        assert_eq!((rows[1].0, rows[1].1.prefix), (100, [1, 0]));
    }

    #[test]
    fn duplicate_last_wins_and_metadata_defaults() {
        let table = decode(&[0x92, 0xa0, 0x92, 0x93, 0, 10, 1, 0x93, 0, 20, 2]).unwrap();
        assert_eq!(table.metadata, 0);
        let TierStorage::Flat(rows) = table.tiers else {
            panic!("expected flat rows")
        };
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].1.leverage.get(), 20);
        assert_eq!(rows[0].1.deduction, 2);
    }

    #[test]
    fn errors_preserve_the_visitor_diagnostic() {
        let complete = [0x93, 0xa1, b'Y', 0x91, 0x93, 5, 3, 7, 0];
        assert!(decode(&complete).is_ok());
        let zero_leverage = [0x92, 0xa0, 0x91, 0x93, 5, 0, 7];
        for input in (0..complete.len())
            .map(|n| &complete[..n])
            .chain([&zero_leverage[..], &[7]])
        {
            let expected = rmp_serde::from_slice::<MarginTableSerde>(input).unwrap_err();
            let error = decode(input).err().expect("expected an error");
            assert_eq!(format!("{error:?}"), format!("{expected:?}"));
        }
    }
}
