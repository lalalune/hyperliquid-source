// SPDX-License-Identifier: MIT
// Same-slot conversion adapted from RE-007-i3916-risk-margin-reader-274f2a0.
#![forbid(unsafe_code)]
use alt_state_decode::{votes::MarginTableId, L1Map};
use serde::Deserialize;
use std::num::NonZeroU8;
#[derive(Debug, Deserialize)]
pub struct MarginTierSerde {
    lower_bound: u64,
    max_leverage: NonZeroU8,
    maintenance_deduction: u64,
}
#[derive(Debug, Deserialize)]
pub struct MarginTableSerde {
    description: String,
    margin_tiers: Vec<MarginTierSerde>,
    #[serde(default)]
    collateral_token: u64,
}
type Tier = (Option<u64>, u64, NonZeroU8);
pub struct MarginTable {
    pub description: String,
    pub tiers: L1Map<u64, Tier>,
    pub collateral_token: u64,
}
impl MarginTable {
    #[inline(never)]
    fn take_table(table: &mut MarginTableSerde) -> Self {
        let description = std::mem::take(&mut table.description);
        let rows = std::mem::take(&mut table.margin_tiers);
        let mut tiers: Vec<_> = rows
            .iter()
            .enumerate()
            .map(|(i, t)| {
                (
                    t.lower_bound,
                    (
                        rows.get(i + 1).map(|n| n.lower_bound),
                        t.maintenance_deduction,
                        t.max_leverage,
                    ),
                )
            })
            .collect();
        tiers.sort_by_key(|t| t.0);
        tiers.dedup_by(|later, earlier| {
            if later.0 == earlier.0 {
                earlier.1 = later.1;
                true
            } else {
                false
            }
        });
        Self {
            description,
            tiers: L1Map::from_unique_rows(tiers).unwrap(),
            collateral_token: table.collateral_token,
        }
    }
}
pub type Row = (MarginTableId, MarginTable);
pub fn append(v: &mut Vec<Row>, row: Row) {
    v.push(row)
}
pub fn collect(v: Vec<Row>) -> Option<L1Map<MarginTableId, MarginTable>> {
    L1Map::from_unique_rows(v)
}

impl<'de> Deserialize<'de> for MarginTable {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use std::mem::ManuallyDrop;
        // Success takes both allocations before constructing the tier map.
        // Failure moves the decoder error out of the original result.
        let mut decoded = ManuallyDrop::new(MarginTableSerde::deserialize(d));
        match &mut *decoded {
            Ok(table) => Ok(Self::take_table(table)),
            Err(_) => Err(ManuallyDrop::into_inner(decoded).unwrap_err()),
        }
    }
}
