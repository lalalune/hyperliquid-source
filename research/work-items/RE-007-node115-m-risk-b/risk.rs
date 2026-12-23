// SPDX-License-Identifier: MIT
use serde_core::de::{Visitor, Expected};
use std::fmt;

macro_rules! diagnostics {
    ($($name:ident),*) => {
        $(
            struct $name;
            impl<'de> Visitor<'de> for $name {
                type Value = ();
                fn expecting(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
                    out.write_str(concat!("struct ", stringify!($name)))
                }
            }
        )*
        fn main() {
            let descriptors: &[&dyn Expected] = &[$(&$name),*];
            std::hint::black_box(descriptors);
        }
    }
}

diagnostics!(
    RawMarginTier, RawMarginTable, MarginTierSerde, MarginTableSerde,
    Position, PositionMap, LiquidationCounters, SpotClearinghouse, Clearinghouse,
    ReferenceOracle, ReferenceOracleConfig, ReferenceOracleConfigs,
    OraclePx, Oracle, OracleUpdates, OracleSnapshot, MidToSpotOracleEmaTracker,
    OutcomeTracker, SettledOutcomeHistory, SettledOutcomeSpec, OutcomeSpec, OutcomeSideSpec
);
