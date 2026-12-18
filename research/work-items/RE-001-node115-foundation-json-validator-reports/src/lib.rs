// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
use alt_state_decode::{L1Map, User};
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<L1Map<$key, $value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}

use alt_state_decode::{CValidator, CValidatorState, Time, H160};
#[derive(serde::Deserialize)]
pub struct PublisherVisorVersionReport {
    pub version: Option<H160>,
    pub time: Time,
}
consumers!(state, CValidator, CValidatorState);
consumers!(report, User, PublisherVisorVersionReport);
