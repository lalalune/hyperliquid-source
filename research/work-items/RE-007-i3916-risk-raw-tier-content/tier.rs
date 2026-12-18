// SPDX-License-Identifier: MIT
//! RE-007 #3916. Project both unvalidated fields through serde Content.
#[cfg(not(test))]
#[path = "../../../src/node115-risk-margin-table-serde/src/jem_shim.rs"]
mod shim;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: shim::JemShim = shim::JemShim;

use serde::Serialize;
use std::hint::black_box;
use std::num::NonZeroU8;

#[derive(Serialize)]
struct MaxLeverage(NonZeroU8);
#[derive(Serialize)]
struct Unvalidated<T>(T);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RawMarginTier {
    lower_bound: Unvalidated<u64>,
    max_leverage: Unvalidated<MaxLeverage>,
}

// The tagged envelope selects serde's private Content writer in safe Rust.
// These outer names are for the build probe only.
#[derive(Serialize)]
enum Action {
    Table { tiers: Vec<RawMarginTier> },
}
#[derive(Serialize)]
#[serde(tag = "type")]
enum Request {
    Set(Action),
}

fn request(rows: &[(u64, NonZeroU8)]) -> Request {
    let tiers = rows
        .iter()
        .map(|&(bound, leverage)| RawMarginTier {
            lower_bound: Unvalidated(bound),
            max_leverage: Unvalidated(MaxLeverage(leverage)),
        })
        .collect();
    Request::Set(Action::Table { tiers })
}

fn main() {
    let r = black_box(request(&[(0, NonZeroU8::MIN)]));
    let _ = black_box(serde_json::to_vec(&r));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrappers_are_transparent_in_json() {
        let r = request(&[(0, NonZeroU8::MIN), (u64::MAX, NonZeroU8::MAX)]);
        let v =
            serde_json::from_slice::<serde_json::Value>(&serde_json::to_vec(&r).unwrap()).unwrap();
        assert_eq!(
            v["Table"]["tiers"],
            serde_json::json!([
                {"lowerBound": 0, "maxLeverage": 1},
                {"lowerBound": u64::MAX, "maxLeverage": 255}
            ])
        );
    }

    #[test]
    fn offsets_and_widths() {
        assert_eq!(std::mem::size_of::<RawMarginTier>(), 16);
        assert_eq!(std::mem::offset_of!(RawMarginTier, lower_bound), 0);
        assert_eq!(std::mem::offset_of!(RawMarginTier, max_leverage), 8);
        assert_eq!(std::mem::size_of::<Unvalidated<MaxLeverage>>(), 1);
    }
}
