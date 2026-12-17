// SPDX-License-Identifier: MIT
//! RE-007 #3916. Node 115 RawMarginTier content serializers.
use serde::Serialize;
use std::hint::black_box;

#[cfg(not(test))]
#[path = "../../../../src/node115-risk-margin-table-serde/src/jem_shim.rs"]
mod jem_shim;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
#[derive(Serialize)]
struct MaxLeverage(u8);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RawMarginTier {
    lower_bound: Unvalidated<u64>,
    max_leverage: Unvalidated<MaxLeverage>,
}
#[derive(Serialize)]
struct Unvalidated<T>(T);
// Build harness only. A tagged outer enum asks serde to buffer payloads
// as Content. Exercise shared fields in structs, sequences and tuples.
#[derive(Serialize)]
#[allow(dead_code)]
enum Input {
    E(Vec<Pair>, Pair),
    C {
        x: Unvalidated<u64>,
        y: Unvalidated<MaxLeverage>,
        z: Unvalidated<u64>,
    },
    D {
        x: Vec<RawMarginTier>,
        y: Unvalidated<MaxLeverage>,
        z: Unvalidated<u64>,
    },
    A {
        a: RawMarginTier,
        b: Vec<RawMarginTier>,
        c: u64,
        d: MaxLeverage,
    },
    B(u64, RawMarginTier),
}
#[derive(Serialize)]
#[serde(tag = "type")]
enum Request {
    Insert(Input),
}
fn main() {
    let r = black_box(Request::Insert(Input::B(
        3,
        RawMarginTier {
            lower_bound: Unvalidated(0),
            max_leverage: Unvalidated(MaxLeverage(10)),
        },
    )));
    let _ = black_box(rmp_serde::to_vec(&r));
    let _ = black_box(rmp_serde::to_vec_named(&r));
    let _ = black_box(serde_json::to_vec(&r));
}
#[derive(Serialize)]
struct Pair {
    from: Unvalidated<MaxLeverage>,
    to: Unvalidated<MaxLeverage>,
    left: Unvalidated<u64>,
    right: Unvalidated<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(bound: u64, max: u8) -> RawMarginTier {
        RawMarginTier {
            lower_bound: Unvalidated(bound),
            max_leverage: Unvalidated(MaxLeverage(max)),
        }
    }

    #[test]
    fn field_offsets_and_widths() {
        assert_eq!(std::mem::offset_of!(RawMarginTier, lower_bound), 0);
        assert_eq!(std::mem::offset_of!(RawMarginTier, max_leverage), 8);
        assert_eq!(std::mem::size_of::<Unvalidated<MaxLeverage>>(), 1);
    }

    #[test]
    fn tagged_content_preserves_field_names_and_extremes() {
        let v = Request::Insert(Input::B(3, row(u64::MAX, u8::MAX)));
        let json = serde_json::to_string(&v).unwrap();
        assert_eq!(
            json,
            r#"{"type":"Insert","B":[3,{"lowerBound":18446744073709551615,"maxLeverage":255}]}"#
        );
        let packed = rmp_serde::to_vec_named(&v).unwrap();
        assert!(packed.ends_with(
            b"\x82\xaalowerBound\xcf\xff\xff\xff\xff\xff\xff\xff\xff\xabmaxLeverage\xcc\xff"
        ));
    }

    #[test]
    fn compact_content_keeps_field_order() {
        let v = Request::Insert(Input::B(3, row(128, 0)));
        assert!(rmp_serde::to_vec(&v)
            .unwrap()
            .ends_with(b"\x92\xcc\x80\x00"));
    }
}
