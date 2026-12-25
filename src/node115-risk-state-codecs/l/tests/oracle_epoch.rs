// SPDX-License-Identifier: MIT
use risk_state_codecs::oracle::{DateTime, OraclePx};
use risk_state_codecs::qty::{Px, PxPriv};
use std::num::{NonZeroI32, NonZeroU64};

fn px(v: u64) -> Px {
    Px(PxPriv(NonZeroU64::new(v).unwrap()))
}

#[test]
fn epoch_oracle_px_round_trips_through_omitted_u() {
    let row = OraclePx {
        u: DateTime {
            date: NonZeroI32::new(0xf6401a).unwrap(),
            secs: 0,
            nanos: 0,
        },
        p: px(123),
        d: px(45),
    };
    // The writer omits `u` at the epoch; the reader must restore it.
    let json = serde_json::to_string(&row).unwrap();
    assert_eq!(json, r#"{"p":123,"d":45}"#);
    assert_eq!(serde_json::from_str::<OraclePx>(&json).unwrap(), row);
    let named = rmp_serde::to_vec_named(&row).unwrap();
    assert_eq!(rmp_serde::from_slice::<OraclePx>(&named).unwrap(), row);
    // A present `u` still round-trips unchanged.
    let present = OraclePx {
        u: DateTime {
            date: NonZeroI32::new(0xf6401b).unwrap(),
            secs: 7,
            nanos: 9,
        },
        ..row
    };
    let json = serde_json::to_string(&present).unwrap();
    assert_eq!(serde_json::from_str::<OraclePx>(&json).unwrap(), present);
}
