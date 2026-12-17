//! RE-007 #3916, #115 0x448b800 with the table produced by 0x469be20.
//! a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
use clearinghouse::margin_resolver::{resolve, Store};
use clearinghouse::margin_table_registration::{
    register_margin_table, seed_custom_tables, RawMarginTable, RawMarginTier,
};
use clearinghouse::margin_tiers::TierStorage;
use clearinghouse::margin_user_state::MarginRequirement::*;
use clearinghouse::position_summary::{summary, Figures, Position, Summary};
use std::num::{NonZeroU32, NonZeroU8};

#[test]
fn cross_requirements_at_registered_tier_boundary() {
    let mut store = Store {
        prefix: [0; 6],
        custom: seed_custom_tables(0),
        unknown: 0,
        default_metadata: 0,
    };
    let raw = RawMarginTable {
        description: String::new(),
        margin_tiers: [(0, 20), (1019, 10)]
            .map(|(lower_bound, leverage)| RawMarginTier {
                lower_bound,
                max_leverage: NonZeroU8::new(leverage).unwrap(),
            })
            .into(),
    };
    register_margin_table(&mut store, raw, 0).unwrap();
    let position = Position {
        mode: 0,
        leverage: NonZeroU32::new(16).unwrap(),
        balance: 0,
        size: -1,
        unknown: [0; 4],
        table_id: 51,
    };
    let cap = NonZeroU8::new(12).unwrap();
    // Deduction 50 - 25 masks an exclusive lookup at 1019 for maintenance.
    // Backstop retains the remainder and distinguishes 17 from the old tier's 16.
    for (price, capped, maintenance, backstop) in
        [(1018, 84, 25, 16), (1019, 84, 25, 17), (1020, 85, 26, 17)]
    {
        let cross = |required| Summary::Cross(Figures(-price, required, price as u64));
        for (req, expected) in [
            (Initial, 63),
            (InitialCapped, capped),
            (Maintenance, maintenance),
            (Backstop, backstop),
        ] {
            assert_eq!(
                summary(&position, price, req, cap, &store),
                cross(expected),
                "{req:?} at {price}"
            );
        }
    }

    // 0x38dfbe6 leaves ID 0 empty. Only the table-based arms need a tier.
    let empty = Position {
        table_id: 0,
        ..position
    };
    assert!(matches!(resolve(&store, 0).tiers, TierStorage::Flat(rows) if rows.is_empty()));
    let at_bound = |req| summary(&empty, 1019, req, cap, &store);
    assert_eq!(at_bound(Initial), Summary::Cross(Figures(-1019, 63, 1019)));
    assert_eq!(
        at_bound(InitialCapped),
        Summary::Cross(Figures(-1019, 84, 1019))
    );
    assert!(std::panic::catch_unwind(|| at_bound(Maintenance)).is_err());
}
