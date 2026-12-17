use l1_shared::hyperliquidity::{
    market_cap_in_band_with_force, validate_hyperliquidity_seed_with_force, SeedCheckInput,
};
use std::cell::Cell;
use std::sync::LazyLock;

#[test]
fn both_overflow_stages_skip_force_but_even_a_miss_initializes() {
    let initialized = Cell::new(0);
    let state = LazyLock::new(|| initialized.set(initialized.get() + 1));
    let accesses = Cell::new(0);
    let check = |cap, lo, hi| {
        market_cap_in_band_with_force(cap, lo, hi, || {
            accesses.set(accesses.get() + 1);
            LazyLock::force(&state);
        })
    };
    for factor in [700_000, 70_000_000] {
        assert!(!check(0, u64::MAX / factor + 1, 1));
    }
    for factor in [1_300_000, 130_000_000] {
        assert!(!check(0, 0, u64::MAX / factor + 1));
    }
    assert_eq!((accesses.get(), initialized.get()), (0, 0));
    assert!(!check(69_999_999, 1, 1));
    assert_eq!((accesses.get(), initialized.get()), (1, 1));
    assert!(check(70_000_000, 1, 1));
    assert!(check(130_000_000, 1, 1));
    assert!(!check(130_000_001, 1, 1));
    assert!(check(0, 0, u64::MAX / 130_000_000));
    assert_eq!((accesses.get(), initialized.get()), (5, 1));
}

#[test]
fn only_present_caps_force_before_the_name_exception() {
    let mut input = SeedCheckInput {
        start_price: 100_000,
        order_size: 100,
        levels: 10,
        seeded_levels: 2,
        funding_cap: 100_000_000,
        already_exists: false,
        held_balance: 800,
        has_token_hold: false,
        quote_is_usdc: true,
        has_max_supply: true,
        base_wei_per_sz: 1,
        decimals_diff: 6,
        is_special_token: false,
        token_name: "HYPE",
    };
    for (name, end, start, accepted, expected) in [
        ("HYPE", None, None, true, 0),
        ("HYPE", Some(0), None, true, 1),
        ("HYPE", Some(0), Some(u64::MAX), true, 2),
        ("HYPEX", None, Some(0), false, 0),
        ("HYPEX", Some(0), Some(0), false, 1),
        ("TEST", Some(70_000_000_000_000_000), Some(0), true, 2),
    ] {
        input.token_name = name;
        let mut count = 0;
        let result = validate_hyperliquidity_seed_with_force(
            &input,
            |px| if px == input.start_price { start } else { end },
            || count += 1,
        );
        assert_eq!((result.is_ok(), count), (accepted, expected), "{result:?}");
    }
}
