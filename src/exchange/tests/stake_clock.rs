use exchange::clock::ExchangeTime;
use exchange::stake_requirement::{
    count_hip3_perp_dex_units, count_spot_quote_token_units, Hip3DexStakeEntry, Hip3StakeStateTag,
    SpotQuoteTokenStakeEntry, StakeClock,
};

#[test]
fn a_nanosecond_past_the_deadline_releases_both_kinds_of_stake() {
    // 2024 ordinal 1 and 184. The current date word includes the same year flags.
    let start = ExchangeTime::from_words([0xfd0016, 60, 500]).unwrap();
    let deadline = ExchangeTime::from_words([0xfd0b86, 60, 500]).unwrap();
    let later = ExchangeTime::from_words([0xfd0b86, 60, 501]).unwrap();
    assert_eq!(start.cooldown_deadline(), deadline);
    let spot = [SpotQuoteTokenStakeEntry {
        is_disabled: true,
        disabled_at_secs: Some(start),
    }];
    let hip3 = [Hip3DexStakeEntry {
        is_hip3: true,
        deployer: [1; 20],
        state_tag: Hip3StakeStateTag::DisabledPendingCooldown,
        disabled_at_secs: Some(start),
    }];
    for (now, units) in [(deadline, 1), (later, 0)] {
        assert_eq!(count_hip3_perp_dex_units([1; 20], now, false, &hip3), units);
        assert_eq!(count_hip3_perp_dex_units([1; 20], now, true, &hip3), 0);
        assert_eq!(count_spot_quote_token_units(now, &spot), units);
    }
}

#[test]
fn calendar_carry_and_static_maximum_are_distinct() {
    let negative = ExchangeTime::from_words([0xfffff5eb, 59, 1_000_000_123]).unwrap();
    assert_eq!(negative.cooldown_deadline().words(), [0xa84, 59, 123]);
    let max = ExchangeTime::MAX;
    assert_eq!(max.cooldown_deadline(), max);
    assert!(!max.past_cooldown(max));
    let later = ExchangeTime::from_words([0x7fffd6de, 86399, 1_000_000_000]).unwrap();
    assert!(later.past_cooldown(max));
    // Invalid ordinal, year flags, seconds and leap-second encoding.
    for words in [
        [0, 0, 0],
        [0xfd0017, 0, 0],
        [0xfd0016, 86400, 0],
        [0xfd0016, 58, 1_000_000_000],
    ] {
        assert!(ExchangeTime::from_words(words).is_none());
    }
}
