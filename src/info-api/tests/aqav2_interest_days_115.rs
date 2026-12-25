//! RE-012-i11361-interest-reply. Compare typed days to complete response
//! bytes from the #115 state projection and JSON writer, without any I/O.

use info_api::response::extended::{
    aqav2_interest_history_json, aqav2_interest_rows, Aqav2InterestDay,
};
use node115_date_time_display::Date;

fn expected(name: &str) -> &'static str {
    include_str!("../../../research/work-items/RE-012-i11361-interest-reply/bodies.tsv")
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .find_map(|(key, body)| (key == name).then_some(body))
        .unwrap()
}

fn day(
    year: i32,
    ordinal: u16,
    supply: u64,
    rate: f64,
    interest: u64,
    active: bool,
) -> Aqav2InterestDay {
    Aqav2InterestDay {
        date: Date::new(year, ordinal).unwrap(),
        usdc_supply_wei: supply,
        effective_rate: rate,
        interest_wei: interest,
        active,
    }
}

fn render(decimals: u8, days: &[Aqav2InterestDay]) -> String {
    aqav2_interest_history_json(Some(&aqav2_interest_rows(decimals, days)))
}

#[test]
fn units_apply_to_balances_and_leave_the_rate_alone() {
    assert_eq!(aqav2_interest_history_json(None), expected("absent"));
    assert_eq!(render(6, &[]), expected("empty"));
    let example = day(2024, 69, 5_000_000_000_000, 0.045, 616_430_000, true);
    assert_eq!(render(6, &[example]), expected("example"));
    assert_eq!(render(6, &[example]), expected("timed"));

    let tie = day(
        2024,
        60,
        1_500_000_000_000_000,
        0.04,
        500_000_000_000_000,
        true,
    );
    assert_eq!(render(25, &[tie]), expected("rounding"));
    // A single rounding to a decimal power changes the last digit on the wire.
    assert_ne!(
        aqav2_interest_rows(25, &[tie])[0].usdc_supply,
        info_api::response::wire_amount(tie.usdc_supply_wei as f64 / 1e25)
    );
    let tiny = day(2024, 1, u64::MAX, -0.0, u64::MAX, false);
    assert_eq!(render(255, &[tiny]), expected("tiny"));
}

#[test]
fn chronological_keys_precede_text_rendering_and_large_unsigned_values_round_to_f64() {
    let dates = [
        day(10000, 1, 1, -0.0, 0, false),
        day(0, 1, u64::MAX, 0.125, 1 << 63, true),
        day(-1, 365, (1 << 53) + 1, 1.0, 17, false),
    ];
    assert_eq!(render(0, &dates), expected("years"));
}

#[test]
fn last_value_wins_across_a_wrapped_day_map() {
    let days = [
        day(2024, 61, 19, 0.25, 42, true),
        day(2024, 60, 2_000_000, 0.125, 300, false),
        day(2024, 61, 10_000_001, 0.5, 4, false),
    ];
    let pair = render(6, &days[..2]);
    assert_eq!(pair, expected("pair"));
    for changed in [
        "flip-2343e4e",
        "flip-234410f",
        "flip-2343e61",
        "flip-2343e3e",
        "flip-26d1e44",
    ] {
        assert_ne!(pair, expected(changed));
    }
    assert_eq!(render(6, &days), expected("wrapped"));
}

#[test]
fn sort_and_storage_thresholds_preserve_the_complete_history() {
    let mut days: Vec<_> = (0..65u16)
        .map(|i| {
            day(
                2024,
                i + 1,
                u64::from(i),
                0.125,
                u64::from(2 * i),
                i % 2 != 0,
            )
        })
        .collect();
    for n in [20, 21, 64, 65] {
        let mut reversed = days[..n].to_vec();
        reversed.reverse();
        assert_eq!(render(8, &reversed), expected(&format!("ring-{n}")));
    }
    assert_eq!(render(8, &days), expected("tree-65"));
    days.insert(0, day(2024, 61, 19, 0.25, 42, true));
    assert_eq!(render(8, &days), expected("duplicate-66"));
}
