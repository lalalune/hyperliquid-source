use node115_db::db_hub::snapshot_key::format_snapshot_key;
use node115_numeric_selector::{Selector, project};
#[test]
fn boundary_spellings_and_unsigned_maximum() {
    for (input, want) in [
        (0, "PURR/USDC"),
        (1, "@1"),
        (99_999_999, "@99999999"),
        (100_000_000, "#0"),
        (100_000_001, "#1"),
        (u64::MAX, "#18446744073609551615"),
    ] {
        assert_eq!(format_snapshot_key(input).as_bytes(), want.as_bytes());
    }
}
#[test]
fn canonical_output_round_trips_through_the_separate_parser() {
    let mut inputs: Vec<u64> = (0..20_100).collect();
    for power in 0..20 {
        let p = 10u64.pow(power);
        for n in [p - 1, p, p + 1] {
            inputs.push(n);
            inputs.push(n + 100_000_000);
        }
    }
    inputs.extend([99_999_999, 100_000_000, 100_000_001, u64::MAX - 1, u64::MAX]);
    for n in inputs {
        let key = format_snapshot_key(n);
        let reference = match n {
            0 => "PURR/USDC".to_string(),
            1..100_000_000 => format!("@{n}"),
            _ => format!("#{}", n - 100_000_000),
        };
        assert_eq!(key.as_bytes(), reference.as_bytes());
        assert_eq!(project(key.as_bytes()), Selector::Numeric(n));
    }
}
