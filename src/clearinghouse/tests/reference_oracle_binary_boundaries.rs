//! Expectations derived from #115 FDE 0x366f900's scalar/SSE branch decisions.
//! No captured code is executed; helper internals and layout are outside this test.
use clearinghouse::reference_oracle::{
    evaluate_reference_oracle, ReferenceOraclePolicy, ReferenceOracleTracker,
};

fn optional<T: std::str::FromStr>(value: &str) -> Option<T> {
    if value == "none" {
        None
    } else {
        Some(value.parse().ok().expect("invalid fixture number"))
    }
}

#[test]
fn node115_static_reference_oracle_boundaries() {
    let cases = include_str!(
        "../../../research/work-items/RE-007-node115-reference-oracle-boundaries/cases.txt"
    );
    let mut count = 0;
    for (line, row) in cases.lines().enumerate().skip(1) {
        let c: Vec<_> = row.split_whitespace().collect();
        let threshold = f64::from_bits(c[3].parse().unwrap());
        let policy = match c[0] {
            "0" => ReferenceOraclePolicy::Active {
                max_diff: threshold,
                alert_enabled: true,
            },
            "1" => ReferenceOraclePolicy::Active {
                max_diff: threshold,
                alert_enabled: false,
            },
            "2" => ReferenceOraclePolicy::Passive {
                max_diff: threshold,
            },
            "3" => ReferenceOraclePolicy::Disabled,
            _ => panic!("invalid mode"),
        };
        let mut tracker = ReferenceOracleTracker {
            max_duration_secs: f64::from_bits(c[5].parse().unwrap()),
            first_violation_ns: Some(0),
            last_violation_ns: Some(0),
        };
        let result = evaluate_reference_oracle(
            policy,
            optional(c[1]),
            optional(c[2]),
            c[4].parse().unwrap(),
            &mut tracker,
        );
        assert_eq!(
            (result.flagged, result.alert_fired, result.tracker_cleared),
            (c[6] == "1", c[7] == "1", c[8] == "1"),
            "fixture line {}",
            line + 1
        );
        assert_eq!(
            (tracker.first_violation_ns, tracker.last_violation_ns),
            (optional(c[9]), optional(c[10])),
            "tracker line {}",
            line + 1
        );
        count += 1;
    }
    assert_eq!(count, 3024);
}
