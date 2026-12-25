use node115_fee_trial::*;
use std::collections::BTreeMap;
fn key(n: u64) -> Address {
    if n == 250 {
        return [0xff; 20];
    }
    if n == 251 {
        return [0xfe; 20];
    }
    let mut a = [0x77; 20];
    a[12..].copy_from_slice(&n.to_be_bytes());
    a
}
fn date(s: &str) -> Option<Date> {
    if s == "n" {
        None
    } else {
        Some(Date::from_ce_days(s.parse().unwrap()).unwrap())
    }
}
fn n(s: &str) -> u64 {
    s.parse().unwrap()
}
fn f(s: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(s, 16).unwrap())
}
fn fs<const N: usize>(s: &str) -> [f64; N] {
    s.split(',').map(f).collect::<Vec<_>>().try_into().unwrap()
}
fn rows<const N: usize>(s: &str) -> Vec<[f64; N]> {
    if s == "~" {
        vec![]
    } else {
        s.split(';').map(fs).collect()
    }
}
fn users(s: &str) -> BTreeMap<Address, User> {
    if s == "~" {
        return BTreeMap::new();
    }
    s.split(';')
        .map(|row| {
            let v: Vec<_> = row.split(':').collect();
            let custom = if v[2] == "n" {
                None
            } else {
                let a: Vec<_> = v[2].split(',').collect();
                Some(Trial {
                    active: core::array::from_fn(|i| f(a[i])),
                    volume: f(a[4]),
                    requested: core::array::from_fn(|i| f(a[5 + i])),
                    original: core::array::from_fn(|i| f(a[9 + i])),
                    end: date(a[13]),
                    tail: f(a[14]),
                })
            };
            (
                key(n(v[0])),
                User {
                    last_trial: date(v[1]),
                    custom,
                },
            )
        })
        .collect()
}
fn assert_users(actual: &BTreeMap<Address, User>, expected: &BTreeMap<Address, User>) {
    assert_eq!(actual, expected);
    for (key, user) in actual {
        if let Some(a) = &user.custom {
            let b = expected[key].custom.as_ref().unwrap();
            let all = |t: &Trial| {
                let mut v = t.active.to_vec();
                v.push(t.volume);
                v.extend(t.requested);
                v.extend(t.original);
                v.push(t.tail);
                v.into_iter().map(f64::to_bits).collect::<Vec<_>>()
            };
            assert_eq!(all(a), all(b));
        }
    }
}
#[test]
fn decimal_reference_bit_patterns() {
    let mut count = 0;
    for line in include_str!("decimals.tsv").lines() {
        let (s, b) = line.split_once('\t').unwrap();
        assert_eq!(short_decimal(s).unwrap().to_bits(), f(b).to_bits(), "{s}");
        count += 1;
    }
    assert_eq!(count, 16000);
}
#[test]
fn independent_state_reference() {
    let mut count = 0;
    for line in include_str!("states.tsv").lines() {
        let v: Vec<_> = line.split('\t').collect();
        let mut s = State {
            disabled: v[2].parse().unwrap(),
            default_rates: fs(v[3]),
            templates: rows(v[4]),
            alternatives: rows(v[5]),
            discounts: rows(v[6]),
            users: users(v[7]),
        };
        let before = s.clone();
        let fees: Vec<_> = v[8].split(',').collect();
        let affiliates: Vec<_> = if v[9] == "~" {
            vec![]
        } else {
            v[9].split(',').map(|x| key(n(x))).collect()
        };
        let expected = if v[10] == "overflow" {
            Outcome::DateOverflow
        } else {
            Outcome::Status(v[10].parse().unwrap())
        };
        assert_eq!(
            start(
                &mut s,
                key(n(v[1])),
                date(v[0]).unwrap(),
                fees.try_into().unwrap(),
                &affiliates
            ),
            expected,
            "case {count}"
        );
        assert_users(&s.users, &users(v[11]));
        let mut unchanged = before;
        unchanged.users = s.users.clone();
        assert_eq!(s, unchanged);
        count += 1;
    }
    assert_eq!(count, 4500);
}
fn state() -> State {
    State {
        disabled: 0,
        default_rates: [1.; 4],
        templates: vec![[0.; 4]],
        alternatives: vec![],
        discounts: vec![],
        users: BTreeMap::new(),
    }
}
#[test]
fn parsing_scope_and_error_order() {
    let mut s = state();
    let now = Date::from_ce_days(719163).unwrap();
    let long = "1".repeat(101);
    assert_eq!(
        start(&mut s, key(1), now, [&long, "0", "0", "0"], &[]),
        Outcome::Status(0x158)
    );
    assert_eq!(
        start(&mut s, key(1), now, ["1e-3", &long, "0", "0"], &[]),
        Outcome::Status(0x158)
    );
    s.disabled = 1;
    assert_eq!(
        start(&mut s, key(1), now, [&long; 4], &[]),
        Outcome::Status(0x14d)
    );
    for text in ["", "..1", "nan", " 1", "_10", "123456789012345678"] {
        assert!(short_decimal(text).is_none());
    }
    assert_eq!(short_decimal("-0.00").unwrap().to_bits(), 0);
}
#[test]
fn alternative_tier_requires_matching_primary_pair() {
    let now = Date::from_ce_days(719163).unwrap();
    let mut s = state();
    s.templates = vec![[0., 5., 0., 6.]];
    s.alternatives = vec![[999., 0.]];
    assert_eq!(
        start(&mut s, key(1), now, ["0"; 4], &[]),
        Outcome::Status(0x1a2)
    );
    let mut other = state();
    other.templates = vec![[1., 5., 0., 6.]];
    other.alternatives = s.alternatives;
    assert_eq!(
        start(&mut other, key(1), now, ["0"; 4], &[]),
        Outcome::Status(0x14a)
    );
}
#[test]
fn ninety_day_boundary_and_affiliate_override() {
    let mut s = state();
    let now = Date::from_ce_days(719163).unwrap();
    let last = Date::from_ce_days(719073).unwrap();
    s.users.insert(
        key(1),
        User {
            custom: None,
            last_trial: Some(last),
        },
    );
    s.users.insert(
        key(2),
        User {
            custom: None,
            last_trial: Some(now),
        },
    );
    assert_eq!(
        start(&mut s, key(1), now, ["0"; 4], &[key(2), key(2), key(1)]),
        Outcome::Status(0x1a2)
    );
    assert_eq!(s.users[&key(1)].custom, s.users[&key(2)].custom);
    assert_eq!(s.users[&key(1)].last_trial, Some(last));
    assert_eq!(s.users[&key(2)].last_trial, Some(now));
    assert_eq!(
        s.users[&key(1)]
            .custom
            .as_ref()
            .unwrap()
            .end
            .unwrap()
            .ce_days(),
        719177
    );
    assert_eq!(
        start(&mut s, key(1), now, ["0"; 4], &[]),
        Outcome::Status(0x149)
    );
}
#[test]
fn overflow_precedes_no_improvement_and_special_key_ignores_custom() {
    let mut s = state();
    s.default_rates = [0.; 4];
    let max = Date::from_ce_days(95745399).unwrap();
    assert_eq!(
        start(&mut s, key(1), max, ["0"; 4], &[]),
        Outcome::DateOverflow
    );
    let now = Date::from_ce_days(719163).unwrap();
    s.templates = vec![[-1.; 4]];
    s.users.insert(
        key(250),
        User {
            custom: Some(Trial {
                active: [9.; 4],
                volume: 77.,
                requested: [1.; 4],
                original: [2.; 4],
                end: Some(now),
                tail: 5.,
            }),
            last_trial: None,
        },
    );
    assert_eq!(
        start(&mut s, key(250), now, ["-1"; 4], &[]),
        Outcome::Status(0x1a2)
    );
    let t = s.users[&key(250)].custom.as_ref().unwrap();
    assert_eq!(t.original, [0.; 4]);
    assert_eq!((t.volume, t.tail), (0., 0.));
}

#[test]
fn short_rate_separators() {
    for (text, expected) in [
        (".5", 0.5_f64),
        ("-.0", 0.0),
        ("+.125", 0.125),
        ("-.2__5_", -0.25),
        ("1_.__25", 1.25),
        ("-1__2_.5_", -12.5),
        ("+1__2_", 12.0),
        ("-0___", 0.0),
        (".0000000000000001", 1e-16),
        ("1_______________2", 12.0),
    ] {
        assert_eq!(
            short_decimal(text).map(f64::to_bits),
            Some(expected.to_bits()),
            "{text}"
        );
    }
    for text in [
        ".",
        "+.",
        "-.",
        "._2",
        "+_1",
        "_0",
        "-._",
        "1_.2_.3",
        "1________________2",
    ] {
        assert_eq!(short_decimal(text), None, "{text}");
    }
}

#[test]
fn separated_rates_reach_later_failure_and_discount() {
    let mut s = state();
    let now = Date::from_ce_days(719163).unwrap();
    let long = "1".repeat(101);
    assert_eq!(
        start(&mut s, key(1), now, [".5", "-.2_5", "0_", &long], &[]),
        Outcome::Status(0x158)
    );
    assert!(s.users.is_empty());
    let fees = [".5", "-.2_5", "0_", "+0_.__125"];
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x14a)
    );
    assert!(s.users.is_empty());
    s.templates = vec![[0.5, -0.25, 0.0, 0.125]];
    s.discounts = vec![[0.0, 0.5]];
    assert_eq!(
        start(&mut s, key(1), now, fees, &[key(2)]),
        Outcome::Status(0x1a2)
    );
    for id in [1, 2] {
        let trial = s.users[&key(id)].custom.as_ref().unwrap();
        assert_eq!(trial.requested, s.templates[0]);
        assert_eq!(trial.active, [0.25, -0.25, 0.0, 0.0625]);
    }
}

#[test]
fn wide_integer_rates() {
    // At 2^64 the binary64 step is 4096. A tie rounds to even.
    for (text, bits) in [
        ("999999999999999999", 0x43abc16d674ec800),
        ("18446744073709549050", 0x43efffffffffffff),
        ("18446744073709551615", 0x43f0000000000000),
        ("18446744073709553664", 0x43f0000000000000),
        ("18446744073709553665", 0x43f0000000000001),
        ("39614081257132173194818486273", 0x45e0000000000001),
        ("79228162514264337593543950335", 0x45f0000000000000),
    ] {
        for sign in ["", "+", "-"] {
            let input = format!("{sign}{text}");
            let expected = bits | if sign == "-" { 1 << 63 } else { 0 };
            assert_eq!(
                rate_decimal(&input).map(f64::to_bits),
                Some(expected),
                "{input}"
            );
        }
    }
    for text in [
        "79228162514264337593543950336",
        "-79228162514264337593543950336",
        &"9".repeat(100),
    ] {
        assert_eq!(rate_decimal(text), None);
    }
    assert_eq!(rate_decimal("-00000000000000000__").unwrap().to_bits(), 0);
}

#[test]
fn wide_integer_admission_order() {
    let mut s = state();
    let now = Date::from_ce_days(719163).unwrap();
    let padded = format!("{}1", "0".repeat(99));
    let long = "9".repeat(101);
    let wide = "-18_446_744_073_709_551_616_";
    let fees = [&padded[..], wide, "0", "1"];
    assert_eq!(
        start(&mut s, key(1), now, [&padded, wide, "0", &long], &[]),
        Outcome::Status(0x158)
    );
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x14a)
    );
    assert!(s.users.is_empty());
    s.templates = vec![[1., -18446744073709551616., 0., 1.]];
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x1a2)
    );
    assert_eq!(
        s.users[&key(1)].custom.as_ref().unwrap().requested,
        s.templates[0]
    );
}

#[test]
fn fractional_rates_wide() {
    for (s, bits) in [
        ("0.10000000000000000", 0x3fb999999999999a),
        ("1844674407370955161.6", 0x43b999999999999a),
        ("7922816251426433759354395033.5", 0x45b999999999999a),
        ("7.9228162514264337593543950335", 0x401fb0f6be506019),
        (".0000000000000000000000000001", 0x3a1fb0f6be50601a),
        ("0.1234567890123456789012345678", 0x3fbf9add3746f660),
        ("1234567890123456.75", 0x43118b54f22aeb03),
        ("0.00000000000000000000001", 0x3b282db34012b252),
        ("0.0000000000000000000000000000", 0),
    ] {
        for sign in ["", "+", "-"] {
            let text = format!("{sign}{s}");
            let expected = if sign == "-" && bits != 0 {
                bits | (1 << 63)
            } else {
                bits
            };
            assert_eq!(
                rate_decimal(&text).map(f64::to_bits),
                Some(expected),
                "{text}"
            );
            assert_eq!(short_decimal(&text), None);
        }
    }
    for text in [
        "7922816251426433759354395033.6",
        "0.1234567890123456789012345678_",
        ".00000000000000000000000000001",
    ] {
        assert_eq!(rate_decimal(text), None);
    }
}

#[test]
fn fractional_rates_order() {
    let mut s = state();
    let now = Date::from_ce_days(719163).unwrap();
    let padded = format!("0.{}5", "_".repeat(97));
    let wide = "-0.2_500000000000000000000000000";
    let long = "1".repeat(101);
    let fees = [&padded[..], wide, "0", "1"];
    assert_eq!(
        start(&mut s, key(1), now, [&padded, wide, "0", &long], &[]),
        Outcome::Status(0x158)
    );
    assert!(s.users.is_empty());
    s.templates = vec![[0.5, -0.25, 0., 1.]];
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x1a2)
    );
    assert_eq!(
        s.users[&key(1)].custom.as_ref().unwrap().requested,
        s.templates[0]
    );
}

#[test]
fn fallback_status_by_lane() {
    let mut s = state();
    let now = Date::from_ce_days(719163).unwrap();
    for invalid in [
        "",
        "+",
        "-",
        "NaN",
        "-nAn",
        "+inf",
        "-INFINITY",
        "1e309",
        "1e",
        "0..1",
        " 0",
        "_12",
        "1_2e1",
        "é",
        "0.1234567890123456789012345678_",
    ] {
        for field in 0..4 {
            let mut fees = ["1_"; 4];
            fees[field] = invalid;
            assert_eq!(
                start(&mut s, key(1), now, fees, &[key(2)]),
                Outcome::Status(0xb0),
                "{field}: {invalid}"
            );
        }
    }
    assert!(s.users.is_empty());
}

#[test]
fn fallback_status_precedence() {
    let mut s = state();
    let now = Date::from_ce_days(719163).unwrap();
    let long = "x".repeat(101);
    let cases = [
        (["", &long[..], "1", "0"], Outcome::Status(0xb0)),
        ([&long, "", "1", "0"], Outcome::Status(0x158)),
        (["1", "1e2", "NaN", ""], Outcome::Status(0xb0)),
        (["1", "2", "-inf", "1e2"], Outcome::Status(0xb0)),
        (["1", "2", "3", "1e-500"], Outcome::Status(0x14a)),
    ];
    for (fees, expected) in cases {
        assert_eq!(start(&mut s, key(1), now, fees, &[]), expected);
    }
    s.disabled = 1;
    assert_eq!(
        start(&mut s, key(1), now, [""; 4], &[]),
        Outcome::Status(0x14d)
    );
    assert!(s.users.is_empty());
}

#[test]
fn integral_fallback_limits() {
    let now = Date::from_ce_days(719163).unwrap();
    let long = "0".repeat(101);
    for field in 0..4 {
        for bad in [
            "79228162514264355185729994752",
            "-79228162514264355185729994752",
            "1e29",
            "-1e308",
            "1.7976931348623157e308",
        ] {
            let mut s = state();
            let mut fees = ["0"; 4];
            fees[field] = bad;
            if field < 3 {
                fees[field + 1] = &long;
            }
            assert_eq!(
                start(&mut s, key(1), now, fees, &[]),
                Outcome::Status(0xb0),
                "{bad} {field}"
            );
            assert!(s.users.is_empty());
        }
    }
    let mut s = state();
    let prior = f64::from_bits(0x45ef_ffff_ffff_ffff);
    s.templates = vec![[prior, -prior, 100., 0.]];
    let fees = [
        "7.922816251426433e28",
        "-7.922816251426433e28",
        "1e2",
        "-1e-500",
    ];
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x1a2)
    );
    assert_eq!(
        s.users[&key(1)]
            .custom
            .as_ref()
            .unwrap()
            .requested
            .map(f64::to_bits),
        s.templates[0].map(f64::to_bits)
    );
}

#[test]
fn integral_fallback_truncation() {
    let now = Date::from_ce_days(719163).unwrap();
    let mut s = state();
    let limit = f64::from_bits(0x45f0_0000_0000_0000);
    s.templates = vec![[limit, -limit, limit, -limit]];
    let fees = [
        "79228162514264337593543950336",
        "-79228162514264337593543950336",
        "7.922816251426434e28",
        "-7.922816251426434e28",
    ];
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x1a2)
    );
    assert_eq!(
        s.users[&key(1)].custom.as_ref().unwrap().requested,
        s.templates[0]
    );
}

#[test]
fn fractional_fallback_bits() {
    let now = Date::from_ce_days(719163).unwrap();
    for (text, bits) in [
        ("1e-3", 0x3f50624dd2f1a9fc),
        ("-1e-3", 0xbf50624dd2f1a9fc),
        ("1e-28", 0x3a1fb0f6be50601a),
        ("9e-29", 0),
        ("9.9e-29", 0x3a1fb0f6be50601a),
        ("1.01e-28", 0x3a1fb0f6be50601a),
        ("5e-324", 0),
        ("-2.2250738585072014e-308", 0),
        ("1.2345678901234567e-1", 0x3fbf9add3746f661),
        ("3.141592653589793e0", 0x400921fb54442d18),
        ("4.5035996273704955e15", 0x4330000000000000),
        ("-1.25e-1", 0xbfc0000000000000),
        ("1.2345678901234567e-13", 0x3d415fffe541dec5),
        ("1.5555555555555555e-15", 0x3cdc05bbdabd3175),
        ("0.12345678901234567890123456789", 0x3fbf9add3746f661),
        ("1.0000000000000002e0", 0x3ff0000000000000),
    ] {
        for field in 0..4 {
            let mut s = state();
            let mut fees = ["0"; 4];
            fees[field] = text;
            s.templates[0][field] = f64::from_bits(bits);
            assert_eq!(
                start(&mut s, key(1), now, fees, &[]),
                Outcome::Status(0x1a2),
                "{text} {field}"
            );
            assert_eq!(
                s.users[&key(1)].custom.as_ref().unwrap().requested[field].to_bits(),
                bits,
                "{text} {field}"
            );
        }
    }
}

#[test]
fn fractional_fallback_selection() {
    let now = Date::from_ce_days(719163).unwrap();
    let mut s = state();
    let text = "1.2345678901234567e-1";
    s.templates[0][0] = text.parse().unwrap();
    let fees = [text, "0", "0", "0"];
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x14a)
    );
    assert!(s.users.is_empty());
    s.templates[0][0] = f64::from_bits(0x3fbf9add3746f661);
    s.discounts.push([0., 0.5]);
    assert_eq!(
        start(&mut s, key(1), now, fees, &[]),
        Outcome::Status(0x1a2)
    );
    assert_eq!(
        s.users[&key(1)].custom.as_ref().unwrap().active[0].to_bits(),
        0x3faf9add3746f661
    );
}
