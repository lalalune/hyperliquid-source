//! Native #115 instruction fixtures produced by the netting-fees packet.
use super::*;
use crate::sub_accounts::AccountSettings;
use crate::vault::netting::Fees;

#[test]
fn netting_fee_records_match_the_interpreted_no_builder_path() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-010-node115-netting-fees/quotes.tsv"
    );
    let input = std::fs::read_to_string(path).unwrap();
    let mut count = 0;
    for (case, text) in input.lines().enumerate() {
        let row = text.split_whitespace().collect::<Vec<_>>();
        assert_eq!(row.len(), 25);
        let n = |i: usize| row[i].parse::<u64>().unwrap();
        let f = |i: usize| row[i].parse::<f64>().unwrap();
        let user = [n(0) as u8; 20];
        let other = [n(1) as u8; 20];
        let mut overrides = crate::sub_accounts::SubAccounts::default();
        overrides.default_rates = [f(7), f(8), 0., 0.];
        if n(6) != 0 {
            let data = [0., 0., 0., 0., f(9), f(10), 0., 0.];
            overrides.settings.insert(
                user,
                AccountSettings {
                    rates: [f(7), f(8), 0., 0., f(11)],
                    factor: f(13),
                    extra: (n(6) == 2).then_some((NonZeroU32::new(1).unwrap(), data)),
                },
            );
        }
        if other != user {
            overrides.settings.insert(
                other,
                AccountSettings {
                    rates: [0., 0., 0., 0., f(12)],
                    ..Default::default()
                },
            );
        }
        let mut volumes = BTreeMap::from([(0, n(3))]);
        if n(3) == u64::MAX {
            volumes.insert(1, 1);
        }
        let quotes = Quotes {
            parameters: &Parameters {
                discounts: vec![[0.5, 0.125], [1., 0.25], [2., 0.375]],
                referral_discount: f(14),
                referrer_keep: f(15),
                ..Default::default()
            },
            accounts: &overrides,
            mode: n(5) as u8,
            volumes: &BTreeMap::from([(user, volumes)]),
            referred: &BTreeMap::from([(
                user,
                crate::set_referrer::User {
                    referrer: (n(1) != 0).then_some(other),
                },
            )]),
        };
        let actual = quotes.quote(
            user,
            n(2),
            n(4) == 1,
            Scale {
                multiplier: f(16),
                reduced: n(17) == 1,
            },
        );
        let expected = Fees {
            debit: n(18),
            rebate: n(19),
            trial: n(20),
            distribution: [row[21].parse().unwrap(), row[22].parse().unwrap()],
            referral: (n(23) != 0).then_some((other, n(24))),
        };
        assert_eq!(actual, expected, "case {case}, {text}");
        count += 1;
    }
    assert_eq!(count, 1536);
}

#[test]
fn netting_fee_records_match_the_interpreted_builder_path() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-010-node115-netting-fees/builder_quotes.tsv"
    );
    let input = std::fs::read_to_string(path).unwrap();
    let mut count = 0;
    for (case, text) in input.lines().enumerate() {
        let row = text.split_whitespace().collect::<Vec<_>>();
        assert_eq!(row.len(), 30);
        let n = |i: usize| row[i].parse::<u64>().unwrap();
        let f = |i: usize| row[i].parse::<f64>().unwrap();
        let user = [n(0) as u8; 20];
        let other = [n(1) as u8; 20];
        let builder_address = [8; 20];
        let mut overrides = crate::sub_accounts::SubAccounts::default();
        overrides.default_rates = [f(7), f(8), 0., 0.];
        if n(6) != 0 {
            let data = [0., 0., 0., 0., f(9), f(10), 0., 0.];
            overrides.settings.insert(
                user,
                AccountSettings {
                    rates: [f(7), f(8), 0., 0., f(11)],
                    factor: f(13),
                    extra: (n(6) == 2).then_some((NonZeroU32::new(1).unwrap(), data)),
                },
            );
        }
        for (address, level) in [(other, f(12)), (builder_address, f(20))] {
            if address != user {
                overrides.settings.insert(
                    address,
                    AccountSettings {
                        rates: [0., 0., 0., 0., level],
                        ..Default::default()
                    },
                );
            }
        }
        let mut volumes = BTreeMap::from([(0, n(3))]);
        if n(3) == u64::MAX {
            volumes.insert(1, 1);
        }
        let quotes = Quotes {
            parameters: &Parameters {
                discounts: vec![[0.5, 0.125], [1., 0.25], [2., 0.375]],
                referral_discount: f(14),
                referrer_keep: f(15),
                ..Default::default()
            },
            accounts: &overrides,
            mode: n(5) as u8,
            volumes: &BTreeMap::from([(user, volumes)]),
            referred: &BTreeMap::from([(
                user,
                crate::set_referrer::User {
                    referrer: (n(1) != 0).then_some(other),
                },
            )]),
        };
        let builder = action_wire::user::orders::Builder {
            builder: builder_address,
            fee: n(19),
            shares: vec![],
        };
        let (actual, builder_amount) = quotes.quote_with_builder(
            user,
            n(2),
            n(4) == 1,
            Market::Perp(Scale {
                multiplier: f(16),
                reduced: n(17) == 1,
            }),
            (n(18) != 0).then_some(&builder),
        );
        let expected = Fees {
            debit: n(21),
            rebate: n(22),
            trial: n(23),
            distribution: [row[24].parse().unwrap(), row[25].parse().unwrap()],
            referral: (n(26) != 0).then_some((other, n(27))),
        };
        let expected_builder = (n(28) != 0).then(|| row[29].parse::<u64>().unwrap());
        assert_eq!(actual, expected, "case {case}, {text}");
        assert_eq!(
            builder_amount, expected_builder,
            "builder case {case}, {text}"
        );
        count += 1;
    }
    assert_eq!(count, 768);
}

/// RE-004-i3913-quote-residual-paths: the paths of 0x3c15ba0 the two corpora
/// above do not reach (absent scale option, nonempty shares, clamps, saturation).
#[test]
fn quote_residual_paths_match_the_interpreted_target() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-004-i3913-quote-residual-paths/residual.tsv"
    );
    let input = std::fs::read_to_string(path).unwrap();
    let (mut returns, mut stops, mut reports) = (0, 0, 0);
    for (case, text) in input.lines().enumerate() {
        let row = text.split('\t').collect::<Vec<_>>();
        if row[25] == "stop" {
            // Diverging cases: a negative notional fails the conversion, and a
            // share clone that cannot be allocated. The Rust quote takes u64.
            assert_eq!(row.len(), 30, "case {case}");
            let negative = row[2].starts_with('-');
            assert_eq!(row[26] == "unwrap_failed", negative, "case {case}");
            stops += 1;
            continue;
        }
        assert_eq!(row.len(), 36, "case {case}");
        let n = |i: usize| row[i].parse::<u64>().unwrap();
        let f = |i: usize| row[i].parse::<f64>().unwrap();
        let user = [n(0) as u8; 20];
        let other = [n(1) as u8; 20];
        let builder_address = [8; 20];
        let mut overrides = crate::sub_accounts::SubAccounts::default();
        overrides.default_rates = [f(7), f(8), 0., 0.];
        if n(6) != 0 {
            let data = [0., 0., 0., 0., f(9), f(10), 0., 0.];
            overrides.settings.insert(
                user,
                AccountSettings {
                    rates: [f(7), f(8), 0., 0., f(11)],
                    factor: f(13),
                    extra: (n(6) == 2).then_some((NonZeroU32::new(1).unwrap(), data)),
                },
            );
        }
        for (address, level) in [(other, f(12)), (builder_address, f(20))] {
            if address != user {
                overrides.settings.insert(
                    address,
                    AccountSettings {
                        rates: [0., 0., 0., 0., level],
                        ..Default::default()
                    },
                );
            }
        }
        let mut volumes = BTreeMap::from([(0, n(3))]);
        if n(3) == u64::MAX {
            volumes.insert(1, 1);
        }
        let quotes = Quotes {
            parameters: &Parameters {
                discounts: vec![[0.5, 0.125], [1., 0.25], [2., 0.375]],
                referral_discount: f(14),
                referrer_keep: f(15),
                ..Default::default()
            },
            accounts: &overrides,
            mode: n(5) as u8,
            volumes: &BTreeMap::from([(user, volumes)]),
            referred: &BTreeMap::from([(
                user,
                crate::set_referrer::User {
                    referrer: (n(1) != 0).then_some(other),
                },
            )]),
        };
        let shares = (0..n(22))
            .map(|i| action_wire::user::orders::BuilderShare {
                builder: [0x20 + i as u8; 20],
                share: 1000 + i,
            })
            .collect::<Vec<_>>();
        let builder = action_wire::user::orders::Builder {
            builder: builder_address,
            fee: n(19),
            shares: shares.clone(),
        };
        // An absent scale option (input +0 = 0) reads neither the scale word
        // nor anything but the reduced byte, which a zero multiplier models.
        let multiplier = if n(21) == 0 { 0. } else { f(16) };
        let (actual, builder_amount) = quotes.quote_with_builder(
            user,
            n(2),
            n(4) == 1,
            Market::Perp(Scale {
                multiplier,
                reduced: n(17) == 1,
            }),
            (n(18) != 0).then_some(&builder),
        );
        let expected = Fees {
            debit: n(25),
            rebate: n(26),
            trial: n(27),
            distribution: [row[28].parse().unwrap(), row[29].parse().unwrap()],
            referral: (n(30) != 0).then_some((other, n(31))),
        };
        let expected_builder = (n(32) != 0).then(|| n(33));
        assert_eq!(actual, expected, "case {case}, {text}");
        assert_eq!(
            builder_amount, expected_builder,
            "builder case {case}, {text}"
        );
        // The target clones the share list byte for byte and the quote reads no
        // share; the Rust builder is borrowed and left unchanged.
        if n(18) != 0 {
            assert_eq!(row[34], "1", "case {case}");
            assert_eq!(builder.shares, shares);
        }
        // Overflow reports. 0x3c165df (qtys/mod.rs:833) fires when the debit
        // carries out of u64 and saturates. 0x3c165a3 (qtys/impl_ntl.rs:70)
        // fires when the residual subtraction overflows; without a builder the
        // remaining fee is recoverable from the outputs, so check it exactly.
        let mut expected_reports = Vec::new();
        if n(18) != 0 && actual.debit == u64::MAX {
            expected_reports.push("0:64765d0");
        }
        if n(18) == 0 {
            let fee = if actual.rebate != 0 {
                (actual.rebate as i128).wrapping_neg()
            } else {
                i128::from(actual.debit - actual.trial)
            };
            let referral = actual.referral.map_or(0, |(_, amount)| i128::from(amount));
            let remaining = i64::try_from(fee - referral).unwrap();
            if remaining.checked_sub(actual.distribution[0]).is_none() {
                expected_reports.push("0:64935f8");
            }
        }
        let recorded = if row[35] == "-" {
            vec![]
        } else {
            row[35].split(',').collect()
        };
        assert_eq!(recorded, expected_reports, "reports case {case}, {text}");
        reports += recorded.len();
        returns += 1;
    }
    assert_eq!((returns, stops), (34, 7));
    assert_eq!(reports, 6);
}

/// RE-004-i3913-quote-volume-trees: the same quote with the user volume window
/// laid out as a wrapped deque, a B-tree of height 0 or 1, or empty.
#[test]
fn quote_volume_window_layouts_match_the_interpreted_target() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../research/work-items/RE-004-i3913-quote-volume-trees/trees.tsv"
    );
    let input = std::fs::read_to_string(path).unwrap();
    let (mut returns, mut panics, mut reported) = (0, 0, 0);
    for (case, text) in input.lines().enumerate() {
        let row = text.split('\t').collect::<Vec<_>>();
        if row[24] == "panic" {
            // A stored tree length above the row count runs the step past the
            // last leaf (navigate.rs:534). Rust maps have no such state.
            assert_eq!((row.len(), row[20], row[25]), (26, "tree+1", "646ebd8"));
            panics += 1;
            continue;
        }
        assert_eq!(row.len(), 34, "case {case}");
        let n = |i: usize| row[i].parse::<u64>().unwrap();
        let f = |i: usize| row[i].parse::<f64>().unwrap();
        let user = [n(0) as u8; 20];
        let other = [n(1) as u8; 20];
        let builder_address = [8; 20];
        let mut overrides = crate::sub_accounts::SubAccounts::default();
        overrides.default_rates = [f(6), f(7), 0., 0.];
        if n(5) != 0 {
            let data = [0., 0., 0., 0., f(8), f(9), 0., 0.];
            overrides.settings.insert(
                user,
                AccountSettings {
                    rates: [f(6), f(7), 0., 0., f(10)],
                    factor: f(12),
                    extra: (n(5) == 2).then_some((NonZeroU32::new(1).unwrap(), data)),
                },
            );
        }
        let mut known = vec![(other, f(11))];
        if n(22) == 1 {
            known.push((builder_address, f(19)));
        }
        for (address, level) in known {
            if address != user {
                overrides.settings.insert(
                    address,
                    AccountSettings {
                        rates: [0., 0., 0., 0., level],
                        ..Default::default()
                    },
                );
            }
        }
        // The layout (row[20]) is not an input of the model: one map of days.
        let volumes = if row[21] == "-" {
            BTreeMap::new()
        } else {
            row[21]
                .split(',')
                .enumerate()
                .map(|(i, amount)| (20_000 + i as u64, amount.parse::<u64>().unwrap()))
                .collect()
        };
        let overflows = volumes
            .values()
            .try_fold(0u64, |sum, amount| sum.checked_add(*amount))
            .is_none();
        let first = if n(23) == 1 { 0. } else { 0.125 };
        let quotes = Quotes {
            parameters: &Parameters {
                discounts: vec![[0.5, first], [1., 0.25], [2., 0.375]],
                referral_discount: f(13),
                referrer_keep: f(14),
                ..Default::default()
            },
            accounts: &overrides,
            mode: n(4) as u8,
            volumes: &BTreeMap::from([(user, volumes)]),
            referred: &BTreeMap::from([(
                user,
                crate::set_referrer::User {
                    referrer: (n(1) != 0).then_some(other),
                },
            )]),
        };
        let builder = action_wire::user::orders::Builder {
            builder: builder_address,
            fee: n(18),
            shares: vec![],
        };
        let (actual, builder_amount) = quotes.quote_with_builder(
            user,
            n(2),
            n(3) == 1,
            Market::Perp(Scale {
                multiplier: f(15),
                reduced: n(16) == 1,
            }),
            (n(17) != 0).then_some(&builder),
        );
        let expected = Fees {
            debit: n(24),
            rebate: n(25),
            trial: n(26),
            distribution: [row[27].parse().unwrap(), row[28].parse().unwrap()],
            referral: (n(29) != 0).then_some((other, n(30))),
        };
        assert_eq!(actual, expected, "case {case}, {text}");
        assert_eq!(
            builder_amount,
            (n(31) != 0).then(|| n(32)),
            "builder case {case}, {text}"
        );
        // Each helper reports (qtys/impl_ntl.rs:682) when its sum of the window
        // saturates; Rust saturates the same sum without a report.
        assert_eq!(row[33] != "-", overflows, "reports case {case}, {text}");
        if overflows {
            assert!(row[33].split(',').all(|location| location == "646e990"));
            reported += 1;
        }
        returns += 1;
    }
    assert_eq!((returns, panics, reported), (71, 2, 12));
}
