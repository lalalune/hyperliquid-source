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
