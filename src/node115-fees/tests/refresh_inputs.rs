use node115_assets::qtys::RecordingOverflowSink;
use node115_fees::daily_lanes::DailyVolumes;
use node115_fees::rate_selection_triplets::{FeeSelectionRequest, PackedNaiveDate};
use node115_fees::selection::driver::{FeeClock, RefreshInputs, SupplyLookup};

#[test]
fn interpreted_driver_and_worker_arguments() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/refresh-inputs/cases.txt"
    );
    let amounts = [
        (2, 101),
        (4, 0),
        (10, 103),
        (12, 104),
        (18, 105),
        (u64::MAX, 106),
    ]
    .into();
    let spot = DailyVolumes::Ring([(0xfc76df, (17, 900))].into());
    let previous = FeeClock {
        date: PackedNaiveDate(0xfc76df),
        seconds_of_day: 0,
    };
    let current = FeeClock {
        date: PackedNaiveDate(0xfc8011),
        seconds_of_day: 60,
    };
    let mut counts = [0; 3];
    for line in cases.lines().filter(|l| !l.starts_with('#')) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let [kind, tag, key, mode, day, volume, amount] = fields[..] else {
            panic!("{line}")
        };
        let variant = match kind {
            "tree" => 0,
            "wrap" => 1,
            "linear" => 2,
            _ => panic!("{kind}"),
        };
        counts[variant] += 1;
        let lookup = SupplyLookup {
            tag: tag.parse().unwrap(),
            key: key.parse().unwrap(),
            amounts: &amounts,
        };
        let inputs = RefreshInputs::prepare(
            current,
            previous,
            mode.parse().unwrap(),
            lookup,
            true,
            &spot,
            [],
            &mut RecordingOverflowSink::default(),
        )
        .unwrap()
        .unwrap();
        for user in [[3; 20], [9; 20]] {
            assert_eq!(
                inputs.for_user(user),
                FeeSelectionRequest {
                    user,
                    trial_today: day.parse().unwrap(),
                    exchange_lane0: volume.parse().unwrap(),
                    supply: if amount == "-" {
                        None
                    } else {
                        Some(amount.parse().unwrap())
                    },
                },
                "{line}"
            );
        }
    }
    assert_eq!(counts, [24; 3]);
}
