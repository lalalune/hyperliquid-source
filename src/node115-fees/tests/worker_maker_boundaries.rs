use node115_fees::rate_selection_triplets::{
    FeeSelectionContext, PackedNaiveDate, RecordingTripletOverflows,
};
use node115_fees::selection::{MmRow, driver::RefreshInputs};

#[test]
fn maker_boundary_groups_match_worker_through_wrapped_spot_reader() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/worker-maker-boundaries/cases.txt"
    );
    let user = [0x11; 20];
    let mut row = [0; 96];
    row[72..92].copy_from_slice(&user);
    let mut context = FeeSelectionContext {
        window_today: 0xfc8011,
        base_rates: [0.00045, 0.00015, 0.0007, 0.0004],
        mm_rows: vec![
            MmRow {
                maker_fraction_cutoff: 0.001,
                add: -1e-6,
            },
            MmRow {
                maker_fraction_cutoff: 0.005,
                add: -1e-5,
            },
        ],
        ..Default::default()
    };
    let mut counts = [0; 2];
    for line in cases.lines().filter(|line| !line.starts_with('#')) {
        let mut fields = line.split_whitespace();
        let exchange_lane0 = fields.next().unwrap().parse().unwrap();
        let maker = fields.next().unwrap().parse().unwrap();
        context.spot_volumes.insert(
            user,
            [
                (0xfc76df, (maker, 10_000_000)),
                (context.window_today, (99_999_999, 0)),
            ]
            .into(),
        );
        let inputs = RefreshInputs {
            today: PackedNaiveDate(context.window_today),
            exchange_lane0,
            supply: None,
        };
        let mut sink = RecordingTripletOverflows::default();
        let groups = inputs.select_batch(&[row], &context, &mut sink).unwrap();
        assert!(sink.0.is_empty(), "{line}");
        let expected: Vec<_> = fields.collect();
        if expected == ["-"] {
            assert!(groups.is_empty(), "{line}");
            counts[0] += 1;
            continue;
        }
        let [group] = &groups[..] else {
            panic!("{line}")
        };
        let [record] = &group.records[..] else {
            panic!("{line}")
        };
        assert_eq!((group.owner, record.user), (user, user));
        let mut actual = vec![u64::from(record.tag), u64::from(record.day)];
        actual.extend(record.state.rates.map(f64::to_bits));
        actual.extend([record.state.level.to_bits(), record.state.factor.to_bits()]);
        assert_eq!(
            actual,
            expected
                .iter()
                .map(|v| v.parse::<u64>().unwrap())
                .collect::<Vec<_>>(),
            "{line}"
        );
        counts[1] += 1;
    }
    assert_eq!(counts, [9, 27]);
}
