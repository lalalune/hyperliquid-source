use node115_funding_rate::Config;
use node115_funding_read_reset::{
    distribute_to, CollectedPremium, DistributionStop, FundingBatch, KeyFault, PairMismatch, Row,
    SampleInterval,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU64,
};

fn empty_config<'a>(m: &'a BTreeMap<u64, f64>) -> Config<'a> {
    Config {
        baselines: m,
        correction_bounds: m,
        default_correction_bound: 0.0,
        multipliers: m,
    }
}

#[test]
fn sample_interval_clamps_negative_and_advances_monotonically() {
    let mut interval = SampleInterval {
        milliseconds: NonZeroU64::new(5_000).unwrap(),
        last_bucket: 0,
    };
    assert!(!interval.begin(i64::MIN));
    assert!(!interval.begin(-1));
    assert!(!interval.begin(4_999));
    assert_eq!(interval.last_bucket, 0);

    assert!(interval.begin(5_000));
    assert_eq!(interval.last_bucket, 1);
    assert!(!interval.begin(9_999));
    assert!(interval.begin(i64::MAX));
    assert_eq!(interval.last_bucket, (i64::MAX as u64) / 5_000);
}

#[test]
fn apply_premiums_handles_tags_stop_sentinel_and_auxiliary() {
    let mut row = Row {
        group_word: 0,
        item_count: 1,
        samples: BTreeMap::new(),
    };
    let mut aux = BTreeMap::new();
    let p0 = CollectedPremium::from_result(1, 0, Some(-0.0));
    let p1 = CollectedPremium::from_result(2, 0xdead_beef, None);
    let stop = CollectedPremium {
        key: 3,
        tag: 2,
        word: 0,
    };
    let after_stop = CollectedPremium::from_result(4, 0, Some(1.5));
    row.apply_premiums(&[p0, p1, stop, after_stop], Some(&mut aux));

    assert_eq!(row.samples.len(), 1);
    assert_eq!(row.samples[&1][0].to_bits(), (-0.0f64).to_bits());
    assert_eq!(aux.get(&2), Some(&0xdead_beef));
    assert!(!row.samples.contains_key(&4));
}

#[test]
fn read_into_reports_multiply_and_add_key_faults_preserving_prior_reads() {
    let empty = BTreeMap::new();
    let mut batch = FundingBatch::default();
    let rows_mul = [
        Row {
            group_word: 0,
            item_count: 1,
            samples: BTreeMap::from([(0, vec![0.08])]),
        },
        Row {
            group_word: (u64::MAX / 10_000) + 1,
            item_count: 1,
            samples: BTreeMap::new(),
        },
    ];
    let err = batch
        .read_into(
            &rows_mul,
            &[empty_config(&empty), empty_config(&empty)],
            &[BTreeSet::new(), BTreeSet::new()],
        )
        .unwrap_err();
    assert_eq!(err, KeyFault::Multiply { row: 1 });
    assert!(batch.rates.contains_key(&0));

    let max_group = u64::MAX / 10_000;
    let rem = u64::MAX - max_group * 10_000;
    let mut batch2 = FundingBatch::default();
    let rows_add = [Row {
        group_word: max_group,
        item_count: rem + 2,
        samples: BTreeMap::new(),
    }];
    let err2 = batch2
        .read_into(&rows_add, &[empty_config(&empty)], &[BTreeSet::new()])
        .unwrap_err();
    assert_eq!(
        err2,
        KeyFault::Add {
            row: 0,
            index: rem + 1,
        }
    );
}

#[test]
fn distribute_to_reports_mismatches_and_preserves_failing_row_samples() {
    let empty = BTreeMap::new();
    let mut rows = [
        Row {
            group_word: 0,
            item_count: 1,
            samples: BTreeMap::from([(0, vec![0.02])]),
        },
        Row {
            group_word: 1,
            item_count: 1,
            samples: BTreeMap::from([(10_000, vec![0.04])]),
        },
        Row {
            group_word: 2,
            item_count: 1,
            samples: BTreeMap::from([(20_000, vec![0.06])]),
        },
    ];
    let mut ledgers = [0u64, 0u64];
    let mut mismatches = Vec::new();
    let res = distribute_to(
        &mut rows,
        &[empty_config(&empty), empty_config(&empty)],
        &[BTreeSet::new(), BTreeSet::new()],
        &mut ledgers,
        |m| mismatches.push(m),
        |idx, ledger, rates| {
            *ledger = rates.len() as u64;
            if idx == 1 {
                Err("boom")
            } else {
                Ok(())
            }
        },
    );
    assert_eq!(mismatches, vec![PairMismatch::BeforeRead, PairMismatch::BeforeSettlement]);
    assert_eq!(res, Err(DistributionStop::Settlement { row: 1, error: "boom" }));
    assert!(rows[0].samples[&0].is_empty()); // row 0 settled and reset
    assert_eq!(rows[1].samples[&10_000], vec![0.04]); // row 1 failed, NOT reset
    assert_eq!(rows[2].samples[&20_000], vec![0.06]); // unpaired row untouched
}
