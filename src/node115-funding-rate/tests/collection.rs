use collection::{AssetGroup, FundingState, KeyOverflow, collect_rates};
use node115_funding_rate::Config;
#[path = "../collection.rs"]
mod collection;
use std::collections::{BTreeMap, BTreeSet};

fn state<'a>(
    samples: &'a BTreeMap<u64, Vec<f64>>,
    defaults: &'a BTreeMap<u64, f64>,
) -> FundingState<'a> {
    FundingState {
        samples,
        config: Config {
            baselines: defaults,
            correction_bounds: defaults,
            default_correction_bound: 0.0,
            multipliers: defaults,
        },
    }
}

#[test]
fn paired_prefix_replacement_and_absent_routes() {
    let excluded = BTreeSet::from([1]);
    let group = |group_id, asset_count| AssetGroup {
        group_id,
        asset_count,
        excluded_from_missing: &excluded,
    };
    let defaults = BTreeMap::new();
    let first = BTreeMap::from([(0, vec![]), (2, vec![1.0]), (3, vec![f64::NAN])]);
    let second = BTreeMap::from([(10_000, vec![-1.0])]);
    let states = [
        state(&first, &defaults),
        state(&second, &defaults),
        state(&second, &defaults),
    ];
    let groups = [group(0, 4), group(1, 2), group(0, 1), group(u64::MAX, 1)];
    let shorter = collect_rates(&groups[..2], &states).unwrap();
    assert_eq!(shorter.missing, [0]);
    assert_eq!(shorter.rates[&10_000], -0.005);
    let result = collect_rates(&groups, &states).unwrap();
    assert_eq!(result.missing, [0, 0]);
    assert_eq!(result.rates.len(), 6);
    for key in [0, 1, 10_001] {
        assert_eq!(result.rates[&key].to_bits(), 0);
    }
    assert_eq!(result.rates[&2], 0.005);
    assert!(result.rates[&3].is_nan());
    assert_eq!(result.rates[&10_000], -0.005);
    assert!(collect_rates(&[], &states).unwrap().rates.is_empty());
    assert!(collect_rates(&groups, &[]).unwrap().rates.is_empty());

    // The inner loop has no 10,000-iteration cap. A later row can
    // replace a missing value, without changing the missing list.
    let boundary = [group(0, 10_001), group(1, 1)];
    let before = collect_rates(&boundary[..1], &states).unwrap();
    assert_eq!(before.missing.last(), Some(&9_999));
    assert_eq!(before.rates[&10_000].to_bits(), 0);
    let after = collect_rates(&boundary, &states[..2]).unwrap();
    assert_eq!(after.rates[&10_000], -0.005);
    assert_eq!(before.missing, after.missing);
}

#[test]
fn checked_key_exits_are_lazy_and_distinct() {
    let empty = BTreeSet::new();
    let samples = BTreeMap::new();
    let defaults = BTreeMap::new();
    let run = |group_id, asset_count| {
        collect_rates(
            &[AssetGroup {
                group_id,
                asset_count,
                excluded_from_missing: &empty,
            }],
            &[state(&samples, &defaults)],
        )
    };
    assert!(run(u64::MAX, 0).unwrap().rates.is_empty());
    let last = u64::MAX / 10_000;
    assert_eq!(run(last + 1, 1), Err(KeyOverflow::Multiply));
    assert!(run(last, 1616).unwrap().rates.contains_key(&u64::MAX));
    assert_eq!(run(last, 1617), Err(KeyOverflow::Add));
}
