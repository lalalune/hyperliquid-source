use node115_fees::daily_trial::DailyRecord;
use node115_fees::selection::{FeeState, driver::RefreshGroup};

fn group(owner: [u8; 20], index: u8) -> RefreshGroup {
    RefreshGroup {
        owner,
        records: vec![DailyRecord {
            user: [255 - index; 20],
            tag: 2,
            day: index.into(),
            state: FeeState::default_for([index.into(); 4]),
        }],
    }
}

#[test]
fn driver_keeps_last_vector_in_each_owner_run() {
    let data = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/owner-reduction/cases.txt"
    );
    let mut checked = 0;
    for line in data.lines().filter(|s| s.starts_with("case ")) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let owners: Vec<[u8; 20]> = fields[1]
            .split(',')
            .filter(|s| *s != "-")
            .map(|s| std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap()))
            .collect();
        let input = owners
            .iter()
            .enumerate()
            .map(|(i, &k)| group(k, i as u8))
            .collect();
        let expected: Vec<_> = fields[2]
            .split(',')
            .filter(|s| *s != "-")
            .map(|s| {
                let i = s.parse::<usize>().unwrap();
                group(owners[i], i as u8)
            })
            .collect();
        assert_eq!(RefreshGroup::reduce_small(input).unwrap(), expected);
        checked += 1;
    }
    assert_eq!(checked, 28);
    let large = || (0..21).rev().map(|i| group([i; 20], i)).collect::<Vec<_>>();
    assert_eq!(RefreshGroup::reduce_small(large()).unwrap_err(), large());
}

#[test]
fn retain_last_vector_across_drift_and_scratch_boundaries() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/owner-drift/cases.txt"
    );
    let mut checked = 0;
    for line in cases.lines().filter(|s| s.starts_with("case ")) {
        let fields: Vec<_> = line.split_whitespace().collect();
        let owners: Vec<u8> = fields[1].split(',').map(|s| s.parse().unwrap()).collect();
        let item = |i: usize| {
            let mut key = [0; 20];
            key[19] = owners[i];
            group(key, i as u8)
        };
        let expected: Vec<_> = fields[2]
            .split(',')
            .map(|s| item(s.parse().unwrap()))
            .collect();
        assert_eq!(
            RefreshGroup::reduce((0..owners.len()).map(item).collect()),
            expected
        );
        checked += 1;
    }
    assert_eq!(checked, 56);
}
