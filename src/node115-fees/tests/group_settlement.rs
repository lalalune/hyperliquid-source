use node115_assets::qtys::{OverflowKind, OverflowSink};
use node115_fees::daily_trial::DailyRecord;
use node115_fees::selection::{FeeState, driver::RefreshGroup};
use node115_fees::token_settlement::UserEntry;
use std::collections::BTreeMap;
use std::num::NonZeroU32;

#[derive(Default)]
struct Reports(usize);
impl OverflowSink for Reports {
    fn report(&mut self, kind: OverflowKind) {
        assert_eq!(kind, OverflowKind::UnsignedAdd);
        self.0 += 1;
    }
}

fn key(i: u8) -> [u8; 20] {
    std::array::from_fn(|j| ((i as usize + 1) * 37 + 11 * j) as u8)
}

fn group(i: usize, spec: &str) -> RefreshGroup {
    let spec = spec.as_bytes();
    let tag = spec[1] - b'0';
    let lane = |j: usize| f64::from_bits((100 * i + j + 1) as u64);
    let state = FeeState {
        rates: std::array::from_fn(lane),
        level: lane(4),
        trial: (tag != 2).then(|| {
            (
                NonZeroU32::new(123 + i as u32).unwrap(),
                std::array::from_fn(|j| lane(5 + j)),
            )
        }),
        factor: lane(14),
    };
    RefreshGroup {
        owner: key(spec[0] - b'0'),
        records: spec[3..]
            .iter()
            .map(|&u| DailyRecord {
                user: key(u - b'0'),
                tag,
                day: 40 + i as u32,
                state,
            })
            .collect(),
    }
}

#[test]
fn ordered_groups_write_record_keys_and_credit_once() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/group-settlement/cases.txt"
    );
    check_groups(cases, 24);
}

#[test]
fn drift_groups_preserve_ledger_selection_and_credit_order() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/drift-settlement/cases.txt"
    );
    check_groups(cases, 30);
}

fn check_groups(cases: &str, expected_count: usize) {
    let mut count = 0;
    for line in cases.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<_> = line.split_whitespace().collect();
        let groups = f[0]
            .split('/')
            .enumerate()
            .map(|(i, s)| group(i, s))
            .collect();
        let mut users: Vec<_> = (0..3)
            .map(|i| {
                let mut user = UserEntry {
                    l: 9,
                    ..Default::default()
                };
                let cell = user.tokens.entry(0);
                cell.u = 1000;
                cell.t = f[i + 1].parse().unwrap();
                user.fee_state = Some(std::array::from_fn(|j| {
                    ((101 + i as u64) << 32) | (j as u64 + 1)
                }));
                (key(i as u8), user)
            })
            .collect();
        let mut collected = BTreeMap::from([(0, f[4].parse().unwrap())]);
        let mut reports = Reports::default();
        RefreshGroup::settle(groups, &mut users, &mut collected, &mut reports);
        assert_eq!(collected[&0].to_string(), f[5]);
        assert_eq!(reports.0.to_string(), f[6]);
        assert_eq!(users.len(), f.len() - 7);
        for ((address, user), expected) in users.iter().zip(&f[7..]) {
            let row: Vec<u64> = expected.split(',').map(|s| s.parse().unwrap()).collect();
            assert_eq!(*address, key(row[0] as u8));
            let cell = user.tokens.rows().first().copied().unwrap_or_default().1;
            assert_eq!([u64::from(user.l), cell.u, cell.t], row[1..4]);
            assert_eq!(user.fee_state.unwrap(), row[4..]);
        }
        count += 1;
    }
    assert_eq!(count, expected_count);
}

#[test]
fn unsupported_sort_has_no_partial_effects() {
    let mut users = vec![];
    let mut collected = BTreeMap::new();
    let mut sink = Reports::default();
    for n in [0, 21] {
        let groups = (0..n).map(|i| group(i, "00:1")).collect();
        let result = RefreshGroup::settle_small(groups, &mut users, &mut collected, &mut sink);
        assert_eq!(result.is_err(), n == 21);
        assert!(users.is_empty() && collected.is_empty() && sink.0 == 0);
    }
}

#[test]
fn worker_list_order_controls_duplicate_replacement() {
    let cases = include_str!(
        "../../../research/work-items/RE-004-node115-fee-tier-selection-115/worker-list-reduction/cases.txt"
    );
    let mut checked = 0;
    for line in cases.lines().filter(|l| !l.starts_with('#')) {
        let mut fields = line.split_whitespace();
        let spec = fields.next().unwrap();
        let capacity: usize = fields.next().unwrap().parse().unwrap();
        let mut index = 0;
        let workers = spec
            .split('/')
            .filter(|part| *part != "-")
            .map(|part| {
                part.chars()
                    .map(|owner| {
                        let row = group(index, &format!("{owner}0:0"));
                        index += 1;
                        row
                    })
                    .collect()
            })
            .collect();
        let reduced = RefreshGroup::reduce_workers(workers);
        assert_eq!(reduced.capacity(), capacity, "{spec}");
        let owners: Vec<_> = spec.chars().filter(|&c| c != '/').collect();
        let expected: Vec<_> = fields
            .map(|field| {
                let i: usize = field.parse().unwrap();
                group(i, &format!("{}0:0", owners[i]))
            })
            .collect();
        assert_eq!(reduced, expected, "{spec}");
        checked += 1;
    }
    assert_eq!(checked, 15);
}
