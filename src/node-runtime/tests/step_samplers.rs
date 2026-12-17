use chrono::{Datelike, NaiveDate, NaiveDateTime};
use global_constants::AwsName;
use node_runtime::aux::{L1Step, Step, StepSample, StepSamplers};
use node115_base::timespec_difference::Timestamp;

const TIMINGS: &str =
    include_str!("../../../research/work-items/RE-012-node115-step-samplers/timings.tsv");
const GROUPS: &str =
    include_str!("../../../research/work-items/RE-012-node115-step-samplers/groups.tsv");
const L1: [L1Step; 6] = [
    L1Step::RecoveredSignerToUser,
    L1Step::BeginBlock,
    L1Step::DeliverSignedActions,
    L1Step::EndBlock,
    L1Step::Commit,
    L1Step::RespHashCheck,
];

fn step(kind: &str, key: u64) -> Step {
    match kind {
        "0" => Step::BeginBlock(key),
        "1" => Step::L1(L1[key as usize]),
        _ => unreachable!(),
    }
}

fn time(text: &str) -> NaiveDateTime {
    text.parse().unwrap()
}
fn stamp(seconds: i64, nanos: u32) -> Timestamp {
    Timestamp::new(seconds, nanos).unwrap()
}

#[test]
fn fresh_and_existing_keys_match_both_sampler_hosts() {
    let mut cases = 0;
    for row in TIMINGS.lines().skip(1) {
        let col: Vec<_> = row.split('\t').collect();
        let key = step(col[0], col[1].parse().unwrap());
        let aws = AwsName::from_discriminant(col[2].parse().unwrap()).unwrap();
        let get = |i: usize| stamp(col[i].parse().unwrap(), col[i + 1].parse().unwrap());
        let mut sampler = StepSamplers::new(true, aws);
        for call in 1..=2 {
            let mut start = get(3);
            let mut instants = [get(5), get(7)].into_iter();
            let now = time("2024-01-01T01:00:00");
            let mut clocks = std::iter::repeat_n(now, if call == 1 { 4 } else { 2 });
            let result = sampler
                .sample(
                    key,
                    &mut start,
                    || instants.next().unwrap(),
                    || clocks.next().unwrap(),
                )
                .unwrap();
            assert_eq!(
                result.seconds.to_bits(),
                col[12].parse::<u64>().unwrap(),
                "{row}"
            );
            assert_eq!(start, get(7));
            assert_eq!(instants.len(), 0);
            assert_eq!(clocks.len(), 0);
            assert_eq!(result.grouping.is_some(), call == 1);
            let observer = sampler.observer(key).unwrap();
            assert_eq!(observer.name, col[9]);
            assert_eq!(
                observer.primary_seconds.to_bits(),
                col[10].parse::<u64>().unwrap(),
                "{row}"
            );
            assert_eq!(
                observer.secondary_seconds.to_bits(),
                col[11].parse::<u64>().unwrap()
            );
            assert_eq!(observer.day_totals().count, call);
            assert_eq!(observer.day_totals().calls, call);
        }
        cases += 1;
    }
    assert_eq!(cases, 715);
}

fn record(
    sampler: &mut StepSamplers,
    key: Step,
    now: NaiveDateTime,
    gate: NaiveDateTime,
) -> StepSample {
    let mut ticks = if sampler.observer(key).is_none() {
        vec![now, now, now, gate]
    } else {
        vec![now, gate]
    }
    .into_iter();
    let result = sampler
        .sample(
            key,
            &mut stamp(0, 0),
            || stamp(1, 0),
            || ticks.next().unwrap(),
        )
        .unwrap();
    assert_eq!(ticks.len(), 0);
    result
}

#[test]
fn day_and_count_pairs_match_leaf_and_wrapped_storage() {
    let mut cases = 0;
    for row in GROUPS.lines().skip(1) {
        let col: Vec<_> = row.split('\t').collect();
        let mut sampler = StepSamplers::new(true, AwsName::Ec);
        let seconds = col[1].parse::<u32>().unwrap();
        let gate = NaiveDate::from_ymd_opt(2024, 1, 10)
            .unwrap()
            .and_hms_opt(seconds / 3600, seconds / 60 % 60, seconds % 60)
            .unwrap();
        let mut result = None;
        let pairs: Vec<_> = col[2].split(',').zip(col[3].split(',')).collect();
        for (i, &(d, n)) in pairs.iter().enumerate().rev() {
            let now = time(&format!("2024-01-0{d}T02:00:00"));
            let key = step(col[0], i as u64);
            for j in (0..n.parse::<usize>().unwrap()).rev() {
                let clock = if (i, j) == (0, 0) {
                    gate
                } else {
                    time("2024-01-01T00:00:00")
                };
                result = record(&mut sampler, key, now, clock).grouping;
            }
        }
        let group = result.unwrap();
        let mut actual = vec![];
        for (date, entries) in group.by_date {
            for (count, step) in entries {
                let key = match step {
                    Step::BeginBlock(i) => i,
                    Step::L1(tag) => tag as u64,
                };
                actual.push(format!("{}:{count}:{key}", date.day()));
            }
        }
        assert_eq!(actual.join(","), col[4], "{row}");
        assert_eq!(group.collections, col[5].parse::<u8>().unwrap(), "{row}");
        cases += 1;
    }
    assert_eq!(cases, 98);
}

#[test]
fn disabled_skips_both_clocks_and_leaves_checkpoint_alone() {
    let mut sampler = StepSamplers::new(false, AwsName::Ec);
    let mut start = stamp(1, 3);
    for key in [Step::BeginBlock(2), Step::L1(L1Step::EndBlock)] {
        assert!(
            sampler
                .sample(key, &mut start, || unreachable!(), || unreachable!())
                .is_none()
        );
        assert!(sampler.observer(key).is_none());
        assert_eq!(start, stamp(1, 3));
    }
}

#[test]
fn independent_strict_gates_and_daily_reset() {
    let mut sampler = StepSamplers::new(true, AwsName::Ec);
    let begin = Step::BeginBlock(0);
    let l1 = Step::L1(L1Step::BeginBlock);
    let start = time("2024-02-29T23:59:45");
    let next = time("2024-03-01T00:00:00");
    assert!(record(&mut sampler, begin, start, start).grouping.is_some());
    assert!(record(&mut sampler, begin, start, next).grouping.is_none());
    assert!(record(&mut sampler, l1, next, next).grouping.is_some());
    let after = time("2024-03-01T00:00:00.000000001");
    let got = record(&mut sampler, begin, next, after).grouping.unwrap();
    assert_eq!(got.by_date.len(), 1);
    assert_eq!(got.by_date[&next.date()], [(1, begin)]);
    assert!(record(&mut sampler, l1, next, after).grouping.is_none());
    assert!(record(&mut sampler, begin, start, start).grouping.is_none());
    assert_eq!(sampler.observer(begin).unwrap().day_totals().count, 1);
    assert_eq!(sampler.observer(l1).unwrap().day_totals().count, 2);
    let end = time("2024-03-01T00:00:15.000000001");
    let report = record(&mut sampler, begin, end, end).report.unwrap();
    assert_eq!(report.window.count, 5);
    assert_eq!(sampler.observer(begin).unwrap().day_totals().count, 1);
}
