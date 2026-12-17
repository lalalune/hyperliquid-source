#![allow(dead_code)]
#[cfg(not(test))]
include!("allocator.rs");
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use chrono::NaiveDate;
use l1_map::L1Map;
type Dates = L1Map<NaiveDate, Vec<(u64, u64)>>;

#[unsafe(no_mangle)]
pub fn append_numeric(map: &mut Dates, date: NaiveDate, count: u64, key: u64) {
    map.entry(date).or_default().push((count, key));
}

mod lookup {
    use super::*;
    #[unsafe(no_mangle)]
    pub fn bucket(map: &mut Dates, date: NaiveDate) -> &mut Vec<(u64, u64)> {
        map.entry(date).or_default()
    }
}

#[test]
fn date_boundaries() {
    let date = |i| NaiveDate::from_yo_opt(2024, i).unwrap();
    let mut map = Dates::default();
    for i in (1..=64).rev() {
        append_numeric(&mut map, date(i), 1, i as u64);
    }
    append_numeric(&mut map, date(1), 2, u64::MAX);
    assert!(!map.is_large());
    append_numeric(&mut map, date(65), 1, 0);
    assert!(map.is_large());
    for i in 33..=65 {
        if let L1Map::Large(tree) = &mut map {
            tree.remove(&date(i));
        }
    }
    assert_eq!(lookup::bucket(&mut map, date(1)), &[(1, 1), (2, u64::MAX)]);
    assert!(map.is_large());
    if let L1Map::Large(tree) = &mut map {
        tree.remove(&date(32));
    }
    assert_eq!(lookup::bucket(&mut map, date(1)), &[(1, 1), (2, u64::MAX)]);
    assert!(!map.is_large());
    assert_eq!(map.len(), 31);
}

#[test]
fn compare_runtime() {
    use global_constants::AwsName;
    use node_runtime::aux::{Step, StepSamplers};
    use node115_base::timespec_difference::Timestamp;

    let mut samplers = StepSamplers::new(true, AwsName::Ec);
    let mut checkpoint = Timestamp::new(0, 0).unwrap();
    let mut dates = Dates::default();
    // Cross the 11-key leaf boundary with the traced begin_block keys.
    let mut last = None;
    for k in (0..=12).chain(15..=19).rev() {
        let day = NaiveDate::from_yo_opt(2024, 1 + (k % 3) as u32).unwrap();
        let now = day.and_hms_opt(0, 0, 0).unwrap();
        let gate = NaiveDate::from_yo_opt(2024, 5)
            .unwrap()
            .and_hms_opt(0, if k == 0 { 6 } else { 0 }, 0)
            .unwrap();
        let mut utc = [now, now, now, gate].into_iter();
        last = samplers
            .sample(
                Step::BeginBlock(k),
                &mut checkpoint,
                || Timestamp::new(0, 0).unwrap(),
                || utc.next().unwrap(),
            )
            .unwrap()
            .grouping;
    }
    for k in (0..=12).chain(15..=19) {
        append_numeric(
            &mut dates,
            NaiveDate::from_yo_opt(2024, 1 + (k % 3) as u32).unwrap(),
            1,
            k,
        );
    }
    let got = last.unwrap();
    assert_eq!(got.collections, 2);
    assert_eq!(got.by_date.len(), dates.len());
    for (day, pairs) in &dates {
        let want: Vec<_> = pairs
            .iter()
            .map(|&(count, k)| (count, Step::BeginBlock(k)))
            .collect();
        assert_eq!(got.by_date[day], want);
    }
}
