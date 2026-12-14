use node115_base::{accumulator::Accumulator, time::NaiveDateTime};
use std::fs;

fn at(text: &str) -> NaiveDateTime {
    NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S%.f").unwrap()
}

#[test]
fn first_sample_strict_deadline_late_samples_and_midnight_rotation() {
    let home = std::env::temp_dir().join(format!("accumulator-{}", std::process::id()));
    fs::create_dir(&home).unwrap();
    let start = at("2024-02-29 23:59:30");
    let mut acc = Accumulator::open(
        home.to_str().unwrap(),
        "consensus/CommittedBlocks",
        || start,
        || unreachable!(),
    );
    assert_eq!(acc.name(), "consensus/CommittedBlocks");
    let dir = home.join("data/accumulator_buckets/consensus/CommittedBlocks");
    assert!(!dir.join("20240229").exists());
    acc.record_at(-3, start);
    acc.record_at(7, at("2024-02-29 22:00:00"));
    acc.record_at(2, at("2024-03-01 00:00:00"));
    assert!(!dir.join("hourly/20240301/0").exists());
    acc.record_at(-5, at("2024-03-01 00:00:00.000000001"));
    acc.record_at(i64::MIN, at("2024-03-01 00:00:05"));
    acc.record_at(-1, at("2024-03-01 00:00:31.250"));
    acc.record_at(19, at("2024-03-01 00:00:40"));
    drop(acc);
    assert_eq!(
        fs::read_to_string(dir.join("hourly/20240229/23")).unwrap(),
        "{\"time\":\"2024-02-29T23:59:30\",\"n\":1,\"delta\":-3}\n"
    );
    assert_eq!(
        fs::read_to_string(dir.join("hourly/20240301/0")).unwrap(),
        concat!(
            "{\"time\":\"2024-03-01T00:00:00.000000001\",\"n\":3,\"delta\":4}\n",
            "{\"time\":\"2024-03-01T00:00:31.250\",\"n\":2,\"delta\":-9223372036854775808}\n"
        )
    );
    fs::remove_dir_all(home).unwrap();
}
