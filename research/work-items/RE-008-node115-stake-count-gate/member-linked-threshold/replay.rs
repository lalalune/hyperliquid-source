include!("../../../../src/node115-stake-count-gate/tests/linked_threshold.rs");

#[test]
fn sweep() {
    let rows = std::fs::read_to_string("work/member_joint/threshold.tsv").unwrap();
    assert_eq!(rows.lines().count(), 6240);
    for row in rows.lines() {
        let fields: Vec<_> = row.split_whitespace().collect();
        compare(
            fields[0].parse().unwrap(),
            fields[1].parse().unwrap(),
            u64::from_str_radix(fields[2], 16).unwrap(),
            fields[3].parse::<u8>().unwrap() == 1,
        );
    }
}
