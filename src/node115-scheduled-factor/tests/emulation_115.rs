use node115_scheduled_factor::factor_bits;

#[test]
fn matches_all_79_emulated_node115_scheduled_factor_vectors() {
    let tsv = include_str!(
        "../../../research/work-items/RE-015-node115-constants-behavior-emulation/vectors.tsv"
    );
    let mut checked = 0usize;
    for line in tsv.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols[0] != "scheduled_factor" {
            continue;
        }
        let tag: usize = cols[1].parse().unwrap();
        let expected_bits = u64::from_str_radix(cols[3].strip_prefix("0x").unwrap(), 16).unwrap();
        assert_eq!(factor_bits(tag), Some(expected_bits), "mismatch at tag={tag}");
        checked += 1;
    }
    assert_eq!(checked, 79);
    assert_eq!(factor_bits(79), None);
}
