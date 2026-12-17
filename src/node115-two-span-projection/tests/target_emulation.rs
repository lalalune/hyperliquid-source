//! Rows interpreted from node #115 0x152e360 (RE-001-node115-even-leaf-emulation).

use node115_two_span_projection::project;

#[test]
fn spans_match_target_rows() {
    let mut checked = 0;
    for row in include_str!("target_emulation.tsv").lines().skip(1) {
        let word: Vec<u64> = row
            .split('\t')
            .map(|field| field.parse().unwrap())
            .collect();
        assert_eq!(
            project(word[0], word[1], word[2], word[3])[..],
            word[4..],
            "{row}"
        );
        checked += 1;
    }
    assert_eq!(checked, 912);
}
