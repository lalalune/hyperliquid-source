//! Replays every row evaluated from the node #115 leaves 0x55ff9e0, 0x2c6f290
//! and 0x55ff970. The rows were sealed before this crate was written.
use node115_mixed_tuple_threshold::select;

macro_rules! packet {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-001-mixed-tuple-threshold-115/",
            $name
        ))
    };
}

#[test]
fn every_sealed_row_matches_for_all_three_leaves() {
    let inputs: Vec<_> = packet!("inputs.jsonl").lines().collect();
    let expected: Vec<_> = packet!("expected.jsonl").lines().collect();
    assert_eq!((inputs.len(), expected.len()), (17847, 17847));
    let mut leaves = [0; 3];
    let mut results = [0; 3];
    for (row, (input, want)) in inputs.iter().zip(&expected).enumerate() {
        let words: Vec<u64> = input[1..input.len() - 1]
            .split(',')
            .map(|word| word.parse().unwrap())
            .collect();
        let [leaf, a0, a1, a2, b0, b1, b2, t, x, c] = words[..] else {
            panic!("row {row}: {} fields", words.len());
        };
        let word = |value: u64| u32::try_from(value).unwrap();
        let want: u8 = want.parse().unwrap();
        leaves[leaf as usize] += 1;
        results[usize::from(want)] += 1;
        let actual = select(
            [word(a0), word(a1), word(a2)],
            [word(b0), word(b1), word(b2)],
            t,
            x,
            c,
        );
        assert_eq!(actual, want, "row {row}, leaf {leaf}");
    }
    assert_eq!(leaves, [5949; 3]);
    assert!(results.iter().all(|count| *count > 0), "{results:?}");
}
