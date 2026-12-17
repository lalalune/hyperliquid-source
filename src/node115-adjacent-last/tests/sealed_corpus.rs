//! Replays every row evaluated from the node #115 leaf 0x5b2d510..0x5b2d648.
//! The rows were sealed before this crate was written and include the backing
//! bytes past the returned length.
use node115_adjacent_last::{compact, Record};

macro_rules! packet {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-001-adjacent-last-115/",
            $name
        ))
    };
}

fn records(hex: &str) -> Vec<Record> {
    assert_eq!(hex.len() % 64, 0);
    (0..hex.len() / 64)
        .map(|row| {
            std::array::from_fn(|at| {
                let at = 64 * row + 2 * at;
                u8::from_str_radix(&hex[at..at + 2], 16).unwrap()
            })
        })
        .collect()
}

#[test]
fn every_sealed_row_matches_including_the_tail() {
    let inputs: Vec<_> = packet!("inputs.hex").lines().collect();
    let expected: Vec<_> = packet!("expected.jsonl").lines().collect();
    assert_eq!((inputs.len(), expected.len()), (3373, 3373));
    let mut shortened = 0;
    for (row, (input, want)) in inputs.iter().zip(&expected).enumerate() {
        let (length, backing) = want[1..].split_once(",\"").unwrap();
        let length: usize = length.parse().unwrap();
        let mut actual = records(input);
        shortened += usize::from(length < actual.len());
        assert_eq!(compact(&mut actual), length, "row {row}");
        assert_eq!(
            actual,
            records(backing.strip_suffix("\"]").unwrap()),
            "row {row}"
        );
    }
    assert!(shortened > 0 && shortened < inputs.len());
}
