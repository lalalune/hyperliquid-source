//! Replays every row evaluated from the node #115 leaves 0x2ee0640 and
//! 0x4551810. The rows were sealed before this crate was written.
use node115_wrapped_u64_search::{probe, Search};

macro_rules! packet {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-001-wrapped-u64-search-115/",
            $name
        ))
    };
}

fn numbers(text: &str) -> Vec<u64> {
    text.split(',')
        .filter(|word| !word.is_empty())
        .map(|word| word.parse().unwrap())
        .collect()
}

#[test]
fn every_sealed_row_matches_for_both_leaves() {
    let inputs: Vec<_> = packet!("inputs.jsonl").lines().collect();
    let expected: Vec<_> = packet!("expected.jsonl").lines().collect();
    assert_eq!((inputs.len(), expected.len()), (8930, 8930));
    let mut leaves = [0; 2];
    for (row, (input, want)) in inputs.iter().zip(&expected).enumerate() {
        let (geometry, rest) = input[1..].split_once(",[").unwrap();
        let (keys, needle) = rest.split_once("],").unwrap();
        let needle = needle.strip_suffix(']').unwrap().parse().unwrap();
        let [leaf, capacity, head] = numbers(geometry)[..] else {
            panic!("row {row}: geometry {geometry}");
        };
        let want = numbers(&want[1..want.len() - 1]);
        leaves[leaf as usize] += 1;
        assert_eq!(
            probe(&numbers(keys), capacity as usize, head as usize, needle),
            Some(Search {
                status: want[0],
                index: want[1] as usize,
            }),
            "row {row}, leaf {leaf}"
        );
    }
    assert_eq!(leaves, [4465; 2]);
}

/// Geometry outside the sealed rows is refused, with no claim about the node.
#[test]
fn unmeasured_geometry_is_refused() {
    assert_eq!(probe(&[], 33, 0, 0), None);
    assert_eq!(probe(&[], 0, 1, 0), None);
    assert_eq!(probe(&[1], 1, 2, 1), None);
    assert_eq!(probe(&[1, 2], 1, 0, 1), None);
    assert_eq!(probe(&[2, 1], 2, 0, 1), None);
}
