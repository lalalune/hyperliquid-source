//! Replays every row evaluated from the node #115 body 0x36e1b10..0x36e1b81.
//! The rows were sealed before this crate was written.
use node115_fee_window_scan::{scan, Scan};

macro_rules! packet {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-004-fee-window-scan-115/",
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
fn every_sealed_row_matches() {
    let inputs: Vec<_> = packet!("inputs.jsonl").lines().collect();
    let expected: Vec<_> = packet!("expected.jsonl").lines().collect();
    assert_eq!((inputs.len(), expected.len()), (6741, 6741));
    let mut found = 0;
    for (row, (input, want)) in inputs.iter().zip(&expected).enumerate() {
        let (width, bits) = input[1..].split_once(",[").unwrap();
        let bits = numbers(bits.strip_suffix("]]").unwrap());
        let want = numbers(&want[1..want.len() - 1]);
        let want = Scan {
            found: want[0] == 1,
            consumed: want[1] as usize,
            remaining: want[2],
        };
        found += usize::from(want.found);
        assert_eq!(scan(&bits, width.parse().unwrap()), Some(want), "row {row}");
    }
    assert!(found > 0 && found < inputs.len());
}

/// These inputs are outside the sealed relation: the crate refuses them and
/// makes no claim about what the node does.
#[test]
fn inputs_outside_the_relation_are_refused() {
    assert_eq!(scan(&[0], 0), None);
    assert_eq!(scan(&[0], 1), None);
    assert_eq!(scan(&[0, 0x7ff0_0000_0000_0001], 2), None);
    assert!(scan(&[0, 0x7ff8_0000_0000_0001], 2).is_some());
}
