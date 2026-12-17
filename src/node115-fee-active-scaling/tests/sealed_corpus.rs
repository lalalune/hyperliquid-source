//! Replays every row evaluated from the node #115 body at 0x46a6860.
//! The rows were sealed before this crate was written. `??` marks an inactive
//! payload byte, which the projection reports as `None`.
use node115_fee_active_scaling::{scale, Exit};

macro_rules! packet {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-004-fee-active-scaling-rust-115/",
            $name
        ))
    };
}

fn bytes(hex: &str) -> [Option<u8>; 120] {
    assert_eq!(hex.len(), 240);
    std::array::from_fn(|at| match &hex[2 * at..2 * at + 2] {
        "??" => None,
        pair => Some(u8::from_str_radix(pair, 16).unwrap()),
    })
}

#[test]
fn every_sealed_row_matches() {
    let inputs: Vec<_> = packet!("inputs.jsonl").lines().collect();
    let expected: Vec<_> = packet!("expected.jsonl").lines().collect();
    assert_eq!((inputs.len(), expected.len()), (4691, 4691));
    let mut exits = [0; 4];
    for (row, (input, want)) in inputs.iter().zip(&expected).enumerate() {
        let (raw, seed) = input[2..].split_once("\",").unwrap();
        let raw = bytes(raw).map(Option::unwrap);
        let seed = seed.strip_suffix(']').unwrap().parse().unwrap();
        let (exit, output) = want[2..].split_once("\",\"").unwrap();
        let (kind, exit) = match exit {
            "R" => (0, Exit::Returned),
            "A" => (1, Exit::FirstDiagnostic),
            "I" => (2, Exit::InnerDiagnostic),
            "L" => (3, Exit::LastDiagnostic),
            other => panic!("row {row}: unknown exit {other}"),
        };
        exits[kind] += 1;
        let actual = scale(&raw, seed);
        assert_eq!(actual.exit, exit, "row {row}");
        assert_eq!(
            actual.output,
            bytes(output.strip_suffix("\"]").unwrap()),
            "row {row}"
        );
    }
    assert!(exits.iter().all(|count| *count > 0), "{exits:?}");
}
