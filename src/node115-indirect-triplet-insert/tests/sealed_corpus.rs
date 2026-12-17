//! Replays every row evaluated from the node #115 body 0x26d4280.
//! The rows were sealed before this crate was written.
use node115_indirect_triplet_insert::{insert, Guard, Record};

macro_rules! packet {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../research/work-items/RE-001-indirect-triplet-insert-115/",
            $name
        ))
    };
}

/// Integers in order of appearance; each caller checks the expected width.
fn numbers(text: &str) -> Vec<u64> {
    text.split(|c: char| !c.is_ascii_digit())
        .filter(|word| !word.is_empty())
        .map(|word| word.parse().unwrap())
        .collect()
}

fn records(text: &str) -> Vec<Record> {
    let words = numbers(text);
    assert_eq!(words.len() % 2, 0);
    words
        .chunks_exact(2)
        .map(|pair| Record {
            payload: pair[0],
            key: pair[1] as usize,
        })
        .collect()
}

#[test]
fn every_sealed_row_matches() {
    let inputs: Vec<_> = packet!("inputs.jsonl").lines().collect();
    let expected: Vec<_> = packet!("expected.jsonl").lines().collect();
    assert_eq!((inputs.len(), expected.len()), (10988, 10988));
    let mut guarded = 0;
    for (row, (input, want)) in inputs.iter().zip(&expected).enumerate() {
        let (start, rest) = input[1..].split_once(",[").unwrap();
        let (rows, keys) = rest.split_once("],[[").unwrap();
        let keys: Vec<[u32; 3]> = numbers(keys)
            .chunks(3)
            .map(|key| std::array::from_fn(|at| key[at].try_into().unwrap()))
            .collect();
        let mut actual = records(rows);
        let result = insert(&mut actual, &keys, start.parse().unwrap());
        let (frontier, after) = want[1..].split_once(',').unwrap();
        let want_result = match frontier {
            "0" => Ok(()),
            "1" => Err(Guard),
            other => panic!("row {row}: frontier {other}"),
        };
        guarded += usize::from(want_result.is_err());
        assert_eq!(result, want_result, "row {row}");
        assert_eq!(actual, records(after), "row {row}");
    }
    assert!(guarded > 0 && guarded < inputs.len());
}
