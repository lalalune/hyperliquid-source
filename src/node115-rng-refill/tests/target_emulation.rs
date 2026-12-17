//! Target-derived refill vectors for node #115 (SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
//!
//! `target_emulation.tsv` was produced by `tools/x86_115.py` interpreting the refill entry
//! `0x5bba800` with six double rounds and the in-function fallback selected
//! (`research/work-items/RE-001-node115-rng-refill-emulation/verify.py`). The same packet checks
//! that the four tail-called dispatch arms `0x5bba120`, `0x5bb9a60`, `0x5bbb030` and `0x5bbb630`
//! produce identical words and state for every row.

use node115_rng_refill::{refill, State};

const VECTORS: &str = include_str!("target_emulation.tsv");

fn words<const N: usize>(hex: &str) -> [u32; N] {
    assert_eq!(hex.len(), 8 * N, "field width");
    std::array::from_fn(|i| u32::from_str_radix(&hex[8 * i..8 * i + 8], 16).unwrap())
}

fn rows() -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
        .collect()
}

fn mismatches(row: &[&str]) -> Vec<String> {
    let mut state = State {
        key: words::<8>(row[1]),
        tail: words::<4>(row[2]),
    };
    let key = state.key;
    let out = refill(&mut state);
    let mut wrong = Vec::new();
    if out != words::<64>(row[3]) {
        wrong.push(format!("{}: output words differ from the target", row[0]));
    }
    if state.tail != words::<4>(row[4]) {
        wrong.push(format!(
            "{}: tail {:08x?} != target {}",
            row[0], state.tail, row[4]
        ));
    }
    if state.key != key {
        wrong.push(format!("{}: key words changed", row[0]));
    }
    wrong
}

#[test]
fn refill_matches_every_emulated_node115_row() {
    let rows = rows();
    assert_eq!(rows.len(), 24, "truncated or extended vector file");
    let wrong: Vec<String> = rows.iter().flat_map(|row| mismatches(row)).collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn corrupted_target_rows_are_rejected() {
    let row = rows().swap_remove(4);
    assert!(mismatches(&row).is_empty());
    let flip = |text: &str, at: usize| {
        let mut bytes = text.as_bytes().to_vec();
        bytes[at] = if bytes[at] == b'0' { b'1' } else { b'0' };
        String::from_utf8(bytes).unwrap()
    };
    for (column, at) in [(1, 0), (2, 7), (2, 31), (3, 0), (3, 511), (4, 0), (4, 31)] {
        let edited = flip(row[column], at);
        let mut corrupted: Vec<&str> = row.to_vec();
        corrupted[column] = &edited;
        assert!(
            !mismatches(&corrupted).is_empty(),
            "column {column} byte {at}"
        );
    }
}
