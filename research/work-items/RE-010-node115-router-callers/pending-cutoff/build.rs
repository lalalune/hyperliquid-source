#[path = "../../../../src/action-dispatch/src/callers/pending/cutoff.rs"]
mod cutoff;
use cutoff::{before, Bucket, Key};

// Instantiate only the search. No row data are touched by this helper.
#[no_mangle]
pub fn pending_before(rows: &[Bucket<[u8; 328]>], cutoff: &Key) -> usize {
    before(rows, cutoff)
}

#[test]
fn interpreted_cutoffs() {
    let keys = [
        (-1, 86399, 0),
        (0, 0, 0),
        (0, 0, 1),
        (0, 1, 0),
        (0, 1, 1),
        (0, 1, 2),
        (0, 2, 0),
        (0, u32::MAX, 0),
        (1, 0, 0),
        (1, 0, u32::MAX),
        (1, 1, 0),
        (2, 0, 0),
    ];
    let rows: Vec<_> = keys
        .into_iter()
        .map(|(d, s, n)| Bucket {
            due: Key(d, s, n),
            rows: Vec::new(),
        })
        .collect();
    let cases = include_str!("cases.txt");
    assert_eq!(cases.lines().count(), 195);
    for case in cases.lines() {
        let fields: Vec<_> = case.split_whitespace().collect();
        let count: usize = fields[0].parse().unwrap();
        let clock = Key(
            fields[1].parse().unwrap(),
            fields[2].parse().unwrap(),
            fields[3].parse().unwrap(),
        );
        assert_eq!(
            pending_before(&rows[..count], &clock),
            fields[4].parse::<usize>().unwrap(),
            "{case}"
        );
    }
}
