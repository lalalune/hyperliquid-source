//! Exercise the public consensus request book. All inputs are synthetic.
use node115_consensus::voting::request::{
    prune_if_due,
    state::{RequestBook, RequestTime, complete},
    timed_requests,
};
use std::fmt::Write as _;

const DAY: i32 = 0xfd55ea;

fn key(i: u8) -> [u8; 32] {
    let mut k = [i / 2; 32];
    k[31] = i;
    k
}

fn hex(hash: &[u8; 32]) -> String {
    let mut s = String::new();
    for byte in hash {
        write!(s, "{byte:02x}").unwrap()
    }
    s
}

fn ask(
    book: &mut RequestBook,
    hash: [u8; 32],
    tag: u8,
    time: RequestTime,
    word: u64,
) -> Option<u64> {
    let mut actions = vec![];
    let mut sink = timed_requests(book, &mut actions, time, word);
    (sink.decide)(hash, tag)
}

fn record(book: &RequestBook, hash: [u8; 32], lines: &mut String) {
    let entry = &book[&hash];
    assert!(entry.pending);
    let reasons: String = entry.reasons.iter().map(|n| char::from(b'0' + n)).collect();
    writeln!(lines, "A\t{}\t{}\t{reasons}", entry.word, hex(&hash)).unwrap();
}

fn requests(lines: &mut String) {
    for mask in 1u8..64 {
        let mut book = RequestBook::new();
        let hash = key(mask);
        let first = mask.ilog2() as u8;
        // Descending insertions and duplicates. A suppressed decision can
        // add a reason but must not replace the last accepted store word.
        let saved = u64::from(mask);
        assert_eq!(ask(&mut book, hash, first, (DAY, 0, 0), saved), Some(saved));
        record(&book, hash, lines);
        for n in (0..=first).rev().filter(|i| mask & (1 << i) != 0) {
            assert!(ask(&mut book, hash, n, (DAY, 0, 1), 999).is_none());
        }
        assert_eq!(book[&hash].word, saved);
        complete(&mut book, hash, (DAY, 1, 17)).unwrap();
        assert!(ask(&mut book, hash, first, (DAY, 2, 16), 999).is_none());
        let next = u64::MAX - saved;
        assert_eq!(ask(&mut book, hash, first, (DAY, 2, 17), next), Some(next));
        record(&book, hash, lines);
    }
}

fn sweep(book: &mut RequestBook, lines: &mut String) {
    let mut last = Some((DAY, 0, 0));
    assert!(prune_if_due(book, &mut last, (DAY, 60, 0)).is_none());
    let report = prune_if_due(book, &mut last, (DAY, 60, 1)).unwrap();
    assert_eq!(report.after, book.len());
    let mut ranges = Vec::new();
    for entry in report.pending {
        ranges.push(format!(
            "{}/{}",
            entry.after_round,
            hex(&entry.until_block_hash)
        ));
    }
    let mut data = ranges.join(",");
    if data.is_empty() {
        data.push('-');
    }
    writeln!(lines, "P\t{}\t{}\t{data}", report.before, report.after).unwrap();
}

fn main() {
    let mut lines = String::new();
    requests(&mut lines);
    for pattern in 0u16..256 {
        let mut book = RequestBook::new();
        for i in (0..4u8).rev() {
            let state = (pattern >> (2 * i)) & 3;
            if state == 0 {
                continue;
            }
            let hash = key(i);
            let word = [0, 1, 1 << 32, u64::MAX][i as usize];
            let now = (DAY, 30, u32::from(state == 3));
            assert_eq!(ask(&mut book, hash, i, now, word), Some(word));
            if state == 2 {
                complete(&mut book, hash, (DAY, 59, 0)).unwrap();
            }
        }
        sweep(&mut book, &mut lines);
    }
    // Cross multiple leaf boundaries. Vary the last hash byte as well
    // as the prefix, and keep descending word order in the emitted list.
    let mut book = RequestBook::new();
    for i in (0..=128).rev() {
        let word = u64::MAX - u64::from(i);
        assert_eq!(ask(&mut book, key(i), 0, (DAY, 0, 0), word), Some(word));
    }
    sweep(&mut book, &mut lines);
    std::fs::write("observed.tsv", lines).unwrap();
}
