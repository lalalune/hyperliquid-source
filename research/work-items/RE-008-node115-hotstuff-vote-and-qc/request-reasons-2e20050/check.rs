#[path = "../../../../src/node115-consensus/src/voting/request/state.rs"]
mod state;
use state::*;

fn main() {
    for line in std::io::stdin().lines() {
        let line = line.unwrap();
        let v: Vec<i64> = line.split_whitespace().map(|s| s.parse().unwrap()).collect();
        let time = |i: usize| (v[i] as i32, v[i + 1] as u32, v[i + 2] as u32);
        let now = time(0);
        let limit = time(3);
        let previous = (v[6] != -1).then_some((v[6] as i32, 1, 2));
        let mut entry = RequestEntry {
            word: 1,
            reasons: [5].into(),
            requested_at: (1, 2, 3),
            previous,
            pending: v[7] != 0,
        };
        let mut book = RequestBook::from([([7; 32], entry.clone())]);
        let mut called = false;
        let result = decide(&mut book, [7; 32], 3, now, 2, |stamp| {
            assert_eq!(Some(stamp), previous);
            called = true;
            limit
        });
        entry.reasons.insert(3);
        if result == Some(2) {
            entry.word = 2;
            entry.requested_at = now;
            entry.pending = true;
        } else {
            assert_eq!(result, None);
        }
        assert_eq!(book[&[7; 32]], entry);
        println!("{} {}", called as u8, result.is_some() as u8);
    }
}
