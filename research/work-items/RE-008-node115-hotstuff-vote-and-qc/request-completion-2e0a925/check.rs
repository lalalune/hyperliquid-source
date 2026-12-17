#[path = "../../../../src/node115-consensus/src/voting/request/state.rs"]
mod state;
use state::*;
fn main() {
    let hash = [0xff; 32];
    let mut other = hash;
    other[31] = 0xfe;
    for pending in [false, true] {
        for prior in [None, Some((7, 8, 9))] {
            for time in [(0, 1, 2), (-1, 86399, 1999999999), (i32::MAX, u32::MAX, 0)] {
                let mut book = RequestBook::new();
                let first = (4, 5, 6);
                assert_eq!(
                    decide(&mut book, hash, 5, first, 42, |_| unreachable!()),
                    Some(42)
                );
                assert_eq!(
                    decide(&mut book, hash, 3, first, 43, |_| unreachable!()),
                    None
                );
                let entry = book.get_mut(&hash).unwrap();
                entry.pending = pending;
                entry.previous = prior;
                let original = book.clone();
                assert_eq!(complete(&mut book, other, time), None);
                assert_eq!(book, original);
                let reasons = complete(&mut book, hash, time).unwrap();
                assert_eq!(reasons, &original[&hash].reasons);
                let entry = &book[&hash];
                assert_eq!((entry.word, entry.requested_at), (42, first));
                let (d, s, n) = entry.previous.unwrap_or_default();
                println!("{} {d} {s} {n}", u8::from(entry.pending));
                assert!(complete(&mut book, hash, (8, 10, 11)).is_some());
                assert_eq!(
                    decide(&mut book, hash, 3, (8, 10, 12), 44, |prev| {
                        assert_eq!(prev, (8, 10, 11));
                        (8, 10, 12)
                    }),
                    Some(44)
                );
            }
        }
    }
}
