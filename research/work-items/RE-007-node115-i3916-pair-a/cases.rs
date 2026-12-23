//! Synthetic prices test the reconstructed path only.
use super::*;
use std::cell::RefCell;

thread_local! {
    static READS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn price(_: *const u8, pair: usize, context: &u64) -> u64 {
    READS.with(|r| r.borrow_mut().push(pair));
    match pair {
        0 => 3,
        1 => 91,
        2 => *context,
        _ => unreachable!(),
    }
}

fn token(pairs: Vec<usize>, size: u8, wei: u8) -> Token {
    Token {
        head: [0; 9],
        size,
        wei,
        pad: [0; 6],
        pairs,
        rest: [0; 30],
    }
}

fn fixture() -> Spot {
    Spot {
        head: [0; 2],
        middle: [0; 3],
        meta: Meta {
            pairs: vec![[1, 2, 0, 0], [1, 0, 0, 0], [2, 0, 0, 0]],
            tokens: vec![
                token(vec![], 0, 0),
                token(vec![0], 1, 3),
                token(vec![2], 1, 2),
            ],
        },
        book: book::Book {
            ids: Default::default(),
            ids2: Default::default(),
            rows: Default::default(),
            assets: Default::default(),
        },
    }
}

#[test]
fn bridge_uses_original_pairs_quote_and_truncates_before_retry() {
    let mut s = fixture();
    assert_eq!(std::mem::size_of::<Token>(), 344);
    assert_eq!(std::mem::offset_of!(Token, pairs), 80);
    assert_eq!(std::mem::offset_of!(Spot, book), 0x58);
    assert_eq!(route(&s, 1, &11), 3);
    assert_eq!(READS.with(|r| r.take()), [2, 0]);
    assert_eq!(
        route(&s, 1, &9_223_372_036_854_775_809),
        2_767_011_611_056_432_740
    );
    s.meta.tokens[2].wei = 1;
    assert_eq!(route(&s, 1, &u64::MAX), 0);
}

#[test]
fn direct_wins_and_missing_bridge_skips_reads() {
    let mut s = fixture();
    assert_eq!(route(&s, 0, &11), 0);
    s.meta.tokens[2].pairs.clear();
    assert_eq!(route(&s, 1, &11), 0);
    assert!(READS.with(|r| r.take()).is_empty());
    s.meta.tokens[1].pairs.push(1);
    assert_eq!(route(&s, 1, &11), 91);
    assert_eq!(READS.with(|r| r.take()), [1]);
}

#[test]
#[should_panic]
fn invalid_quote_exponent() {
    let mut s = fixture();
    s.meta.tokens[2].wei = 0;
    route(&s, 1, &11);
}
