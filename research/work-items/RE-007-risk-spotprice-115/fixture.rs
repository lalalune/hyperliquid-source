use super::*;
use std::cell::RefCell;
use std::mem::{offset_of, size_of};

thread_local! {
    static READS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn ctx_lv(_: &Spot, pair: usize, books: &Vec<PriceBook>) -> u64 {
    READS.with(|trace| trace.borrow_mut().push(pair));
    books[pair].0[33]
}

fn token(pairs: Vec<usize>) -> Token {
    Token {
        head: [0; 9],
        sz_decimals: 3,
        wei_decimals: 4,
        reserved: [0; 6],
        pairs,
        rest: [0; 30],
    }
}

fn example() -> Spot {
    Spot {
        head: [0; 2],
        meta: meta::SpotMeta {
            spot_infos: vec![[1, 2, 0, 0], [1, 0, 0, 0], [2, 0, 0, 0], [1, 3, 0, 0]],
            tokens: vec![
                token(vec![]),
                token(vec![0, 1]),
                token(vec![2]),
                token(vec![]),
            ],
        },
        middle: [0; 3],
        book: book::Book {
            ids: Default::default(),
            ids2: Default::default(),
            rows: Default::default(),
            assets: Default::default(),
        },
        reserved: [0; 19],
        halted: Default::default(),
    }
}

fn check(s: &Spot, key: usize, prices: &[u64], result: u64, calls: &[usize]) {
    let books = prices.iter().map(|p| PriceBook([*p; 36])).collect();
    assert_eq!(route(s, key, &books), result);
    READS.with(|trace| assert_eq!(trace.take(), calls));
}

#[test]
fn common_layout() {
    assert_eq!(offset_of!(Spot, meta), 0x10);
    assert_eq!(offset_of!(Spot, book), 0x58);
    assert_eq!(offset_of!(book::Book, ids2), 0x48);
    assert_eq!(offset_of!(book::Book, rows), 0x90);
    assert_eq!(offset_of!(book::Book, assets), 0xd8);
    assert_eq!(offset_of!(Spot, halted), 0x210);
    assert_eq!(size_of::<PriceBook>(), 0x120);
    assert_eq!(size_of::<Token>(), 0x158);
    assert_eq!(offset_of!(Token, pairs), 0x50);
    assert_eq!(offset_of!(Token, sz_decimals), 0x48);
    assert_eq!(offset_of!(Token, wei_decimals), 0x49);
}

#[test]
fn suppression_precedes_token_check() {
    let mut s = example();
    check(&s, 0, &[], 0, &[]);
    for k in [1, 99] {
        s.book.ids.insert(k, k + 10);
        s.book.ids2.insert(k + 10, k + 20);
        let mut row = book::Asset {
            name: String::new(),
            rest: [0; 10],
        };
        row.rest[3] = k + 10;
        s.book.assets.insert(k + 20, row);
        check(&s, k as usize, &[], 0, &[]);
        check(&s, 1, &[], 0, &[]);
    }
    s.book.assets.get_mut(&21).unwrap().rest[3] = 0;
    check(&s, 1, &[88, 99], 99, &[1]);
    s.book.assets.clear();
    check(&s, 1, &[88, 99], 99, &[1]);
}

#[test]
fn direct_precedes_first_bridge_even_if_zero() {
    let mut s = example();
    s.meta.tokens[1].pairs.push(usize::MAX);
    check(&s, 1, &[40, 11, 7], 11, &[1]);
    check(&s, 1, &[40, 0, 7], 0, &[1]);
    check(&s, 3, &[], 0, &[]);
}

#[test]
fn only_first_bridge_without_recursion() {
    let mut s = example();
    s.meta.tokens[1].pairs = vec![3, 0];
    check(&s, 1, &[], 0, &[]);
    s.meta.tokens[1].pairs = vec![0];
    check(&s, 1, &[11, 0, 7], 7, &[2, 0]);
    check(&s, 1, &[11, 0, 0], 0, &[2, 0]);
    s.meta.tokens[2].pairs = vec![0];
    check(&s, 1, &[], 0, &[]);
}

#[test]
fn combined_product_boundary_paths() {
    let mut s = example();
    s.meta.tokens[1].pairs = vec![0];
    for (a, b, expected) in [
        (10, u64::MAX, u64::MAX),
        (u64::MAX, 10, u64::MAX),
        (u64::MAX, 3, 5_534_023_222_112_865_483),
        (u64::MAX, 11, 0),
        (3, 2, 0),
    ] {
        check(&s, 1, &[b, 0, a], expected, &[2, 0]);
    }
    s.meta.tokens[2].wei_decimals = 22;
    check(&s, 1, &[1, 0, u64::MAX], 1, &[2, 0]);
}

#[test]
#[should_panic(expected = "Option::unwrap")]
fn missing_token() {
    route(&example(), 4, &vec![]);
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn invalid_pair_before_direct() {
    let mut s = example();
    s.meta.tokens[1].pairs.insert(0, 4);
    route(&s, 1, &vec![]);
}

#[test]
#[should_panic(expected = "Option::unwrap")]
fn missing_intermediate() {
    let mut s = example();
    s.meta.tokens[1].pairs = vec![0];
    s.meta.spot_infos[0][1] = 4;
    route(&s, 1, &vec![]);
}

#[test]
#[should_panic(expected = "Option::unwrap")]
fn bridge_scale_overflow() {
    let mut s = example();
    s.meta.tokens[1].pairs = vec![0];
    s.meta.tokens[2].wei_decimals = 23;
    check(&s, 1, &[1, 0, 1], 0, &[2, 0]);
}

#[test]
#[should_panic(expected = "Option::unwrap")]
fn bridge_scale_underflow() {
    let mut s = example();
    s.meta.tokens[1].pairs = vec![0];
    s.meta.tokens[2].wei_decimals = 2;
    check(&s, 1, &[1, 0, 1], 0, &[2, 0]);
}

#[test]
#[should_panic(expected = "index out of bounds")]
fn invalid_intermediate_pair() {
    let mut s = example();
    s.meta.tokens[1].pairs = vec![0];
    s.meta.tokens[2].pairs = vec![4];
    route(&s, 1, &vec![]);
}
