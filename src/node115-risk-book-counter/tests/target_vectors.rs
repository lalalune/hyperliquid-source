//! Layout and behaviour checks for node #115 0x3c06980 (counter_quote), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod counter;

use counter::{counter_quote, Book, Code, Ctx, Row, Slot, Token, Quote};
use indexmap::IndexMap;
use std::mem::{offset_of, size_of};

fn row(x: u64, y: u64) -> Row {
    let mut rest = [0; 16];
    rest[3] = x;
    rest[7] = y;
    Row { wide: 0, rest }
}

fn token(pxs: Vec<u64>) -> Token {
    Token { head: [0; 10], pxs, tail: [0; 30] }
}

fn quote(r: Result<Quote, Code>) -> Result<(u64, u64), Code> {
    r.map(|q| (q.px, q.room.get()))
}

#[test]
fn layouts_match_target_offsets() {
    assert_eq!(offset_of!(Book, rows), 0x90); // len +0xa0, hasher +0xc8/+0xd0
    assert_eq!(size_of::<Row>(), 0x90); // bucket 0xa0, key +0x98
    assert_eq!(offset_of!(Row, rest) + 3 * 8, 0x18);
    assert_eq!(offset_of!(Row, rest) + 7 * 8, 0x38);
    assert_eq!(size_of::<Slot>(), 0x20);
    assert_eq!(size_of::<Token>(), 0x158);
    assert_eq!(offset_of!(Token, pxs), 0x50); // ptr +0x58, len +0x60
    assert_eq!(offset_of!(Ctx, tokens), 0x18); // ptr +0x20, len +0x28
    assert_eq!(size_of::<Result<Quote, Code>>(), 0x10);
}

#[test]
fn counter_quote_paths() {
    let mut b = Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), assets: IndexMap::new() };
    let ctx = Ctx {
        slots: vec![Slot { key: 5, rest: [0; 3] }, Slot { key: 6, rest: [0; 3] }],
        tokens: vec![token(vec![]), token(vec![11]), token(vec![1, 2]), token(vec![33])],
    };
    assert_eq!(quote(counter_quote(&b, 0, 0, &ctx)), Err(Code::NoId));
    b.ids.insert(5, 50);
    assert_eq!(quote(counter_quote(&b, 0, 0, &ctx)), Err(Code::NoRow));
    b.rows.insert(50, row(5, 5));
    assert_eq!(quote(counter_quote(&b, 0, 0, &ctx)), Err(Code::SameSide));
    b.rows.insert(50, row(5, 3));
    assert_eq!(quote(counter_quote(&b, 0, 0, &ctx)), Ok((33, 100_000_000)));
    b.rows.insert(50, row(1, 5));
    assert_eq!(quote(counter_quote(&b, 0, 40, &ctx)), Ok((11, 99_999_960)));
    assert_eq!(quote(counter_quote(&b, 0, 100_000_000, &ctx)), Err(Code::Full));
    assert_eq!(quote(counter_quote(&b, 0, 100_000_001, &ctx)), Err(Code::TooBig));
    b.rows.insert(50, row(2, 5));
    assert_eq!(quote(counter_quote(&b, 0, 0, &ctx)), Err(Code::NoPx));
    b.rows.insert(50, row(0, 5));
    assert_eq!(quote(counter_quote(&b, 0, 200_000_000, &ctx)), Err(Code::NoPx)); // px check before amount
    for k in [0, u64::MAX, 1 << 50] {
        b.ids.insert(k, k ^ 1);
    }
    b.ids.insert(6, 50);
    b.rows.insert(50, row(6, 1));
    assert_eq!(quote(counter_quote(&b, 1, 7, &ctx)), Ok((11, 99_999_993)));
}

#[test]
#[should_panic]
fn slot_index_out_of_bounds_panics() {
    let b = Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), assets: IndexMap::new() };
    let ctx = Ctx { slots: vec![], tokens: vec![] };
    let _ = counter_quote(&b, 0, 0, &ctx);
}

#[test]
#[should_panic]
fn missing_token_unwrap_panics() {
    let mut b = Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), assets: IndexMap::new() };
    b.ids.insert(5, 50);
    b.rows.insert(50, row(5, 9));
    let ctx = Ctx { slots: vec![Slot { key: 5, rest: [0; 3] }], tokens: vec![] };
    let _ = counter_quote(&b, 0, 0, &ctx);
}
