//! Layout and behaviour checks for node #115 0x3c0a5b0 (question_outcome), RE-007.

#[path = "../src/main.rs"]
#[allow(dead_code)]
mod qo;

use indexmap::IndexMap;
use qo::{question_outcome, side_slots, Asset, Book, Code, Ctx, RiskError, Row, Slot, Token};
use std::mem::{offset_of, size_of};

fn book() -> Book {
    Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), assets: IndexMap::new() }
}

fn question(row: u64, outcomes: u64) -> Asset {
    let mut rest = [0; 10];
    rest[3] = row;
    rest[6] = outcomes;
    Asset { name: String::new(), rest }
}

fn row(x: u64, y: u64) -> Row {
    let mut rest = [0; 16];
    rest[3] = x;
    rest[7] = y;
    Row { wide: 0, rest }
}

fn ctx() -> Ctx {
    let tok = |pxs: Vec<u64>| Token { head: [0; 10], pxs, tail: [0; 30] };
    Ctx {
        slots: vec![Slot { key: 0, rest: [10, 0, 0] }, Slot { key: 0, rest: [20, 0, 0] }, Slot { key: 0, rest: [10, 0, 0] }],
        tokens: vec![tok(vec![0]), tok(vec![1]), tok(vec![2]), tok(vec![])],
    }
}

fn code(r: Result<&Asset, RiskError>) -> Result<u64, String> {
    match r {
        Ok(q) => Ok(q.rest[3]),
        Err(RiskError::Static(s)) => Err(s.to_string()),
        Err(RiskError::Sub(c)) => Err(format!("sub {}", c as u8)),
        Err(_) => Err("other".to_string()),
    }
}

#[test]
fn layouts_match_target_offsets() {
    assert_eq!(offset_of!(Book, rows), 0x90);
    assert_eq!(offset_of!(Book, assets), 0xd8); // len +0xe8, hasher +0x110
    assert_eq!(offset_of!(Asset, rest) + 3 * 8, 0x30);
    assert_eq!(offset_of!(Asset, rest) + 6 * 8, 0x48);
    assert_eq!(size_of::<Result<&Asset, RiskError>>(), size_of::<RiskError>()); // Ok lives in the tag niche (0x1a2)
    assert_eq!(size_of::<(Result<u64, Code>, Result<u64, Code>)>(), 0x20);
}

#[test]
fn question_outcome_paths() {
    let mut b = book();
    let c = ctx();
    assert_eq!(code(question_outcome(&b, 7, 10, &c)), Err("sub 8".into()));
    b.assets.insert(7, question(50, 100));
    assert_eq!(code(question_outcome(&b, 7, 10, &c)), Err("too many outcomes for question".into()));
    b.assets.insert(7, question(50, 99));
    assert_eq!(code(question_outcome(&b, 7, 10, &c)), Err("sub 8".into())); // no row
    b.rows.insert(50, row(0, 1)); // slots 10 and 20 differ
    assert_eq!(code(question_outcome(&b, 7, 10, &c)), Err("sub 8".into()));
    b.rows.insert(50, row(0, 3)); // token 3 has no px
    assert_eq!(code(question_outcome(&b, 7, 10, &c)), Err("sub 8".into()));
    b.rows.insert(50, row(0, 2)); // both sides reach slot value 10
    assert_eq!(code(question_outcome(&b, 7, 10, &c)), Ok(50));
    assert_eq!(code(question_outcome(&b, 7, 11, &c)), Err("outcome not compatible with question".into()));
    b.assets.insert(8, question(50, 0));
    assert_eq!(code(question_outcome(&b, 8, 10, &c)), Ok(50));
}

#[test]
fn side_slots_follow_both_sides() {
    let c = ctx();
    let (a, b) = side_slots(&row(1, 3), &c);
    assert_eq!(a, Ok(20));
    assert_eq!(b, Err(Code::NoPx));
}
