use super::*;
use Failure::Static;
use std::mem::{offset_of, size_of};

const STAMP: [u32; 3] = [0xabcdef, 0x1002, 0x12345678];
fn market() -> Meta {
    let tokens = ["USDC", "PURR", "NEW"]
        .into_iter()
        .map(|name| Token {
            prefix: [0; 6],
            name: name.into(),
            gap: 0,
            spots: vec![],
            rest: [0; 30],
        })
        .collect();
    Meta {
        spots: vec![],
        tokens,
        gap: [0; 87],
        flags: L1Map::Small([(0, false), (1, false), (2, true)].into()),
    }
}

fn reject(m: &mut Meta, pair: [usize; 2], msg: &'static str) {
    let saved = m.spots.clone();
    let links: Vec<_> = m.tokens.iter().map(|t| t.spots.clone()).collect();
    assert_eq!(register(m, STAMP, pair), Err(Static(msg)));
    assert_eq!(m.spots, saved);
    assert!(
        m.tokens
            .iter()
            .zip(links)
            .all(|(t, indices)| t.spots == indices)
    );
}

#[test]
fn offsets() {
    assert_eq!(size_of::<Spot>(), 32);
    assert_eq!(offset_of!(Spot, 1), 16);
    assert_eq!(size_of::<Token>(), 344);
    assert_eq!(offset_of!(Token, name), 48);
    assert_eq!(offset_of!(Token, spots), 80);
    assert_eq!(offset_of!(Meta, tokens), 24);
    assert_eq!(offset_of!(Meta, flags), 0x2e8);
    assert_eq!(size_of::<Result<usize, Failure>>(), 112);
}
#[test]
fn order() {
    let m = &mut market();
    reject(m, [0, 0], "cannot use same base and quote token");
    reject(m, [0, 99], "cannot use USDC as base token");
    reject(m, [999, 2], "token is not quote token");
    reject(m, [999, 99], "token is not quote token");
    reject(m, [2, 0], "unexpected first spot asset");
    m.tokens[1].name = "Purr".into();
    reject(m, [1, 0], "unexpected first spot asset");
    m.tokens[1].name = "PURR!".into();
    reject(m, [1, 0], "unexpected first spot asset");
}
#[test]
fn both_orientations() {
    let m = &mut market();
    assert_eq!(register(m, STAMP, [1, 0]), Ok(0));
    assert_eq!(register(m, STAMP, [2, 1]), Ok(1));
    assert_eq!(m.spots, vec![Spot([1, 0], STAMP), Spot([2, 1], STAMP)]);
    assert!(m.tokens[0].spots.is_empty());
    assert_eq!(m.tokens[1].spots, [0]);
    assert_eq!(m.tokens[2].spots, [1]);
    reject(m, [2, 1], "duplicate spot asset");
    reject(m, [1, 2], "token is not quote token");
    m.flags = L1Map::Large([(0, false), (1, false), (2, false)].into());
    reject(m, [1, 2], "duplicate spot asset");
    assert_eq!(register(m, STAMP, [2, 0]), Ok(2));
    assert_eq!(m.tokens[2].spots, [1, 2]);
}
#[test]
fn tree_and_wrapped_ring() {
    let m = &mut market();
    let mut ring = std::collections::VecDeque::with_capacity(4);
    ring.extend([(5, true), (6, true), (7, true)]);
    for _ in 0..3 {
        ring.pop_front();
    }
    ring.extend([(0, true), (2, false), (3, true)]);
    assert!(!ring.as_slices().1.is_empty());
    m.flags = L1Map::Small(ring);
    reject(m, [1, 0], "token is not quote token");
    assert_eq!(register(m, STAMP, [1, 2]), Ok(0));
    m.flags = L1Map::Large((0..120).map(|i| (i, i != 112)).collect());
    reject(m, [1, 111], "token is not quote token");
    reject(m, [1, 120], "token is not quote token");
    assert_eq!(register(m, STAMP, [1, 112]), Ok(1));
}
#[test]
fn last_slot() {
    let m = &mut market();
    m.spots.resize(99_998, Spot([1, 0], STAMP));
    assert_eq!(register(m, STAMP, [2, 0]), Ok(99_998));
    assert_eq!(m.tokens[2].spots, [99_998]);
    reject(m, [0, 0], "too many spots");
    reject(m, [2, 1], "too many spots");
}
#[test]
#[should_panic(expected = "Option::unwrap")]
fn missing_base_with_valid_quote() {
    let _ = register(&mut market(), STAMP, [3, 0]);
}
