use super::*;
use std::collections::{BTreeMap, VecDeque};
use std::mem::{offset_of, size_of};

fn state(rate: u64) -> Meta {
    let token = Token {
        prefix: [0; 35],
        rate,
        data: [0; 34],
        address: Some([42; 20]),
    };
    Meta {
        spots: vec![],
        tokens: vec![token],
        other: [0; 0x2e8 - 0x30],
        classes: L1Map::default(),
    }
}

fn get(m: &Meta, n: u64) -> u64 {
    let (account, amount) = recipient(m, 0, n).unwrap();
    assert_eq!(account, [42; 20]);
    amount
}

#[test]
fn layout() {
    assert_eq!(size_of::<Token>(), 0x158);
    assert_eq!(offset_of!(Token, rate), 0x118);
    assert_eq!(offset_of!(Token, address), 0x142);
    assert_eq!(offset_of!(Meta, tokens), 0x18);
    assert_eq!(offset_of!(Meta, classes), 0x2e8);
    assert_eq!(size_of::<Option<(Address, u64)>>(), 40);
}

#[test]
fn absent_address_and_bounds() {
    let mut m = state(100000);
    m.tokens[0].address = None;
    assert_eq!(recipient(&m, 0, 30), None);
    for key in [1, usize::MAX] {
        assert!(std::panic::catch_unwind(|| recipient(&m, key, 30)).is_err());
    }
}

#[test]
fn ring_membership() {
    let mut m = state(50000);
    for flag in [false, true] {
        let mut ring = VecDeque::with_capacity(4);
        ring.push_back((0, flag));
        ring.push_back((2, false));
        ring.push_back((4, false));
        ring.push_back((6, false));
        ring.rotate_right(1);
        ring.pop_front();
        ring.push_front((0, flag));
        // Keep keys unique and sorted across the wrap.
        ring[1] = (1, false);
        assert!(!ring.as_slices().1.is_empty());
        m.classes = L1Map::Small(ring);
        assert_eq!(get(&m, 51), 0);
        m.classes.remove(&0);
        assert_eq!(get(&m, 51), 25);
    }
}

#[test]
fn tree_membership() {
    let mut m = state(25000);
    m.classes = L1Map::Large(BTreeMap::new());
    assert_eq!(get(&m, 11), 2);
    m.classes = L1Map::Large((1..160).map(|k| (k, true)).collect());
    assert_eq!(get(&m, 11), 2);
    for flag in [false, true] {
        m.classes.insert(0, flag);
        assert_eq!(get(&m, 11), 0);
        m.tokens[0].rate = 0;
        assert_eq!(get(&m, u64::MAX), 0);
        m.tokens[0].rate = 25000;
    }
}

#[test]
fn cap_and_truncation() {
    for (rate, n, want) in [
        (0, 9, 0),
        (1, 99999, 0),
        (1, 100000, 1),
        (25000, 7, 1),
        (100000, 101, 101),
        (101000, 100, 101),
        (101001, 100000, 0),
        (u64::MAX, u64::MAX, 0),
        (101000, u64::MAX, u64::MAX),
    ] {
        assert_eq!(get(&state(rate), n), want);
    }
}

#[test]
fn float_precision() {
    assert_eq!(get(&state(100000), (1 << 53) + 1), 1 << 53);
    assert_eq!(get(&state(100000), (1 << 53) + 3), (1 << 53) + 4);
    assert_eq!(get(&state(100000), u64::MAX), u64::MAX);
}

#[test]
fn setter_and_recipient_boundaries() {
    use node115_assets::meta::{
        DeployerFeeShareError::*, update_deployer_trading_fee_share as set,
    };
    let mut m = state(0);
    m.tokens.resize_with(197, || state(0).tokens.pop().unwrap());
    let amount = 100_000;
    for (key, chain, old, proposed, transition, credit) in [
        (195, 3, 0, 100_000, Ok(100_000), 100_000),
        (195, 3, 0, 100_001, Err(ExceedsMax), 0),
        (195, 3, 0, 101_000, Err(ExceedsMax), 0),
        (195, 3, 50_000, 0, Err(CannotResetLegacy), 50_000),
        (195, 3, 50_000, 49_999, Ok(49_999), 49_999),
        (196, 3, 0, 100_000, Err(CannotIncrease), 0),
        (196, 3, 50_000, 0, Ok(0), 0),
        (195, 2, 50_000, 0, Ok(0), 0),
        (196, 3, 101_000, 100_001, Err(ExceedsMax), 101_000),
    ] {
        let result = set(key, old, proposed, chain);
        assert_eq!(result, transition);
        let index = key as usize;
        m.tokens[index].rate = result.unwrap_or(old);
        assert_eq!(recipient(&m, index, amount), Some(([42; 20], credit)));
    }
}

#[path = "rate.rs"]
#[allow(dead_code)]
mod json;

#[test]
fn fee_from_json() {
    // Exercise the one-field projection and the standalone number visitor.
    // The full 13-field TokenInfo envelope is checked separately in the ELF.
    for (rate, credit) in [
        (0, 0),
        (100_000, 100_000),
        (100_001, 100_001),
        (101_000, 101_000),
        (101_001, 0),
        (u64::MAX, 0),
    ] {
        let text = rate.to_string();
        assert_eq!(json::rate(&text).unwrap(), rate);
        for encoded in [
            format!(r#"{{"deployer_trading_fee_share":{text}}}"#),
            format!("[{text}]"),
        ] {
            let decoded = json::read(&encoded).unwrap().deployer_trading_fee_share;
            assert_eq!(decoded, rate);
            assert_eq!(get(&state(decoded), 100_000), credit);
        }
    }
}

#[test]
fn invalid_fee_from_json() {
    for text in ["-1", "1.0", "1e5", "18446744073709551616", "null", r#""1""#] {
        assert!(json::rate(text).is_err());
        assert!(json::read(&format!("[{text}]")).is_err());
    }
    for text in [
        "{}",
        "[]",
        r#"{"deployer_trading_fee_share":1,"deployer_trading_fee_share":2}"#,
    ] {
        assert!(json::read(text).is_err());
    }
}
