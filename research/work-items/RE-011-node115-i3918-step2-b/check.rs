// MIT. Exercise the Rust callback with ABI bytes, a user tree and both inner map layouts.
use balances::{Accounts, BoleState, PositionEntry, Reserve, User};
use std::collections::BTreeMap;

const ADDRESS: [u8; 20] = *b"abcdefghijklmnopqrst";

fn args(len: usize, token: u64) -> Vec<u8> {
    let mut bytes = vec![0; len.max(64)];
    bytes[12..32].copy_from_slice(&ADDRESS);
    bytes[56..64].copy_from_slice(&token.to_be_bytes());
    bytes.truncate(len);
    bytes
}

fn fixture(
    token: u64,
    values: [u64; 4],
    indices: [u64; 2],
    reserve_hit: bool,
    position_hit: bool,
    rings: u8,
) -> Lending {
    let keys = |hit: bool| {
        let mut keys: Vec<_> = (0..30)
            .map(|n| token.wrapping_sub(15).wrapping_add(n))
            .filter(|k| hit || *k != token)
            .collect();
        keys.sort_unstable();
        keys
    };
    let reserve = |key| {
        let [borrow_index, supply_index] = if key == token { indices } else { [1, 2] };
        Reserve {
            borrow_index,
            supply_index,
            ..Reserve::default()
        }
    };
    let key_amounts = |key| {
        if key == token {
            values
        } else {
            [123, 456, 789, 1011]
        }
    };
    let tokens = keys(reserve_hit).into_iter();
    let reserves = if rings & 1 != 0 {
        Store::Ring(split(tokens.map(|key| Entry {
            key,
            reserve: reserve(key),
        })))
    } else {
        Store::Tree(tokens.map(|k| (k, reserve(k))).collect())
    };
    let tokens = keys(position_hit).into_iter();
    let positions = if rings & 2 != 0 {
        Positions::Ring(split(tokens.map(|token| PositionEntry {
            token,
            amounts: key_amounts(token),
        })))
    } else {
        Positions::Tree(tokens.map(|k| (k, key_amounts(k))).collect())
    };
    let user = User {
        positions,
        unread: [0; 3],
    };
    Lending {
        prefix: BoleState {
            unread_00: [0; 11],
            reserves,
            fee_rate: 0,
        },
        unread_80: 0,
        users: BTreeMap::from([(ADDRESS, user)]),
    }
}

fn split<T>(items: impl ExactSizeIterator<Item = T>) -> VecDeque<T> {
    let mut ring = VecDeque::with_capacity(items.len());
    ring.extend(items);
    // Shift the physical start while keeping all keys in the same logical order.
    let mut result = VecDeque::with_capacity(ring.len());
    for item in ring.drain(..10).rev() {
        result.push_front(item);
    }
    result.append(&mut ring);
    assert!(!result.as_slices().1.is_empty());
    result
}

fn run(input: &[u8], limit: u64, count: u64, state: &Lending) -> String {
    let spot = Spot {
        unread_00: [0; 2],
        assets: assets::SpotAssets { pairs: vec![] },
        unread_28: [0; 2],
        count: count as usize,
        unread_40: [0; 102],
        accounts: Accounts([0; 11]),
    };
    let ctx = ReadContext {
        unread_00: 0,
        dexes: &Clearinghouses(vec![]),
        spot: &spot,
        unread_18: [0; 6],
        lending: state,
    };
    match lending_position(&ctx, input, limit) {
        Ok(out) => {
            let body: String = out.bytes.iter().map(|b| format!("{b:02x}")).collect();
            format!("reply {} {body}", out.gas_used)
        }
        Err(Halt::OutOfGas) => "out_of_gas".into(),
        Err(Halt::Other(s)) if s == "Invalid input" => "invalid_input".into(),
        Err(Halt::Other(s)) if s == "Bole(0)" => "code_f1".into(),
        Err(Halt::Other(s)) if s.starts_with("UnknownToken(") => "code_fa".into(),
        _ => panic!("unexpected result"),
    }
}

fn main() {
    use std::io::BufRead;
    let mut counts = BTreeMap::new();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        if line.starts_with('#') || line.starts_with("kind\t") {
            continue;
        }
        let v: Vec<_> = line.split('\t').collect();
        let n = |i: usize| v[i].parse::<u64>().unwrap();
        if !(64..=4000).contains(&n(1)) || n(3) != 128 {
            continue;
        }
        let token = if v[4] == "1" { n(5) } else { 0 };
        let mut input = args(n(1) as usize, token);
        if v[4] == "0" {
            input[32] = 1
        }
        let expected = if v[15] == "reply" {
            format!("reply {} {}", v[16], v[21])
        } else {
            v[15].into()
        };
        for rings in 0..4 {
            let state = fixture(
                token,
                [n(9), n(10), n(11), n(12)],
                [n(13), n(14)],
                v[7] == "1",
                v[8] == "1",
                rings,
            );
            assert_eq!(
                run(&input, n(2), n(6), &state),
                expected,
                "case {} layout {rings}",
                v[0]
            );
        }
        *counts.entry(v[15].to_string()).or_insert(0u32) += 1;
    }
    println!("target rows x 4 layouts {counts:?}");
    assert_eq!(counts.values().sum::<u32>(), 208);
    for rings in 0..4 {
        let state = fixture(
            7,
            [11, u64::MAX, 33, 5],
            [u64::MAX, balances::SCALE],
            true,
            true,
            rings,
        );
        let reply = |gas| format!("reply {gas} {:064x}{:064x}{:064x}{:064x}", 0, 0, 33, 5);
        for len in [64, 65, 1999, 2000] {
            let input = args(len, 7);
            let gas = 1000 + 33 * (len as u64 + 128);
            assert_eq!(run(&input, gas, 8, &state), reply(gas));
            assert_eq!(run(&input, gas - 1, 8, &state), "out_of_gas");
        }
        for len in 0..64 {
            assert_eq!(run(&args(len, 7), u64::MAX, 8, &state), "invalid_input");
        }
        assert_eq!(run(&args(2001, 7), u64::MAX, 8, &state), "out_of_gas");
        assert_eq!(run(&args(64, 7), u64::MAX, 7, &state), "code_fa");
        for i in 0..64 {
            let mut corrupt = args(64, 7);
            corrupt[i] ^= 1;
            match i {
                0..=11 | 32..=55 => assert_eq!(run(&corrupt, 3112, 8, &state), "invalid_input"),
                12..=31 => assert_eq!(run(&corrupt, 3112, 8, &state), "code_f1"),
                56..=62 => assert_eq!(run(&corrupt, 3112, 8, &state), "code_fa"),
                63 => assert_eq!(run(&corrupt, 3112, 8, &state), "out_of_gas"),
                _ => unreachable!(),
            }
            assert_eq!(run(&corrupt, 3111, 8, &state), "out_of_gas");
        }
    }
    println!("four layouts passed short inputs, cap, exact gas, underpayment, overflow and 64 single-byte changes before and at input gas");
}
