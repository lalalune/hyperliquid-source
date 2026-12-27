// SPDX-License-Identifier: MIT
//! Compare typed Rust outcomes and call arguments with static #115 traces.

use super::*;
use admission::{Dex, Vault, EXTRA};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;

#[derive(Default)]
struct Trace {
    checks: Vec<u16>,
    walks: Vec<u16>,
    assets: Vec<u32>,
    plan: Option<String>,
    normalized: Option<String>,
    default: u16,
    reject: bool,
}

thread_local! {
    static TRACE: RefCell<Trace> = RefCell::default();
}

const WORDS: [u64; 3] = [0x102030405060708, 0x210ff0f20c0ff00, 0xdeadcafe12345678];

fn key(id: u16) -> Key {
    let mut bytes = core::array::from_fn(|i| i as u8);
    bytes[0] = if id < 256 { 0x23 } else { 0xc7 };
    bytes[18..].copy_from_slice(&id.to_be_bytes());
    bytes
}

fn number(k: &Key) -> u16 {
    let id = u16::from_be_bytes([k[18], k[19]]);
    assert_eq!(k, &key(id));
    id
}

pub fn walk(k: &Key) {
    TRACE.with_borrow_mut(|t| t.walks.push(number(k)));
}

pub fn admission(k: &Key) {
    TRACE.with_borrow_mut(|t| t.checks.push(number(k)));
}

pub fn lookup(id: u32) {
    TRACE.with_borrow_mut(|t| t.assets.push(id));
}

fn text(items: impl Iterator<Item = impl ToString>) -> String {
    items.map(|v| v.to_string()).collect::<Vec<_>>().join(",")
}

fn csv(items: &[impl ToString]) -> String {
    if items.is_empty() {
        "-".to_owned()
    } else {
        text(items.iter().map(|x| x.to_string()))
    }
}

pub fn normalized(default: &Key, rows: &Map<Key, BTreeSet<u64>>) {
    assert_eq!(matches!(rows, Map::Tree(_)), rows.len() > 64);
    let values = rows
        .iter()
        .map(|(k, ids)| {
            let sequence = if ids.is_empty() {
                "-".to_owned()
            } else {
                text(ids.iter())
            };
            format!("{}={}", number(k), sequence)
        })
        .collect::<Vec<_>>();
    TRACE.with_borrow_mut(|t| {
        assert_eq!(t.default, number(default));
        assert!(t.normalized.is_none());
        t.normalized = Some(if values.is_empty() {
            "empty".to_owned()
        } else {
            values.join(";")
        });
    });
}

pub fn downstream(
    _: &mut Exchange,
    account: &Key,
    flag: usize,
    iso: Option<u64>,
    plan: &Prepared,
) -> Result<[u64; 3], Error> {
    assert_eq!(account, &key(777));
    assert_eq!(flag, 0);
    assert_eq!(plan.default, plan.liquidators[0]);
    let iso = iso.map_or_else(|| "-".to_owned(), |n| n.to_string());
    let groups = text(plan.liquidators.iter().map(number));
    assert_eq!(
        matches!(plan.by_asset, Map::Tree(_)),
        plan.by_asset.len() > 64
    );
    let assets = text(
        plan.by_asset
            .iter()
            .map(|(n, k)| format!("{n}:{}", number(k))),
    );
    TRACE.with_borrow_mut(|t| {
        assert!(t.plan.is_none());
        t.plan = Some(format!("{iso}/{groups}/{assets}"));
        if t.reject {
            Err(Error::TradingRejected)
        } else {
            Ok(WORDS)
        }
    })
}

fn map<T>(mode: &str, input: Vec<(Key, T)>) -> Map<Key, T> {
    assert!(input.windows(2).all(|p| p[0].0 < p[1].0));
    match mode {
        "tree" => Map::Tree(input.into_iter().collect()),
        "wrap" | "ring" => {
            let n = input.len();
            let mut rows = VecDeque::with_capacity(n + 2);
            let mut iter = input.into_iter();
            if mode == "wrap" {
                if let Some(first) = iter.next() {
                    rows.push_front(first);
                }
            }
            rows.extend(iter);
            assert_eq!(!rows.as_slices().1.is_empty(), mode == "wrap" && n > 1);
            Map::Ring(rows)
        }
        _ => panic!("bad map mode"),
    }
}

fn list(items: &str) -> impl Iterator<Item = &str> {
    items.split(',').filter(|v| *v != "-")
}

fn as_key(value: &str) -> Key {
    key(value.parse().unwrap())
}

fn exchange(v: &[&str]) -> Exchange {
    let owners = list(v[6]).map(|pair| {
        let (k, next) = pair.split_once(':').unwrap();
        (
            as_key(k),
            Vault {
                opaque: [0; 0xa0],
                owner: as_key(next),
            },
        )
    });
    let dexes = [10000, 5, 8]
        .into_iter()
        .enumerate()
        .map(|(i, n)| Dex {
            infos: vec![[0; 10]; n],
            opaque: [0; 0x378 - 24],
            marker: (i == 2).then(Vec::new),
            tail: [0; 0x510 - 0x378 - 24],
        })
        .collect();
    Exchange {
        prefix: Cell::new([0; 0x90]),
        spot: vec![[42, 0, 0, 0], [43, 0, 0, 0]],
        before_dexes: [0; 0x7c0 + EXTRA - 0x90 - 24],
        dexes,
        before_vaults: [0; 0xa18 - 0x7c0 - 24],
        vaults: map(v[1], owners.collect()),
        before_allowed: [0; 0x41e8 - 0xa18 - 32],
        allowed: list(v[5]).map(|v| (as_key(v), ())).collect(),
    }
}

fn request(v: &[&str]) -> Request {
    if v[7] != "-" {
        return Request::Isolated(v[7].parse().unwrap());
    }
    let outer: u16 = v[10].parse().unwrap();
    let inner: u32 = v[11].parse().unwrap();
    let rows = if outer != 0 {
        (0..outer).map(|i| (key(i), BTreeSet::new())).collect()
    } else if inner != 0 {
        vec![(key(11), (10000..10000 + inner).collect())]
    } else {
        match v[8] {
            "-" => return Request::Cross(None),
            "empty" => Vec::new(),
            rows => rows
                .split(';')
                .map(|pair| {
                    let (k, ids) = pair.split_once('=').unwrap();
                    let assets = if ids == "10000..20001" {
                        (10000..20001).collect()
                    } else {
                        list(ids).map(|s| s.parse().unwrap()).collect()
                    };
                    (as_key(k), assets)
                })
                .collect(),
        }
    };
    Request::Cross(Some(map(v[2], rows)))
}

fn result(reply: Reply) -> String {
    match reply {
        Ok(Response::Liquidated(words)) => {
            assert_eq!(words, WORDS);
            "ok".into()
        }
        Err(Error::Denied) => "24".into(),
        Err(Error::RepeatedAsset(n)) => format!("25:{n}"),
        Err(Error::RepeatedDefault) => "26".into(),
        Err(Error::TradingRejected) => "62".into(),
        Err(Error::UnknownAsset(n)) => format!("64:{n}"),
        Err(Error::DexRejected(n)) => format!("65:{n}"),
        Err(Error::Mismatch(u, k)) => format!("80:{}:{}", number(&u), number(&k)),
        Err(Error::TooMany(_)) => "158".into(),
        Err(Error::Spot(_)) => "174".into(),
        Err(Error::UnknownSpot) => "195".into(),
        _ => panic!("unexpected reply"),
    }
}

#[test]
fn match_target() {
    let mut count = 0;
    for line in include_str!("vectors.tsv").lines().skip(1) {
        let v: Vec<_> = line.split('\t').collect();
        assert_eq!(v.len(), 18);
        let action = Action {
            user: key(777),
            default_liquidator: as_key(v[4]),
            request: request(&v),
        };
        TRACE.replace(Trace {
            reject: v[9] == "1",
            default: v[4].parse().unwrap(),
            ..Trace::default()
        });
        let mut state = exchange(&v);
        let value = result(liquidate(&action, &as_key(v[3]), &mut state));
        let trace = TRACE.take();
        let observed = [
            value,
            trace.plan.unwrap_or_else(|| "-".to_owned()),
            csv(&trace.assets),
            csv(&trace.walks),
            csv(&trace.checks),
            trace.normalized.unwrap_or_else(|| "-".to_owned()),
        ];
        assert_eq!(observed, v[12..], "{} {}/{}", v[0], v[1], v[2]);
        count += 1;
    }
    assert_eq!(count, 354);
    println!("matched {count} target vectors, state shift {EXTRA:#x}");
}
