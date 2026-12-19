//! Per-user spot dust selection 0x38d9ee0 of node #115's spot period step,
//! run by
//! `research/work-items/RE-008-node115-begin-block-spot-dust-select/verify.py`
//! (best prices served per book, everything else including the value
//! conversion 0x434f660 and Chrono's calendar run as target code).
//! Columns: name, user, chain, now, native token, opted-out users, tokens
//! (sz/wei/spots/deployed), spot quote tokens, best bid/ask per book,
//! balances (token/total/hold), map form, outcome, books read.
use std::collections::BTreeSet;

use exchange::spot_dust::{select_spot_dust, DustBalance, DustMarkets, DustPanic, DustToken};

const VECTORS: &str = include_str!("data/begin_block_spot_dust_select_115.tsv");

fn time(field: &str) -> [u32; 3] {
    let mut it = field.split('.');
    let date = u32::from_str_radix(it.next().unwrap(), 16).unwrap();
    [date, it.next().unwrap().parse().unwrap(), it.next().unwrap().parse().unwrap()]
}

fn list(field: &str, sep: char) -> Vec<&str> {
    if field == "-" {
        Vec::new()
    } else {
        field.split(sep).filter(|s| !s.is_empty()).collect()
    }
}

fn user(hex: &str) -> [u8; 20] {
    let mut out = [0u8; 20];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn nums(field: &str) -> Vec<u64> {
    field.split('/').map(|v| v.parse().unwrap()).collect()
}

#[test]
fn spot_dust_selection_matches_node115() {
    let (mut dust, mut none, mut panics) = (0, 0, 0);
    for line in VECTORS.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 13, "{line}");
        let opted: BTreeSet<[u8; 20]> = list(f[5], '+').into_iter().map(user).collect();
        let tokens: Vec<DustToken> = list(f[6], ';')
            .into_iter()
            .map(|t| {
                let p: Vec<&str> = t.split('/').collect();
                DustToken {
                    sz_decimals: p[0].parse().unwrap(),
                    wei_decimals: p[1].parse().unwrap(),
                    spots: list(p[2], '+').iter().map(|s| s.parse().unwrap()).collect(),
                    deployed: time(p[3]),
                }
            })
            .collect();
        let quotes: Vec<u64> = list(f[7], '+').iter().map(|q| q.parse().unwrap()).collect();
        let books: Vec<(u64, u64)> = list(f[8], '+')
            .into_iter()
            .map(|b| {
                let v = nums(b);
                (v[0], v[1])
            })
            .collect();
        let balances: Vec<DustBalance> = list(f[9], '+')
            .into_iter()
            .map(|b| {
                let v = nums(b);
                DustBalance { token: v[0], total: v[1], hold: v[2] }
            })
            .collect();
        let markets = DustMarkets {
            native_token: (f[4] != "-").then(|| f[4].parse().unwrap()),
            opted_out: &opted,
            tokens: &tokens,
            spot_quotes: &quotes,
            best_prices: &books,
            chain: f[2].parse().unwrap(),
            now: time(f[3]),
        };
        let got = select_spot_dust(&markets, user(f[1]), &balances);
        let want = match f[11] {
            "none" => Ok(None),
            "panic spot_meta.rs:119@38d9ee0" => Err(DustPanic::TokenIndex),
            "panic spot_meta.rs:590@38d9ee0" => Err(DustPanic::SpotIndex),
            "panic books.rs:14@38d9ee0" => Err(DustPanic::BookIndex),
            "panic spot_meta.rs:1206@434f660" => Err(DustPanic::ValueScale),
            other => {
                let rows = other.strip_prefix("dust ").expect(line);
                Ok(Some(
                    rows.split(',')
                        .map(|r| {
                            let (t, a) = r.split_once(':').unwrap();
                            (t.parse().unwrap(), a.parse().unwrap())
                        })
                        .collect(),
                ))
            }
        };
        assert_eq!(got, want, "{line}");
        match want {
            Ok(Some(_)) => dust += 1,
            Ok(None) => none += 1,
            Err(_) => panics += 1,
        }
    }
    assert_eq!((dust, none, panics), (53, 90, 5));
}
