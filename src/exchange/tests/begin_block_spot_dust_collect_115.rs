//! The spot period step 0x3bf6950 of node #115 run from its entry, with user
//! rows, by
//! `research/work-items/RE-008-node115-begin-block-spot-dust-collect/verify.py`
//! (best prices served per book, rayon with a zero-thread registry, everything
//! else including the per-user selection 0x38d9ee0 run as target code).
//! Columns: name, chain, tokens (sz/wei; token i trades on spot i, quote
//! token 0), best bid/ask of every book, native token, opted-out user tags,
//! user rows in Vec order (tag:token/total/hold,...), outcome (map form `r`
//! ring or `t` tree, then token+form=tag:amount,... per token), users whose
//! selection ran.
use std::collections::BTreeSet;

use exchange::spot_dust::{collect_spot_dust, DustBalance, DustGroups, DustMarkets, DustToken};

const VECTORS: &str = include_str!("data/begin_block_spot_dust_collect_115.tsv");
const NOW: [u32; 3] = [0xfd0016, 25, 0];

fn tag(hex: &str) -> [u8; 20] {
    [u8::from_str_radix(hex, 16).unwrap(); 20]
}

fn nums(field: &str) -> Vec<u64> {
    field.split('/').map(|v| v.parse().unwrap()).collect()
}

fn form(large: bool) -> char {
    if large {
        't'
    } else {
        'r'
    }
}

fn render(groups: &DustGroups) -> String {
    if groups.is_empty() {
        return "empty".into();
    }
    let parts: Vec<String> = groups
        .iter()
        .map(|(token, users)| {
            let rows: Vec<String> = users
                .iter()
                .map(|(user, amount)| format!("{:02x}:{amount}", user[0]))
                .collect();
            format!("{token}{}={}", form(users.is_large()), rows.join(","))
        })
        .collect();
    format!("{} {}", form(groups.is_large()), parts.join(";"))
}

#[test]
fn spot_dust_collect_matches_node115() {
    let mut count = 0;
    let mut trees = 0;
    for line in VECTORS.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let chain: u8 = f[1].parse().unwrap();
        let tokens: Vec<DustToken> = f[2]
            .split(';')
            .enumerate()
            .map(|(i, t)| {
                let d = nums(t);
                DustToken {
                    sz_decimals: d[0] as u8,
                    wei_decimals: d[1] as u8,
                    spots: vec![i as u64],
                    deployed: NOW,
                }
            })
            .collect();
        let book = nums(f[3]);
        let best = vec![(book[0], book[1]); tokens.len()];
        let quotes = vec![0u64; tokens.len()];
        let native = (f[4] != "-").then(|| f[4].parse().unwrap());
        let opted: BTreeSet<[u8; 20]> = if f[5] == "-" {
            BTreeSet::new()
        } else {
            f[5].split('+').map(tag).collect()
        };
        let users: Vec<([u8; 20], Vec<DustBalance>)> = if f[6] == "-" {
            Vec::new()
        } else {
            f[6].split(' ')
                .map(|u| {
                    let (t, bals) = u.split_once(':').unwrap();
                    let bals = bals
                        .split(',')
                        .map(|b| {
                            let v = nums(b);
                            DustBalance {
                                token: v[0],
                                total: v[1],
                                hold: v[2],
                            }
                        })
                        .collect();
                    (tag(t), bals)
                })
                .collect()
        };
        let markets = DustMarkets {
            native_token: native,
            opted_out: &opted,
            tokens: &tokens,
            spot_quotes: &quotes,
            best_prices: &best,
            chain,
            now: NOW,
        };
        let groups = collect_spot_dust(&markets, &users).expect("no panic in these vectors");
        assert_eq!(render(&groups), f[7], "{}", f[0]);
        if groups.is_large() || groups.iter().any(|(_, u)| u.is_large()) {
            trees += 1;
        }
        count += 1;
    }
    assert_eq!(count, 24);
    assert_eq!(trees, 4);
}
