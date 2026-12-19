//! begin_block 0x54a9c70's loop over the spot dust map, run from the entry
//! of begin_block up to the order handoff 0x54c9200 by
//! `research/work-items/RE-008-node115-begin-block-spot-dust-order/verify.py`
//! (the spot period step 0x3bf6950 served with the case's groups, best prices
//! served per book, everything else run as target code).
//! Columns: name, chain, tokens (sz/wei/spots), spot universe rows
//! (base/quote), best bid/ask per book, groups (token=amount+...), outcome,
//! books read.
use std::collections::BTreeSet;

use exchange::spot_dust::{
    dust_conversion, DustConversion, DustConversionPanic, DustMarkets, DustToken,
};
use node115_assets::meta::tick_rows::{SpotTicks, TokenPrecision};
use node115_assets::meta::FixedTickIndex;

const VECTORS: &str = include_str!("data/begin_block_spot_dust_order_115.tsv");

fn nums(field: &str) -> Vec<u64> {
    if field == "-" {
        return Vec::new();
    }
    field
        .split(['/', '+'])
        .map(|v| v.parse().unwrap())
        .collect()
}

fn list(field: &str) -> Vec<&str> {
    if field == "-" {
        Vec::new()
    } else {
        field.split(';').collect()
    }
}

#[test]
fn spot_dust_conversion_matches_node115() {
    let mut counts = [0usize; 4];
    for line in VECTORS.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 8, "{line}");
        let chain: u8 = f[1].parse().unwrap();
        let tokens: Vec<DustToken> = list(f[2])
            .iter()
            .map(|t| {
                let (dec, spots) = t.rsplit_once('/').unwrap();
                let d = nums(dec);
                DustToken {
                    sz_decimals: d[0] as u8,
                    wei_decimals: d[1] as u8,
                    spots: nums(spots),
                    deployed: [0xfd0016, 25, 0],
                }
            })
            .collect();
        let universe: Vec<Vec<u64>> = list(f[3]).iter().map(|q| nums(q)).collect();
        let quotes: Vec<u64> = universe.iter().map(|q| q[1]).collect();
        let best: Vec<(u64, u64)> = list(f[4])
            .iter()
            .map(|b| {
                let v = nums(b);
                (v[0], v[1])
            })
            .collect();
        let opted = BTreeSet::new();
        let markets = DustMarkets {
            native_token: None,
            opted_out: &opted,
            tokens: &tokens,
            spot_quotes: &quotes,
            best_prices: &best,
            chain,
            now: [0xfd0016, 25, 0],
        };
        let ticks = SpotTicks {
            pairs: universe
                .iter()
                .map(|q| [q[0] as usize, q[1] as usize, 0, 0])
                .collect(),
            tokens: tokens
                .iter()
                .map(|t| TokenPrecision {
                    reserved: [0; 9],
                    size: t.sz_decimals,
                    wei: t.wei_decimals,
                    rest: [0; 270],
                })
                .collect(),
            reserved: [0; 3],
            fixed: FixedTickIndex {
                entries: &[],
                buckets: &[],
                controls: &[],
                seeds: [0; 2],
            },
        };
        // The loop visits the groups in token order and stops at the first
        // group that is not skipped.
        let mut outcome = "skip".to_string();
        for group in list(f[5]) {
            let (token, amounts) = group.split_once('=').unwrap();
            let token: u64 = token.parse().unwrap();
            match dust_conversion(&markets, &ticks, token, &nums(amounts)) {
                Ok(DustConversion::Skip) => continue,
                Ok(DustConversion::ZeroLots { px }) => {
                    outcome = format!("zero token={token} px={px}");
                }
                Ok(DustConversion::Order { pair, px, size }) => {
                    outcome = format!("order pair={pair} px={px} size={size} flag=0 arg=7");
                }
                Err(p) => {
                    let name = match p {
                        DustConversionPanic::Token => "token",
                        DustConversionPanic::Spot => "spot",
                        DustConversionPanic::Book => "book",
                        DustConversionPanic::Scale => "scale",
                    };
                    outcome = format!("panic {name}");
                }
            }
            break;
        }
        assert_eq!(outcome, f[6], "{}", f[0]);
        let k = ["order", "zero", "skip", "panic"]
            .iter()
            .position(|k| outcome.starts_with(k))
            .unwrap();
        counts[k] += 1;
    }
    assert_eq!(counts, [54, 5, 13, 3]);
}
