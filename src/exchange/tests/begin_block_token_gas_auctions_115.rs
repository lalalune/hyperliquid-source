//! The token gas auctions of node #115's begin_block 0x54a9c70
//! (0x54ac48d..0x54ac702: the list at owner +0x38e0, the collect 0x3d72dd0
//! with 0x42306f0 and the timed wrapper 0x422cff0, then one ledger row per
//! kept item through the recorder 0x51ca4e0 when the word +0xf58 is set),
//! run from the entry by
//! `research/work-items/RE-008-node115-begin-block-token-gas-auctions/verify.py`.
use exchange::begin_block::{
    restart_token_gas_auctions, Bucket, GasAuction, TokenGasAuction, TokenIndexOutOfRange,
};
use exchange::clock::ExchangeTime;

const VECTORS: &str = include_str!("data/begin_block_token_gas_auctions_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn five(text: &str) -> [u8; 5] {
    let v: Vec<u8> = (0..5)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    v.try_into().unwrap()
}

fn list(field: &str) -> Vec<&str> {
    if field == "-" {
        vec![]
    } else {
        field.split(',').collect()
    }
}

fn row(text: &str) -> TokenGasAuction {
    let f: Vec<&str> = text.split('.').collect();
    assert_eq!(f.len(), 10);
    let w: Vec<u64> = f[..8].iter().map(|t| hex(t)).collect();
    assert!(w[0] <= 1, "tag 0 or 1");
    TokenGasAuction {
        auction: GasAuction {
            amount: (w[0] == 1).then_some(w[1]),
            bucket: Bucket {
                interval_ms: w[2].try_into().unwrap(),
                last_bucket: w[3],
            },
            multiplier: w[4],
            value: w[5],
            fallback: w[7],
        },
        token: w[6] as usize,
        pending: five(f[8]),
        previous: five(f[9]),
    }
}

/// The target clears only the tag word, so a restarted row keeps its
/// amount word: compare the tag and the other words.
fn same(model: &TokenGasAuction, text: &str) -> bool {
    let f: Vec<&str> = text.split('.').collect();
    let w: Vec<u64> = f[..8].iter().map(|t| hex(t)).collect();
    let a = &model.auction;
    let tag_ok = match a.amount {
        Some(v) => w[0] == 1 && w[1] == v,
        None => w[0] == 0,
    };
    tag_ok
        && w[2] == a.bucket.interval_ms.get()
        && w[3] == a.bucket.last_bucket
        && w[4] == a.multiplier
        && w[5] == a.value
        && w[6] == model.token as u64
        && w[7] == a.fallback
        && five(f[8]) == model.pending
        && five(f[9]) == model.previous
}

#[test]
fn begin_block_token_gas_auction_vectors_match_node115() {
    let mut count = 0;
    let mut recorded_total = 0;
    for line in VECTORS.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 12, "{line}");
        let name = f[0];
        let words = [
            hex(f[1]) as u32,
            f[2].parse().unwrap(),
            f[3].parse().unwrap(),
        ];
        let time = ExchangeTime::from_words(words).expect("valid time words");
        let present = f[4] == "some";
        let mut rows: Vec<TokenGasAuction> = list(f[5]).into_iter().map(row).collect();
        let precisions: Vec<u8> = if f[6] == "-" {
            vec![]
        } else {
            f[6].split('.').map(|p| p.parse().unwrap()).collect()
        };
        let sink = f[7] != "-";
        let mut calls = vec![];
        let (outcome, recorded) = if present {
            match restart_token_gas_auctions(&mut rows, time, &precisions, |i, on| {
                calls.push(format!("{i}:{}", u8::from(on)))
            }) {
                Ok(kept) if sink => (
                    "done",
                    kept.iter()
                        .map(|k| {
                            format!(
                                "{}:{}:{}",
                                k.index,
                                k.previous
                                    .iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect::<String>(),
                                k.amount
                                    .map_or("-".into(), |a| format!("{:x}", a.to_bits()))
                            )
                        })
                        .collect::<Vec<_>>(),
                ),
                Ok(_) => ("done", vec![]),
                Err(TokenIndexOutOfRange { row, token }) => {
                    assert!(token >= precisions.len(), "{name} row {row}");
                    ("precision-index", vec![])
                }
            }
        } else {
            ("done", vec![])
        };
        assert_eq!(outcome, f[8], "{name}");
        assert_eq!(calls, list(f[9]), "{name}");
        assert_eq!(recorded, list(f[10]), "{name}");
        // With no list the rows are not read; the script reports none.
        let after = list(f[11]);
        if !present {
            assert!(after.is_empty(), "{name}");
            rows.clear();
        }
        assert_eq!(after.len(), rows.len(), "{name}");
        for (m, t) in rows.iter().zip(after) {
            assert!(same(m, t), "{name}: {m:?} vs {t}");
        }
        recorded_total += recorded.len();
        count += 1;
    }
    assert_eq!(count, 26);
    assert_eq!(recorded_total, 33);
}

#[test]
fn a_bad_index_stops_before_the_guard() {
    let mut rows = [TokenGasAuction {
        auction: GasAuction {
            amount: Some(1),
            bucket: Bucket {
                interval_ms: 1.try_into().unwrap(),
                last_bucket: u64::MAX,
            },
            multiplier: 1,
            value: 0,
            fallback: 0,
        },
        token: 0,
        pending: [1; 5],
        previous: [2; 5],
    }];
    let time = ExchangeTime::from_words([0xfd0016, 25, 0]).unwrap();
    let mut calls = 0;
    let out = restart_token_gas_auctions(&mut rows, time, &[], |_, _| calls += 1);
    assert_eq!(out, Err(TokenIndexOutOfRange { row: 0, token: 0 }));
    assert_eq!(calls, 0);
}
