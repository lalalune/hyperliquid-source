//! RE-007 (#3916): replay the node #115 oracle price computation 0x38b97a0 against
//! `clearinghouse::oracle_compute::compute_price`.
//!
//! research/work-items/RE-007-i3916-risk-oracle-price-compute/emulate.py interprets the #115
//! bytes with tools/x86_115.py and records, per vector, the result or panic, the book row
//! passed to 0x38d26a0, the arguments of 0x3671530 and whether the median 0x452aec0, the
//! collector 0x3d6f370 and the round 0x63efe40 ran.
use clearinghouse::oracle_compute::{
    compute_price, median_u64, premium_offset, premium_ratio, scale_book_price, ComputeInput,
    ComputePanic, ConfigOverride, Premium, PriceConfig,
};
use std::cell::RefCell;
use std::collections::BTreeMap;

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-007-i3916-risk-oracle-price-compute/vectors.tsv");

fn f(hex: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(hex, 16).unwrap())
}

fn opt<T: std::str::FromStr>(s: &str) -> Option<T>
where
    T::Err: std::fmt::Debug,
{
    (s != "-").then(|| s.parse().unwrap())
}

fn items(field: &str) -> Vec<(&str, &str)> {
    if field == "-" {
        return vec![];
    }
    field
        .split(',')
        .map(|e| e.split_once('=').unwrap())
        .collect()
}

fn key(s: &str) -> (u8, u64) {
    let (k, a) = s.split_once(':').unwrap();
    (k.parse().unwrap(), a.parse().unwrap())
}

fn config(s: &str) -> PriceConfig {
    let p: Vec<&str> = s.split('/').collect();
    PriceConfig {
        word: p[0].parse().unwrap(),
        value: f(p[1]),
        mode: p[2].parse().unwrap(),
        byte_a: p[3].parse().unwrap(),
        byte_b: p[4].parse().unwrap(),
    }
}

#[test]
fn every_vector_matches_115() {
    let mut lines = VECTORS.lines();
    let head: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let mut count = 0;
    for line in lines {
        let row: BTreeMap<&str, &str> = head.iter().copied().zip(line.split('\t')).collect();
        let id = row["id"];
        let asset: u64 = row["asset"].parse().unwrap();
        let kind: u8 = row["kind"].parse().unwrap();
        let default = config(row["default"]);
        let overrides: BTreeMap<(u8, u64), ConfigOverride> = items(row["cfg"])
            .into_iter()
            .map(|(k, v)| {
                let p: Vec<&str> = v.split('/').collect();
                let o = ConfigOverride {
                    word: opt(p[0]),
                    value: (p[1] != "-").then(|| f(p[1])),
                    byte_a: p[2].parse().unwrap(),
                    byte_b: p[3].parse().unwrap(),
                    mode: p[4].parse().unwrap(),
                };
                (key(k), o)
            })
            .collect();
        let extra: BTreeMap<(u8, u64), u64> = items(row["extra"])
            .into_iter()
            .map(|(k, v)| (key(k), v.parse().unwrap()))
            .collect();
        let premium: BTreeMap<u64, Premium> = items(row["premium"])
            .into_iter()
            .map(|(a, v)| {
                let p: Vec<&str> = v.split('/').collect();
                let prem = Premium {
                    num: f(p[0]),
                    den: f(p[1]),
                    window: f(p[2]),
                    samples: p[3].parse().unwrap(),
                };
                (a.parse().unwrap(), prem)
            })
            .collect();
        let books: BTreeMap<usize, u64> = items(row["book"])
            .into_iter()
            .map(|(i, v)| (i.parse().unwrap(), v.parse().unwrap()))
            .collect();
        let input = ComputeInput {
            asset,
            px: row["px"].parse().unwrap(),
            kind,
            mode_byte: row["mode"].parse().unwrap(),
            config: overrides
                .get(&(kind, asset))
                .map_or(default, |o| o.merge(&default)),
            books_len: row["books"].parse().unwrap(),
            premium: premium.get(&asset).copied(),
            meta_dex: row["dex"].parse().unwrap(),
            meta_len: row["meta_len"].parse().unwrap(),
            extra: extra.get(&(kind, asset)).copied().unwrap_or(0),
        };
        let calls = RefCell::new(vec![]);
        let got = compute_price(&input, |i| {
            calls.borrow_mut().push(i);
            books.get(&i).copied().unwrap_or(0)
        });
        let book_calls = calls
            .borrow()
            .iter()
            .map(|i| i.to_string())
            .collect::<Vec<_>>();
        let book_calls = if book_calls.is_empty() {
            "-".to_string()
        } else {
            book_calls.join(",")
        };
        assert_eq!(book_calls, row["book_calls"], "{id}: book rows");
        match got {
            Err(ComputePanic::BookIndex { index, len }) => assert_eq!(
                row["status"],
                format!("panic books.rs:14:16 index {index} len {len}"),
                "{id}"
            ),
            Err(ComputePanic::PerpMeta) => {
                assert_eq!(row["status"], "panic perp_meta.rs:163:38", "{id}")
            }
            Ok(c) => {
                assert_eq!(row["status"], format!("ok {}", c.px), "{id}: price");
                let side = c.side.map_or("-".to_string(), |s| {
                    format!(
                        "{}/1/{}/{}/1/{}/{:016x}/{}/{}/{}/1",
                        input.mode_byte,
                        kind,
                        asset,
                        s.word,
                        s.value.to_bits(),
                        s.mode,
                        s.byte_a,
                        s.byte_b
                    )
                });
                assert_eq!(side, row["side"], "{id}: 0x3671530 arguments");
                assert_eq!(
                    c.median as u8,
                    row["median"].parse::<u8>().unwrap(),
                    "{id}: median"
                );
                assert_eq!(
                    c.collect as u8,
                    row["collect"].parse::<u8>().unwrap(),
                    "{id}: collect"
                );
                assert_eq!(
                    c.scaled as u8,
                    row["scaled"].parse::<u8>().unwrap(),
                    "{id}: scaled"
                );
            }
        }
        if got.is_err() {
            // The interpreter records no 0x3671530 call and no median on a panic path.
            assert_eq!(row["side"], "-", "{id}");
            assert_eq!(row["median"], "0", "{id}");
        }
        count += 1;
    }
    assert_eq!(count, 104);
}

#[test]
fn premium_edges() {
    let p = |num, den, window, samples| Premium {
        num,
        den,
        window,
        samples,
    };
    assert_eq!(premium_ratio(&p(1.0, 4.0, 10.0, 10)), 0.25);
    assert_eq!(premium_ratio(&p(1.0, 4.0, 10.0, 9)), 0.0);
    assert_eq!(premium_ratio(&p(1.0, 1e-15, 1.0, 1)), 1.0 / 1e-15);
    assert_eq!(premium_ratio(&p(1.0, 9.9e-16, 1.0, 1)), 0.0);
    assert_eq!(premium_ratio(&p(f64::NAN, 1.0, 1.0, 1)), 0.0);
    // A non-positive or non-finite window is never warmed, even with no
    // samples: `samples >= window` alone would admit 0, negative and NaN
    // windows and let an unwarmed premium rescale the book price.
    for window in [0.0, -5.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(premium_ratio(&p(1.0, 4.0, window, 0)), 0.0);
        assert_eq!(premium_ratio(&p(1.0, 4.0, window, 1_000)), 0.0);
    }
    // r = -1/3 rounds to |q| just under 0.5 and is applied; -0.34 and 1.0 are not.
    assert!(premium_offset(-1.0 / 3.0).abs() < 0.5);
    assert_eq!(scale_book_price(1200, -1.0 / 3.0), Some(1800));
    assert_eq!(scale_book_price(1200, -0.34), None);
    assert_eq!(scale_book_price(1200, 1.0), None);
    assert_eq!(scale_book_price(1200, -1.0), Some(1200));
    assert_eq!(scale_book_price(0, 0.1), Some(1));
    assert_eq!(scale_book_price(u64::MAX, -0.2), Some(u64::MAX));
    assert_eq!(median_u64(&[u64::MAX, 1]), 1 << 63);
    assert_eq!(median_u64(&[1000, 1001]), 1000);
    assert_eq!(median_u64(&[1200, 1, 1000]), 1000);
    assert_eq!(median_u64(&[]), 0);
}
