// SPDX-License-Identifier: MIT
//! The 148 RE-008 cases include both the visited books and the return values.

use super::*;
use chrono::{NaiveDate, NaiveTime};
use std::cell::{Cell, RefCell};

const VECTORS: &str =
    include_str!("../../../../src/exchange/tests/data/begin_block_spot_dust_select_115.tsv");

type Prices = [Option<NonZeroU64>; 2];

thread_local! {
    static VISITS: RefCell<Vec<usize>> = const { RefCell::new(Vec::new()) };
    static EXTRA: Cell<Option<Prices>> = const { Cell::new(None) };
}

pub(super) fn observe(index: usize) -> Option<Prices> {
    VISITS.with_borrow_mut(|v| v.push(index));
    EXTRA.take()
}

fn time(s: &str) -> NaiveDateTime {
    let mut fields = s.split('.');
    let packed = u32::from_str_radix(fields.next().unwrap(), 16).unwrap();
    let date = NaiveDate::from_yo_opt((packed as i32) >> 13, (packed >> 4) & 511).unwrap();
    let clock = NaiveTime::from_num_seconds_from_midnight_opt(
        fields.next().unwrap().parse().unwrap(),
        fields.next().unwrap().parse().unwrap(),
    )
    .unwrap();
    date.and_time(clock)
}

fn parts(s: &str, delim: char) -> impl Iterator<Item = &str> {
    s.split(delim).filter(|f| !f.is_empty() && *f != "-")
}

fn address(s: &str) -> Address {
    assert_eq!(s.len(), 40);
    std::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

fn token(s: &str) -> TokenInfo {
    let f: Vec<_> = s.split('/').collect();
    TokenInfo {
        before_spec: [0; 0x30],
        name: String::new(),
        sz_decimals: f[0].parse().unwrap(),
        wei_decimals: f[1].parse().unwrap(),
        gap: [0; 6],
        spots: parts(f[2], '+').map(|i| i.parse().unwrap()).collect(),
        before_time: [0; 0xb8],
        deploy_time: time(f[3]),
        after_time: [0; 0x2c],
    }
}

fn market(meta: Meta) -> Spot {
    Spot {
        native_token: NativeToken::default(),
        meta,
        unobserved: [0; 0x5c8 - 0x40],
        opted_out: BTreeSet::new(),
    }
}

fn book(prices: [u64; 2], large: bool) -> Book {
    let sides = std::array::from_fn(|side| {
        let mut levels = if large {
            L1Map::Large(Default::default())
        } else {
            L1Map::new()
        };
        if prices[side] != 0 {
            let magnitude = i128::from(prices[side]);
            let key = i64::try_from(if side == 0 { -magnitude } else { magnitude }).unwrap();
            if large {
                if let L1Map::Large(tree) = &mut levels {
                    tree.insert(key, [0; 16]);
                }
            } else {
                levels.insert(key, [0; 16]);
            }
        }
        levels
    });
    Book {
        before_sides: [0; 0xa8],
        sides,
        after_sides: [0; 0x38],
    }
}

fn balances(s: &str, form: &str) -> BalanceMap {
    let rows: Vec<_> = parts(s, '+')
        .map(|r| {
            let p: Vec<_> = r.split('/').map(|v| v.parse::<u64>().unwrap()).collect();
            (
                p[0] as usize,
                SpotBalance {
                    total: p[1],
                    hold: p[2],
                    entry_ntl: 0,
                },
            )
        })
        .collect();
    match form {
        "small" => L1Map::Small(rows.into()),
        "large" => L1Map::Large(rows.into_iter().collect()),
        "wrap" => {
            let mut d = VecDeque::with_capacity(rows.len() + 1);
            for _ in 0..rows.len() {
                d.push_back((0, SpotBalance::default()));
            }
            for _ in 0..rows.len() {
                d.pop_front();
            }
            d.extend(rows);
            assert!(!d.as_slices().1.is_empty());
            L1Map::Small(d)
        }
        _ => panic!("unrecognized map form {form}"),
    }
}

#[test]
fn retained_cases_and_read_order() {
    let mut counts = [0; 3];
    for line in VECTORS.lines() {
        let f: Vec<_> = line.split('\t').collect();
        assert_eq!(f.len(), 13);
        let user = address(f[1]);
        let mode = f[2].parse().unwrap();
        let now = time(f[3]);
        let tokens = parts(f[6], ';').map(token).collect();
        let pairs = parts(f[7], '+')
            .enumerate()
            .map(|(i, q)| Pair {
                base: i + 1,
                quote: q.parse().unwrap(),
                unobserved: [0; 16],
            })
            .collect();
        let mut spot = market(Meta { pairs, tokens });
        if f[4] != "-" {
            spot.native_token = NativeToken {
                tag: 1,
                index: f[4].parse().unwrap(),
            };
        }
        spot.opted_out = parts(f[5], '+').map(address).collect();
        let books = parts(f[8], '+')
            .map(|pair| {
                let (bid, ask) = pair.split_once('/').unwrap();
                let px: [u64; 2] = [bid.parse().unwrap(), ask.parse().unwrap()];
                if px.iter().any(|&p| p > i64::MAX as u64) {
                    // Only this older synthetic input exceeds the magnitude of a signed key.
                    assert_eq!(f[0], "mid-max");
                    EXTRA.set(Some(px.map(NonZeroU64::new)));
                    book([0, 0], false)
                } else {
                    book(px, false)
                }
            })
            .collect();
        let items = balances(f[9], f[10]);
        let scan = Dust {
            spot: &spot,
            meta: &spot.meta,
            books: &books,
            mode: &mode,
            now: &now,
        };
        let got = std::panic::catch_unwind(|| scan.filter(&user, &items));
        let want_reads: Vec<usize> = parts(f[12], '+').map(|p| p.parse().unwrap()).collect();
        assert_eq!(VISITS.take(), want_reads, "{}", f[0]);
        assert!(EXTRA.take().is_none());
        match got {
            Err(_) => {
                assert!(f[11].starts_with("panic "), "{line}");
                counts[2] += 1;
            }
            Ok(None) => {
                assert_eq!(f[11], "none", "{line}");
                counts[1] += 1;
            }
            Ok(Some((who, map))) => {
                assert_eq!(who, user);
                let pairs = map
                    .iter()
                    .map(|(t, q)| format!("{t}:{q}"))
                    .collect::<Vec<_>>()
                    .join(",");
                assert_eq!(f[11], format!("dust {pairs}"), "{line}");
                counts[0] += 1;
            }
        }
    }
    assert_eq!(counts, [53, 90, 5]);
}

#[test]
fn accounts_and_balances_promote_independently() {
    let now = time("fd0016.25.0");
    let books = vec![book([100_000_000, 102_000_000], true)];
    let mut spot = market(Meta {
        tokens: (0..67).map(|_| token("2/8/0/fd0016.25.0")).collect(),
        pairs: vec![Pair {
            base: 1,
            quote: 0,
            unobserved: [0; 16],
        }],
    });
    spot.opted_out = (0x70..=0xb0).map(|b| [b; 20]).collect();
    let mut states = indexmap::IndexMap::new();
    for n in [64usize, 65, 66] {
        let row = UserState {
            balances: L1Map::Large(
                (1..=n)
                    .map(|t| {
                        (
                            t,
                            SpotBalance {
                                total: 1000 + t as u64,
                                ..Default::default()
                            },
                        )
                    })
                    .collect(),
            ),
            other: [0; 6],
        };
        let env = Dust {
            spot: &spot,
            meta: &spot.meta,
            books: &books,
            mode: &3,
            now: &now,
        };
        assert!(env.filter(&[0x91; 20], &row.balances).is_none());
        let (_, picked) = env.filter(&[1; 20], &row.balances).unwrap();
        assert_eq!((picked.len(), picked.is_large()), (n, n > 64));
        for (t, q) in &picked {
            assert_eq!(*q, 1000 + *t as u64);
        }
        states.insert([n as u8; 20], row);
    }
    for i in (1..=63).rev() {
        states.insert(
            [i; 20],
            UserState {
                balances: balances("1/2000/0", "small"),
                other: [0; 6],
            },
        );
    }
    let env = Dust {
        spot: &spot,
        meta: &spot.meta,
        books: &books,
        mode: &3,
        now: &now,
    };
    let out = collect(&states, &env);
    assert!(out.is_large());
    let order = out.iter().map(|(key, _)| key[0]).collect::<Vec<_>>();
    assert_eq!(order, (1..=66).collect::<Vec<_>>());
    assert_eq!(out.get(&[65; 20]).unwrap().len(), 65);
    assert_eq!(out.get(&[66; 20]).unwrap().get(&66), Some(&1066));
}

#[test]
fn dedup_retains_last_and_promotes_after_dedup() {
    let mut entries: Vec<_> = (0..64).map(|k| (k, 1)).collect();
    entries.extend([(9, 2), (9, 3)]);
    let rows: L1Map<usize, u64> = entries.into_par_iter().collect();
    assert_eq!(
        (rows.len(), rows.is_large(), rows.get(&9)),
        (64, false, Some(&3))
    );
}

#[test]
fn signed_price_limits_and_product_overflow() {
    let now = time("fd0016.25.0");
    let spot = market(Meta {
        tokens: (0..2).map(|_| token("0/8/0/fd0016.25.0")).collect(),
        pairs: vec![Pair {
            base: 1,
            quote: 0,
            unobserved: [0; 16],
        }],
    });
    for tree in [false, true] {
        let quotes = [1 << 63, (1 << 63) - 1];
        let books = vec![book(quotes, tree)];
        assert_eq!(first_prices(&books[0].sides), quotes.map(NonZeroU64::new));
        let env = Dust {
            spot: &spot,
            meta: &spot.meta,
            books: &books,
            mode: &3,
            now: &now,
        };
        // 2 * i64::MAX fits u64. With 3, the overflow fallback divides
        // the amount first, so the sub-lot balance has zero notional.
        for (amount, expected) in [(2, false), (3, true)] {
            let assets = balances(&format!("1/{amount}/0"), "small");
            assert_eq!(env.filter(&[1; 20], &assets).is_some(), expected);
        }
    }
}
