//! RE-007 #3916. Offline Rust replay of published #115 premium model fixtures.
use node115_funding_premium::{Book, Config, Level, Market, Slot};
use node115_owned_marks::{collect_marks, BookRow, Mark, OracleRow, Record};
use rayon::ThreadPoolBuilder;
use std::collections::{BTreeMap, BTreeSet};

fn oracle(reference: u64) -> OracleRow {
    OracleRow {
        reference,
        rest: [u64::MAX; 11],
    }
}

struct Side {
    levels: [Level; 3],
    slots: [Slot; 3],
}

impl Side {
    fn read(words: &[u64]) -> Self {
        Self {
            levels: std::array::from_fn(|i| Level {
                signed_price: -(words[i * 2] as i64),
                head: Some(i),
            }),
            slots: std::array::from_fn(|i| Slot::Order {
                quantity: words[i * 2 + 1],
                next: None,
            }),
        }
    }

    fn book(&self) -> Book<'_> {
        Book {
            levels: &self.levels,
            orders: &self.slots,
        }
    }
}

#[test]
fn both_pricing_modes_preserve_order_and_exact_bits() {
    // Use existing independent Python reference outputs. Run both modes with
    // distinct notional overrides, a nonzero dex, skips and repeated assets.
    let mut totals = [0; 2];
    for mode in [false, true] {
        let mut sides = Vec::new();
        let mut oracles = Vec::new();
        let mut decimals = Vec::new();
        let mut divided = BTreeSet::new();
        let mut targets = BTreeMap::new();
        let mut expected = Vec::new();
        for line in include_str!("../../../node115-funding-premium/tests/reference-vectors.txt")
            .lines()
            .filter(|s| !s.starts_with('#'))
        {
            let mut fields = line.split_ascii_whitespace();
            let words: [u64; 19] = std::array::from_fn(|_| fields.next().unwrap().parse().unwrap());
            if (words[1] != 0) != mode {
                continue;
            }
            let asset = 10_000 + sides.len() as u64;
            decimals.push(words[0] as u8);
            if words[2] == 1 {
                divided.insert(asset);
            }
            oracles.push(oracle(words[3]));
            targets.insert(asset, words[4]);
            sides.push((Side::read(&words[5..11]), Side::read(&words[11..17])));
            let pair = match fields.next().unwrap() {
                "none" => (1, words[3]),
                bits => (0, u64::from_str_radix(bits, 16).unwrap()),
            };
            totals[pair.0] += 1;
            expected.push(pair);
        }
        let books = sides
            .iter()
            .map(|(a, b)| BookRow::new(a.book(), b.book()))
            .collect();
        let config = Config {
            default_notional: 0,
            notional_overrides: &targets,
            divide_by_hundred: &divided,
            impact_mode: mode,
        };
        let market = Market {
            dex: 1,
            decimals: &decimals,
        };
        let skip = BTreeSet::from([0, 9_999, 19_999, u64::MAX]);
        let mut ids: Vec<_> = targets.keys().copied().rev().collect();
        ids.extend([10_000, 9_999, 10_001, 0, u64::MAX, 10_000, 19_999]);
        for threads in [1, 4] {
            let pool = ThreadPoolBuilder::new()
                .num_threads(threads)
                .build()
                .unwrap();
            let result = pool
                .install(|| collect_marks(ids.clone(), &skip, &books, &config, &oracles, &market));
            assert_eq!(result.len(), targets.len() + 3);
            for (row, id) in result
                .iter()
                .zip(ids.iter().filter(|asset| !skip.contains(asset)))
            {
                assert_eq!(row.asset, *id);
                let actual = match row.mark {
                    Mark::Premium(f) => (0, f.to_bits()),
                    Mark::Oracle(word) => (1, word),
                };
                assert_eq!(actual, expected[(*id - 10_000) as usize], "asset {id}");
            }
        }
    }
    assert_eq!(totals, [9000, 1000]);
}

fn collect(
    ids: Vec<u64>,
    skip: &[u64],
    books: Vec<BookRow<'_>>,
    refs: Vec<OracleRow>,
    decimals: &[u8],
) -> Vec<Record> {
    let config = Config {
        default_notional: 100,
        notional_overrides: &BTreeMap::new(),
        divide_by_hundred: &BTreeSet::new(),
        impact_mode: false,
    };
    collect_marks(
        ids,
        &skip.iter().copied().collect(),
        &books,
        &config,
        &refs,
        &Market { dex: 1, decimals },
    )
}

const EMPTY: Book<'static> = Book {
    levels: &[],
    orders: &[],
};

#[test]
fn skips_precede_indexing_and_oracle_fallback_is_bit_preserving() {
    let row = BookRow::new(EMPTY, EMPTY);
    let full = 0x7ff8_0000_0000_0001;
    assert!(collect(Vec::with_capacity(64), &[], vec![], vec![], &[]).is_empty());
    assert!(collect(vec![u64::MAX], &[u64::MAX], vec![], vec![], &[]).is_empty());
    assert_eq!(
        collect(
            vec![0, 10_000, 10_001, 10_002],
            &[0],
            vec![row; 3],
            vec![oracle(full), oracle(0), oracle(u64::MAX)],
            &[6; 3]
        ),
        [full, 0, u64::MAX]
            .into_iter()
            .enumerate()
            .map(|(i, px)| Record {
                asset: 10_000 + i as u64,
                mark: Mark::Oracle(px)
            })
            .collect::<Vec<_>>()
    );
}

#[test]
fn invalid_indices_and_metadata_unwind_without_fallback() {
    let row = BookRow::new(EMPTY, EMPTY);
    for (id, nbooks, noracles, decimals) in [
        (10_001, 1, 2, 6),
        (10_001, 2, 1, 6),
        (10_000, 1, 1, 7),
        (20_000, 1, 1, 6),
    ] {
        let failed = std::panic::catch_unwind(|| {
            collect(
                vec![id],
                &[],
                vec![row; nbooks],
                vec![oracle(0); noracles],
                &[decimals; 2],
            )
        });
        assert!(failed.is_err(), "id={id} books={nbooks} oracle={noracles}");
    }
}
