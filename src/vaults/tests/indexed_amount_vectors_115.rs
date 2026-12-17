//! Node #115 end-to-end vectors for the vaults amount entry points. The vector
//! file is shared with `node115-vault-weight-update`: every expected outcome
//! was produced by interpreting the target bytes of `0x44a9430` and everything
//! it reaches (`research/work-items/RE-010-node115-vault-indexed-amount-e2e`).
//!
//! - `packed_amount_reporting` and `packed_amount` adapt `IndexedAmounts`.
//! - `vault_amount_with_third` keeps its own mode-1 conversion
//!   (`base_entry_amount`/`accumulate_rows`) and held search (`held_amount`).
//!   It starts after both address selections, so cases that fail inside an
//!   address table are outside its scope; a hit is the row with the key.

use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Once, OnceLock};

use vaults::amount::{
    packed_amount, packed_amount_reporting, vault_amount_with_third, AmountOverflow,
    ConversionAccumulators, ConversionCell, ConversionRow, ConversionStop, HeldStore,
};
use vaults::weight_update::amount::{
    AddressIndex, AddressRow, AmountIndex, AmountStore, BaseFallback, BaseOverflow, BaseStop,
    BaseTotals, HeldFallback, IndexedAmounts, ThirdAmounts, ThirdIndex, ThirdValue,
};

const VECTORS: &str =
    include_str!("../../node115-vault-weight-update/tests/indexed_amount_vectors.tsv");
const POISON: u64 = 0x5a5a_5a5a_5a5a_5a5a;

struct Tokens<'a>(std::str::SplitWhitespace<'a>);

impl<'a> Tokens<'a> {
    fn word(&mut self) -> &'a str {
        self.0.next().expect("truncated vector")
    }

    fn tag(&mut self, want: &str) {
        assert_eq!(self.word(), want);
    }

    fn num<T: std::str::FromStr>(&mut self) -> T
    where
        T::Err: std::fmt::Debug,
    {
        self.word().parse().expect("number")
    }

    fn bytes(&mut self) -> Vec<u8> {
        let text = self.word();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn address(&mut self) -> [u8; 20] {
        self.bytes().try_into().expect("20-byte address")
    }

    fn store<const N: usize>(&mut self, slots: &[usize]) -> AmountStore<N> {
        let ring = match self.word() {
            "R" => true,
            "T" => false,
            other => panic!("store form {other}"),
        };
        let count: usize = self.num();
        let rows: Vec<(u64, [u64; N])> = (0..count)
            .map(|_| {
                let key = self.num();
                let mut words = [POISON; N];
                for &slot in slots {
                    words[slot] = self.num();
                }
                (key, words)
            })
            .collect();
        if ring {
            AmountStore::Ring(rows.into_iter().collect())
        } else {
            AmountStore::Tree(rows.into_iter().collect())
        }
    }

    fn table(&mut self) -> (Vec<usize>, Vec<u8>) {
        self.tag("X");
        let count: usize = self.num();
        if count == 0 {
            return (Vec::new(), Vec::new());
        }
        let controls = self.bytes();
        let buckets = (0..count).map(|_| self.num()).collect();
        (buckets, controls)
    }

    fn letters(&mut self) -> String {
        match self.word() {
            "-" => String::new(),
            text => text.to_string(),
        }
    }
}

#[derive(Debug, PartialEq)]
enum Outcome {
    /// Returned value, settlement reports and the four words `0x3beb980` returned.
    Value { value: i64, settlement: String, words: [u64; 4] },
    Stop(BaseStop),
    Table { index: usize, len: usize },
}

struct Case {
    name: String,
    key: [u8; 20],
    before: Vec<bool>,
    base_seeds: [u64; 2],
    base_rows: Vec<AddressRow<BaseFallback>>,
    base_table: (Vec<usize>, Vec<u8>),
    params: Vec<[u64; 12]>,
    held_seeds: [u64; 2],
    held_rows: Vec<AddressRow<HeldFallback>>,
    held_table: (Vec<usize>, Vec<u8>),
    addresses: ThirdIndex,
    factors: AmountStore<22>,
    outcome: Outcome,
    conversion: String,
    after: String,
}

fn parse(line: &str) -> Case {
    let mut t = Tokens(line.split_whitespace());
    let name = t.word().to_string();
    let key = t.address();
    let before = t.word().chars().map(|c| c == '1').collect();
    t.tag("B");
    let base_seeds = [t.num(), t.num()];
    let count: usize = t.num();
    let base_rows = (0..count)
        .map(|_| {
            let key = t.address();
            let mut value = BaseFallback::default();
            value.start = t.num();
            value.entries.rows = t.store::<8>(&[0, 1, 2]);
            AddressRow {
                value,
                cached_hash: POISON,
                key,
            }
        })
        .collect();
    let base_table = t.table();
    t.tag("P");
    let count: usize = t.num();
    let params = (0..count)
        .map(|_| {
            let mut row = [POISON; 12];
            row[4] = t.num();
            row
        })
        .collect();
    t.tag("H");
    let held_seeds = [t.num(), t.num()];
    let count: usize = t.num();
    let held_rows = (0..count)
        .map(|_| {
            let key = t.address();
            let mut value = HeldFallback::default();
            value.balances = t.store::<3>(&[0]);
            AddressRow {
                value,
                cached_hash: POISON,
                key,
            }
        })
        .collect();
    let held_table = t.table();
    t.tag("U");
    let ring = t.word() == "R";
    let count: usize = t.num();
    let users: Vec<([u8; 20], ThirdValue)> = (0..count)
        .map(|_| {
            let user = t.address();
            let mut value = ThirdValue::default();
            value.store = t.store::<4>(&[0, 1, 2, 3]);
            (user, value)
        })
        .collect();
    let addresses = if ring {
        ThirdIndex::Ring(users.into_iter().collect())
    } else {
        ThirdIndex::Tree(users.into_iter().collect())
    };
    t.tag("F");
    let factors = t.store::<22>(&[11, 15]);
    t.tag("=");
    let kind = t.word();
    let (outcome, conversion) = match kind {
        "ret" => {
            let value = t.num();
            let words = [
                t.num::<i64>() as u64,
                t.num(),
                t.num(),
                t.num::<i64>() as u64,
            ];
            let conversion = t.letters();
            let settlement = t.letters();
            (Outcome::Value { value, settlement, words }, conversion)
        }
        "map1" | "map2" => {
            let outcome = Outcome::Table {
                index: t.num(),
                len: t.num(),
            };
            (outcome, t.letters())
        }
        "bounds" => {
            let index = t.num();
            let _len: usize = t.num();
            let partial = BaseTotals {
                total: t.num(),
                reserve: t.num(),
                magnitude: t.num(),
                adjusted_start: t.num(),
            };
            (Outcome::Stop(BaseStop::Bounds { index, partial }), t.letters())
        }
        "product" => (Outcome::Stop(BaseStop::InvalidProduct), t.letters()),
        "zero" => (Outcome::Stop(BaseStop::ZeroDivisor), t.letters()),
        other => panic!("{name}: outcome {other}"),
    };
    let after = t.word().to_string();
    assert!(t.0.next().is_none(), "{name}: trailing tokens");
    Case {
        name,
        key,
        before,
        base_seeds,
        base_rows,
        base_table,
        params,
        held_seeds,
        held_rows,
        held_table,
        addresses,
        factors,
        outcome,
        conversion,
        after,
    }
}

fn cases() -> Vec<Case> {
    let cases: Vec<Case> = VECTORS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(parse)
        .collect();
    assert_eq!(cases.len(), 700);
    cases
}

fn conversion_letter(event: BaseOverflow) -> char {
    match event {
        BaseOverflow::Row => 'O',
        BaseOverflow::Signed => 'S',
        BaseOverflow::Unsigned => 'U',
    }
}

fn loop_words(converted: &ConversionAccumulators) -> [u64; 4] {
    [
        converted.signed_total as u64,
        converted.unsigned_second,
        converted.unsigned_magnitude,
        converted.signed_offset_total as u64,
    ]
}

fn settlement_letters(overflows: &[AmountOverflow]) -> String {
    overflows
        .iter()
        .map(|o| match o {
            AmountOverflow::Sum => 'U',
            AmountOverflow::Total => 'T',
        })
        .collect()
}

fn fallbacks(
    case: &Case,
) -> (
    OnceLock<BaseFallback>,
    OnceLock<HeldFallback>,
    OnceLock<ThirdValue>,
) {
    let locks = (OnceLock::new(), OnceLock::new(), OnceLock::new());
    if case.before[0] {
        locks.0.get_or_init(BaseFallback::default);
    }
    if case.before[1] {
        locks.1.get_or_init(HeldFallback::default);
    }
    if case.before[2] {
        locks.2.get_or_init(ThirdValue::default);
    }
    locks
}

fn ready(lock: &OnceLock<impl Sized>) -> char {
    if lock.get().is_some() {
        '1'
    } else {
        '0'
    }
}

fn table_failure(payload: Box<dyn std::any::Any + Send>) -> Outcome {
    let message = payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
        .unwrap_or_default();
    let number = |label: &str| -> usize {
        let at = message
            .find(label)
            .unwrap_or_else(|| panic!("unexpected panic {message:?}"))
            + label.len();
        let digits: String = message[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().unwrap()
    };
    Outcome::Table {
        index: number("the index is "),
        len: number("the len is "),
    }
}

fn quiet_model_panics() {
    static QUIET: Once = Once::new();
    QUIET.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            if !info.location().is_some_and(|l| l.file() == "amount.rs") {
                default(info);
            }
        }));
    });
}

#[test]
fn packed_amount_matches_node115_0x44a9430_end_to_end() {
    quiet_model_panics();
    let mut counts = [0; 3];
    for case in cases() {
        let locks = fallbacks(&case);
        let amounts = IndexedAmounts {
            base: AmountIndex {
                index: AddressIndex {
                    rows: &case.base_rows,
                    buckets: &case.base_table.0,
                    controls: &case.base_table.1,
                },
                seeds: case.base_seeds,
                fallback: &locks.0,
            },
            held: AmountIndex {
                index: AddressIndex {
                    rows: &case.held_rows,
                    buckets: &case.held_table.0,
                    controls: &case.held_table.1,
                },
                seeds: case.held_seeds,
                fallback: &locks.1,
            },
            third: ThirdAmounts {
                factors: &case.factors,
                addresses: &case.addresses,
                fallback: &locks.2,
            },
        };
        let mut conversion = String::new();
        let result = catch_unwind(AssertUnwindSafe(|| {
            packed_amount_reporting(&case.key, &amounts, &case.params, |e| {
                conversion.push(conversion_letter(e))
            })
        }));
        let after: String = [ready(&locks.0), ready(&locks.1), ready(&locks.2)]
            .iter()
            .collect();
        let outcome = match result {
            Ok(Ok((amount, converted))) => Outcome::Value {
                value: amount.value,
                settlement: settlement_letters(&amount.overflows),
                words: loop_words(&converted),
            },
            Ok(Err(stop)) => Outcome::Stop(stop),
            Err(payload) => table_failure(payload),
        };
        let context = format!("case {}", case.name);
        assert_eq!(outcome, case.outcome, "{context}");
        assert_eq!(conversion, case.conversion, "{context}");
        assert_eq!(after, case.after, "{context}");

        // `packed_amount` maps the same stop to the native panic class.
        if let Outcome::Table { .. } = outcome {
            counts[1] += 1;
            continue;
        }
        let locks = fallbacks(&case);
        let amounts = IndexedAmounts {
            base: AmountIndex {
                fallback: &locks.0,
                ..amounts.base
            },
            held: AmountIndex {
                fallback: &locks.1,
                ..amounts.held
            },
            third: ThirdAmounts {
                fallback: &locks.2,
                ..amounts.third
            },
        };
        let mapped = packed_amount(&case.key, &amounts, &case.params);
        match (&case.outcome, mapped) {
            (Outcome::Value { value, words, .. }, Ok((amount, converted))) => {
                counts[0] += 1;
                assert_eq!(amount.value, *value, "{context}");
                assert_eq!(loop_words(&converted), *words, "{context}");
            }
            (Outcome::Stop(stop), Err(mapped)) => {
                counts[2] += 1;
                let expected = match *stop {
                    BaseStop::Bounds { index, .. } => ConversionStop::IndexOutOfBounds {
                        index,
                        len: case.params.len(),
                    },
                    BaseStop::InvalidProduct => ConversionStop::UnwrapPanic,
                    BaseStop::ZeroDivisor => ConversionStop::DivideByZeroHalt,
                };
                assert_eq!(mapped, expected, "{context}");
            }
            (expected, got) => panic!("{context}: expected {expected:?}, got {got:?}"),
        }
    }
    assert_eq!(counts, [527, 72, 101]);
}

/// Logical rows of one base cell in native iteration order (ascending keys in both forms).
fn conversion_items(cell: &BaseFallback) -> Vec<(u64, ConversionRow)> {
    let row = |key: u64, words: &[u64; 8]| {
        (
            key,
            ConversionRow {
                tag: words[0] as u32,
                divisor: words[0] >> 32,
                offset: words[1] as i64,
                multiplier: words[2] as i64,
                precision: 0,
            },
        )
    };
    match &cell.entries.rows {
        AmountStore::Ring(rows) => rows.iter().map(|(k, w)| row(*k, w)).collect(),
        AmountStore::Tree(rows) => rows.iter().map(|(k, w)| row(*k, w)).collect(),
    }
}

#[test]
fn vault_amount_with_third_matches_node115_0x44a9430_after_address_selection() {
    let empty_items: Vec<(u64, ConversionRow)> = Vec::new();
    let empty_held: BTreeMap<u64, [u64; 3]> = BTreeMap::new();
    let mut counts = [0; 3];
    for case in cases() {
        if let Outcome::Table { .. } = case.outcome {
            counts[1] += 1;
            continue;
        }
        let context = format!("case {}", case.name);
        let base = case.base_rows.iter().find(|row| row.key == case.key);
        let items = base.map(|row| conversion_items(&row.value));
        let cell = base.map(|row| ConversionCell {
            start: row.value.start,
            items: items.as_deref().unwrap(),
        });
        let default = ConversionCell {
            start: 0,
            items: &empty_items,
        };
        let values: Vec<u64> = case.params.iter().map(|row| row[4]).collect();
        let held_row = case.held_rows.iter().find(|row| row.key == case.key);
        let deque: Option<VecDeque<[u64; 4]>> = held_row.and_then(|row| match &row.value.balances {
            AmountStore::Ring(rows) => Some(
                rows.iter()
                    .map(|(k, w)| [*k, w[0], w[1], w[2]])
                    .collect(),
            ),
            AmountStore::Tree(_) => None,
        });
        let held = held_row.map(|row| match &row.value.balances {
            AmountStore::Ring(_) => HeldStore::Deque(deque.as_ref().unwrap()),
            AmountStore::Tree(rows) => HeldStore::Tree(rows),
        });
        let third_fallback = OnceLock::new();
        if case.before[2] {
            third_fallback.get_or_init(ThirdValue::default);
        }
        let third = ThirdAmounts {
            factors: &case.factors,
            addresses: &case.addresses,
            fallback: &third_fallback,
        };
        let result = vault_amount_with_third(
            &case.key,
            cell,
            default,
            &values,
            held,
            HeldStore::Tree(&empty_held),
            &third,
        );
        let signed = case.conversion.matches(['O', 'S']).count();
        let unsigned = case.conversion.matches('U').count();
        match (&case.outcome, result) {
            (Outcome::Value { value, settlement, words }, Ok((amount, converted))) => {
                counts[0] += 1;
                assert_eq!(amount.value, *value, "{context}");
                assert_eq!(loop_words(&converted), *words, "{context}: loop words");
                assert_eq!(settlement_letters(&amount.overflows), *settlement, "{context}");
                assert_eq!(converted.signed_overflows, signed, "{context}");
                assert_eq!(converted.unsigned_overflows, unsigned, "{context}");
                assert_eq!(ready(&third_fallback), case.after.as_bytes()[2] as char, "{context}");
            }
            (Outcome::Stop(stop), Err(got)) => {
                counts[2] += 1;
                let expected = match *stop {
                    BaseStop::Bounds { index, .. } => ConversionStop::IndexOutOfBounds {
                        index,
                        len: values.len(),
                    },
                    BaseStop::InvalidProduct => ConversionStop::UnwrapPanic,
                    BaseStop::ZeroDivisor => ConversionStop::DivideByZeroHalt,
                };
                assert_eq!(got, expected, "{context}");
                assert_eq!(ready(&third_fallback), case.after.as_bytes()[2] as char, "{context}");
            }
            (expected, got) => panic!("{context}: expected {expected:?}, got {got:?}"),
        }
    }
    assert_eq!(counts, [527, 72, 101]);
}
