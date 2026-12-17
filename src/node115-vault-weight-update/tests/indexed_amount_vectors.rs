//! Node #115 end-to-end vectors for `IndexedAmounts::amount` and
//! `IndexedAmounts::amount_with_parameters`. Every expected outcome was
//! produced by interpreting the target bytes of the vault amount helper
//! `0x44a9430` and everything it reaches, not by this crate: both address
//! lookups with the real SipHash-1-3 hasher and table probes, the base
//! conversion loop `0x3beb980` with its B-tree iterator and per-row callee,
//! the held search, the third lookup, the extra term and the three lazy
//! default closures (`research/work-items/RE-010-node115-vault-indexed-amount-e2e`).
//! `amount` also runs with every store form swapped (ring <-> tree).

use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::{Once, OnceLock};

use node115_vault_weight_update::amount::{
    AddressIndex, AddressRow, AmountIndex, AmountOverflow, AmountStore, BaseFallback, BaseOverflow,
    BaseStop, BaseTotals, HeldFallback, IndexedAmounts, IndexedOverflow, ThirdAmounts, ThirdIndex,
    ThirdValue,
};

const VECTORS: &str = include_str!("indexed_amount_vectors.tsv");
const POISON: u64 = 0x5a5a_5a5a_5a5a_5a5a;
const CASES: usize = 700;

struct Tokens<'a> {
    words: std::str::SplitWhitespace<'a>,
    swap: bool,
}

impl<'a> Tokens<'a> {
    fn word(&mut self) -> &'a str {
        self.words.next().expect("truncated vector")
    }

    fn tag(&mut self, want: &str) {
        assert_eq!(self.word(), want);
    }

    fn u64(&mut self) -> u64 {
        self.word().parse().expect("u64")
    }

    fn i64(&mut self) -> i64 {
        self.word().parse().expect("i64")
    }

    fn usize(&mut self) -> usize {
        self.word().parse().expect("usize")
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

    fn ring(&mut self) -> bool {
        let ring = match self.word() {
            "R" => true,
            "T" => false,
            other => panic!("store form {other}"),
        };
        ring != self.swap
    }

    /// Store entries with the listed payload words; every other word is poisoned.
    fn store<const N: usize>(&mut self, slots: &[usize]) -> AmountStore<N> {
        let ring = self.ring();
        let count = self.usize();
        let rows: Vec<(u64, [u64; N])> = (0..count)
            .map(|_| {
                let key = self.u64();
                let mut words = [POISON; N];
                for &slot in slots {
                    words[slot] = self.u64();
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

    /// Bucket rows and control bytes (with the 16-byte suffix) of one address table.
    fn table(&mut self) -> (Vec<usize>, Vec<u8>) {
        self.tag("X");
        let count = self.usize();
        if count == 0 {
            return (Vec::new(), Vec::new());
        }
        let controls = self.bytes();
        assert_eq!(controls.len(), count + 16);
        let buckets = (0..count).map(|_| self.usize()).collect();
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
    Value(i64),
    Stop(BaseStop),
    /// Bounds failure on a bucket row of the first (`map1`) or second (`map2`) address table.
    Table { index: usize, len: usize },
}

#[derive(Debug, PartialEq)]
struct Observed {
    outcome: Outcome,
    conversion: String,
    settlement: String,
    after: String,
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
    expected: Observed,
    /// The four words `0x3beb980` returned to `0x44a9430` (returning cases only).
    words: Option<BaseTotals>,
}

fn parse(line: &str, swap: bool) -> Case {
    let mut t = Tokens {
        words: line.split_whitespace(),
        swap,
    };
    let name = t.word().to_string();
    let key = t.address();
    let before = t.word().chars().map(|c| c == '1').collect();

    t.tag("B");
    let base_seeds = [t.u64(), t.u64()];
    let count = t.usize();
    let base_rows = (0..count)
        .map(|_| {
            let key = t.address();
            let mut value = BaseFallback::default();
            value.start = t.i64();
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
    let count = t.usize();
    let params: Vec<[u64; 12]> = (0..count)
        .map(|_| {
            let mut row = [POISON; 12];
            row[4] = t.u64();
            row
        })
        .collect();

    t.tag("H");
    let held_seeds = [t.u64(), t.u64()];
    let count = t.usize();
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
    let ring = t.ring();
    let count = t.usize();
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

    let mut words = None;
    let (outcome, conversion, settlement) = match t.word() {
        "ret" => {
            let value = t.i64();
            words = Some(BaseTotals {
                total: t.i64(),
                reserve: t.u64(),
                magnitude: t.u64(),
                adjusted_start: t.i64(),
            });
            (Outcome::Value(value), t.letters(), t.letters())
        }
        "map1" | "map2" => {
            let outcome = Outcome::Table {
                index: t.usize(),
                len: t.usize(),
            };
            (outcome, t.letters(), String::new())
        }
        "bounds" => {
            let index = t.usize();
            assert_eq!(t.usize(), params.len(), "{name}: native parameter count");
            let partial = BaseTotals {
                total: t.i64(),
                reserve: t.u64(),
                magnitude: t.u64(),
                adjusted_start: t.i64(),
            };
            let stop = BaseStop::Bounds { index, partial };
            (Outcome::Stop(stop), t.letters(), String::new())
        }
        "product" => (Outcome::Stop(BaseStop::InvalidProduct), t.letters(), String::new()),
        "zero" => (Outcome::Stop(BaseStop::ZeroDivisor), t.letters(), String::new()),
        other => panic!("{name}: outcome {other}"),
    };
    let after = t.word().to_string();
    assert!(t.words.next().is_none(), "{name}: trailing tokens");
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
        expected: Observed {
            outcome,
            conversion,
            settlement,
            after,
        },
        words,
    }
}

fn conversion_letter(event: BaseOverflow) -> char {
    match event {
        BaseOverflow::Row => 'O',
        BaseOverflow::Signed => 'S',
        BaseOverflow::Unsigned => 'U',
    }
}

fn settlement_letter(site: AmountOverflow) -> char {
    match site {
        AmountOverflow::UnsignedSum => 'U',
        AmountOverflow::SignedTotal => 'T',
    }
}

fn ready(lock: &OnceLock<impl Sized>) -> char {
    if lock.get().is_some() {
        '1'
    } else {
        '0'
    }
}

/// Table bounds failures surface as slice-index panics in the model.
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

#[derive(Clone, Copy, Debug)]
enum Entry {
    /// `amount` with the conversion closure calling `convert_rows`.
    Amount,
    /// `amount_with_parameters`, whose diagnostics interleave both stages.
    WithParameters,
}

/// Run one entry point on fresh lazy defaults (initialized as the native statics were). Also
/// returns the totals `convert_rows` produced inside `amount` (only nonempty stores convert).
fn run(case: &Case, entry: Entry) -> (Observed, Option<BaseTotals>) {
    let base_fallback = OnceLock::new();
    let held_fallback = OnceLock::new();
    let third_fallback = OnceLock::new();
    if case.before[0] {
        base_fallback.get_or_init(BaseFallback::default);
    }
    if case.before[1] {
        held_fallback.get_or_init(HeldFallback::default);
    }
    if case.before[2] {
        third_fallback.get_or_init(ThirdValue::default);
    }
    let amounts = IndexedAmounts {
        base: AmountIndex {
            index: AddressIndex {
                rows: &case.base_rows,
                buckets: &case.base_table.0,
                controls: &case.base_table.1,
            },
            seeds: case.base_seeds,
            fallback: &base_fallback,
        },
        held: AmountIndex {
            index: AddressIndex {
                rows: &case.held_rows,
                buckets: &case.held_table.0,
                controls: &case.held_table.1,
            },
            seeds: case.held_seeds,
            fallback: &held_fallback,
        },
        third: ThirdAmounts {
            factors: &case.factors,
            addresses: &case.addresses,
            fallback: &third_fallback,
        },
    };
    let mut conversion = String::new();
    let mut settlement = String::new();
    let mut stop = None;
    let mut converted = None;
    let result = catch_unwind(AssertUnwindSafe(|| match entry {
        Entry::Amount => amounts.amount(
            case.key,
            |cell| match cell.convert_rows(&case.params, |e| conversion.push(conversion_letter(e))) {
                Ok(totals) => {
                    converted = Some(totals);
                    totals.total
                }
                Err(reason) => {
                    // The native conversion does not return here; neither may the caller.
                    stop = Some(reason);
                    resume_unwind(Box::new(()))
                }
            },
            |site| settlement.push(settlement_letter(site)),
        ),
        Entry::WithParameters => {
            let reported = amounts.amount_with_parameters(case.key, &case.params, |event| match event {
                IndexedOverflow::Base(e) => {
                    assert!(settlement.is_empty(), "conversion diagnostic after settlement");
                    conversion.push(conversion_letter(e))
                }
                IndexedOverflow::Amount(e) => settlement.push(settlement_letter(e)),
            });
            reported.unwrap_or_else(|reason| {
                stop = Some(reason);
                resume_unwind(Box::new(()))
            })
        }
    }));
    let outcome = match (result, stop) {
        (Ok(value), None) => Outcome::Value(value),
        (Err(_), Some(reason)) => Outcome::Stop(reason),
        (Err(payload), None) => table_failure(payload),
        (Ok(_), Some(_)) => unreachable!(),
    };
    let after = [
        ready(&base_fallback),
        ready(&held_fallback),
        ready(&third_fallback),
    ]
    .iter()
    .collect();
    let observed = Observed {
        outcome,
        conversion,
        settlement,
        after,
    };
    (observed, converted)
}

/// Keep the model's expected table panics out of the test output; other panics still print.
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

fn check(entry: Entry, swap: bool) -> [usize; 3] {
    quiet_model_panics();
    let lines: Vec<&str> = VECTORS.lines().filter(|l| !l.starts_with('#')).collect();
    assert_eq!(lines.len(), CASES);
    let mut counts = [0; 3];
    for line in lines {
        let case = parse(line, swap);
        let (observed, converted) = run(&case, entry);
        let context = format!("case {} {entry:?} swap {swap}", case.name);
        assert_eq!(observed, case.expected, "{context}");
        if let (Entry::Amount, Some(words)) = (entry, case.words) {
            match converted {
                Some(totals) => assert_eq!(totals, words, "{context}: loop words"),
                // `amount` skips the loop for an empty store; the native loop returns (start, 0, 0, start).
                None => assert!(
                    words.reserve == 0 && words.magnitude == 0 && words.total == words.adjusted_start,
                    "{context}: empty-store loop words {words:?}"
                ),
            }
        }
        counts[match observed.outcome {
            Outcome::Value(_) => 0,
            Outcome::Table { .. } => 1,
            Outcome::Stop(_) => 2,
        }] += 1;
    }
    counts
}

/// Returned values, address-table failures and conversion stops in the vector file.
const EXPECTED_COUNTS: [usize; 3] = [527, 72, 101];

#[test]
fn amount_matches_node115_0x44a9430_end_to_end() {
    for swap in [false, true] {
        assert_eq!(check(Entry::Amount, swap), EXPECTED_COUNTS);
    }
}

#[test]
fn amount_with_parameters_matches_node115_0x44a9430_end_to_end() {
    assert_eq!(check(Entry::WithParameters, false), EXPECTED_COUNTS);
}
