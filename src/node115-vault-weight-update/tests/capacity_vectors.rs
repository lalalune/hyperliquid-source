//! Node #115 end-to-end vectors for the mode-4 capacity probe `0x446bdd0`. Every expected outcome was
//! produced by interpreting the target bytes, not by this crate: the base address lookup `0x4716be0` with
//! the real SipHash-1-3 hasher and probe, the shared lazy base default, the base loop `0x3beb980` called
//! with the exact arguments `0x446be39` passes (flag 0, mode 4, cap byte owner+0x509), its B-tree
//! iterator and per-row callee, the exemption predicate `0x421a520`, the reserve lookup `0x47171f0` and
//! the final clamp (`research/work-items/RE-010-node115-vault-capacity-e2e`).
//!
//! Stage A composes `AmountIndex::lookup` with `BaseFallback::source_rows` and compares the four words the
//! loop returned, its stops and the readiness of the shared default. Stage B runs `BaseLedger::capacity`
//! with `reserve_exempt` and `ReserveIndex::lookup` and compares the value, the stops, the ordered
//! diagnostics, the exemption result and the reserve lookup. Both run with every store form as recorded
//! and swapped (ring <-> tree).

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Once, OnceLock};

use node115_vault_weight_update::amount::{
    AddressIndex, AddressRow, AmountIndex, AmountStore, BaseFallback, BaseOverflow, BaseStop,
    BaseTotals, ReserveIndex, ReserveValue,
};
use node115_vault_weight_update::{reserve_exempt, BaseLedger, CapacityOverflow, CapacityStop};

const VECTORS: &str = include_str!("capacity_vectors.tsv");
const POISON: u64 = 0x5a5a_5a5a_5a5a_5a5a;
const CASES: usize = 640;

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

    /// Store form (true: ring) and entries with words 0..3 of each 64-byte row.
    fn store(&mut self) -> (bool, Vec<(u64, [u64; 3])>) {
        let ring = match self.word() {
            "R" => true,
            "T" => false,
            other => panic!("store form {other}"),
        };
        let count: usize = self.num();
        let rows = (0..count)
            .map(|_| (self.num(), [self.num(), self.num(), self.num()]))
            .collect();
        (ring, rows)
    }

    fn table(&mut self) -> (Vec<usize>, Vec<u8>) {
        self.tag("X");
        let count: usize = self.num();
        if count == 0 {
            return (Vec::new(), Vec::new());
        }
        let controls = self.bytes();
        assert_eq!(controls.len(), count + 16);
        (
            (0..count).map(|_| self.num()).collect(),
            controls,
        )
    }

    fn words(&mut self) -> BaseTotals {
        BaseTotals {
            total: self.num(),
            reserve: self.num(),
            magnitude: self.num(),
            adjusted_start: self.num(),
        }
    }

    /// Native reports in order; the letters R and M share the unsigned location.
    fn diagnostics(&mut self) -> String {
        match self.word() {
            "-" => String::new(),
            text => text
                .split(',')
                .map(|item| match &item[..1] {
                    "S" => 'S',
                    "R" | "M" => 'U',
                    "D" => 'D',
                    other => panic!("diagnostic {other}"),
                })
                .collect(),
        }
    }

    fn after(&mut self) -> bool {
        match self.word() {
            "1" => true,
            "0" => false,
            other => panic!("after {other}"),
        }
    }
}

#[derive(Debug, PartialEq)]
enum Reserve {
    NotLooked,
    Miss,
    Hit(u64),
}

#[derive(Debug, PartialEq)]
enum Outcome {
    Value { value: u64, exempt: bool, reserve: Reserve },
    Stop(CapacityStop),
    /// Bounds failure on a bucket row of the base (`map1`) or reserve (`map3`) table.
    Base { index: usize, len: usize },
    Reserve { index: usize, len: usize },
}

struct RawRow {
    key: [u8; 20],
    start: i64,
    ring: bool,
    entries: Vec<(u64, [u64; 3])>,
}

struct Case {
    name: String,
    key: [u8; 20],
    ready: bool,
    cap: u8,
    base_seeds: [u64; 2],
    base_rows: Vec<RawRow>,
    base_table: (Vec<usize>, Vec<u8>),
    params: Vec<[u64; 12]>,
    reserve_seeds: [u64; 2],
    reserve_rows: Vec<AddressRow<ReserveValue>>,
    reserve_table: (Vec<usize>, Vec<u8>),
    outcome: Outcome,
    /// Words returned by (or written before a bounds stop of) `0x3beb980`, when the loop ran.
    words: Option<BaseTotals>,
    diagnostics: String,
    after: bool,
}

fn parse(line: &str) -> Case {
    let mut t = Tokens(line.split_whitespace());
    let name = t.word().to_string();
    let key = t.address();
    let ready = t.after();
    let cap = t.num();
    t.tag("B");
    let base_seeds = [t.num(), t.num()];
    let count: usize = t.num();
    let base_rows = (0..count)
        .map(|_| {
            let key = t.address();
            let start = t.num();
            let (ring, entries) = t.store();
            RawRow { key, start, ring, entries }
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
        .collect::<Vec<_>>();
    t.tag("V");
    let reserve_seeds = [t.num(), t.num()];
    let count: usize = t.num();
    let reserve_rows = (0..count)
        .map(|_| {
            let key = t.address();
            let mut value = ReserveValue::default();
            value.opaque = [POISON; 9];
            value.withheld = t.num();
            AddressRow { value, cached_hash: POISON, key }
        })
        .collect();
    let reserve_table = t.table();
    t.tag("=");
    let mut words = None;
    let outcome = match t.word() {
        "ret" => {
            let value = t.num();
            words = Some(t.words());
            let exempt = t.after();
            let reserve = match t.word() {
                "-" => Reserve::NotLooked,
                "n" => Reserve::Miss,
                text => Reserve::Hit(text.parse().unwrap()),
            };
            Outcome::Value { value, exempt, reserve }
        }
        "unwrap" => {
            words = Some(t.words());
            Outcome::Stop(CapacityStop::RequirementOutOfRange)
        }
        "bounds" => {
            let _row: usize = t.num();
            let index = t.num();
            assert_eq!(t.num::<usize>(), params.len(), "{name}: native parameter count");
            let partial = t.words();
            words = Some(partial);
            Outcome::Stop(CapacityStop::Position(BaseStop::Bounds { index, partial }))
        }
        "map1" => Outcome::Base { index: t.num(), len: t.num() },
        "map3" => {
            let (index, len) = (t.num(), t.num());
            words = Some(t.words());
            Outcome::Reserve { index, len }
        }
        "product" => {
            let _row: usize = t.num();
            assert!(matches!(t.word(), "N" | "V"));
            Outcome::Stop(CapacityStop::Position(BaseStop::InvalidProduct))
        }
        "zero" => {
            let _row: usize = t.num();
            Outcome::Stop(CapacityStop::Position(BaseStop::ZeroDivisor))
        }
        other => panic!("{name}: outcome {other}"),
    };
    let diagnostics = t.diagnostics();
    let after = t.after();
    assert!(t.0.next().is_none(), "{name}: trailing tokens");
    Case {
        name,
        key,
        ready,
        cap,
        base_seeds,
        base_rows,
        base_table,
        params,
        reserve_seeds,
        reserve_rows,
        reserve_table,
        outcome,
        words,
        diagnostics,
        after,
    }
}

/// The selected 64-byte row words beyond the first three are never read: poison them.
fn cell(row: &RawRow, swap: bool) -> BaseFallback {
    let mut cell = BaseFallback::default();
    cell.start = row.start;
    let entries = row.entries.iter().map(|&(key, [w0, w1, w2])| {
        let mut words = [POISON; 8];
        words[..3].copy_from_slice(&[w0, w1, w2]);
        (key, words)
    });
    cell.entries.rows = if row.ring != swap {
        AmountStore::Ring(entries.collect())
    } else {
        AmountStore::Tree(entries.collect())
    };
    cell
}

fn letter(event: BaseOverflow) -> char {
    match event {
        BaseOverflow::Row => 'O',
        BaseOverflow::Signed => 'S',
        BaseOverflow::Unsigned => 'U',
    }
}

/// Table bounds failures surface as slice-index panics in the model.
fn table_failure(payload: Box<dyn std::any::Any + Send>) -> (usize, usize) {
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
        message[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap()
    };
    (number("the index is "), number("the len is "))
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

/// Stage A: the native lookup (with its shared default) followed by `source_rows`.
fn stage_a(case: &Case, swap: bool) {
    let context = format!("case {} swap {swap} stage A", case.name);
    let rows: Vec<AddressRow<BaseFallback>> = case
        .base_rows
        .iter()
        .map(|row| AddressRow { value: cell(row, swap), cached_hash: POISON, key: row.key })
        .collect();
    let fallback = OnceLock::new();
    if case.ready {
        fallback.get_or_init(BaseFallback::default);
    }
    let base = AmountIndex {
        index: AddressIndex {
            rows: &rows,
            buckets: &case.base_table.0,
            controls: &case.base_table.1,
        },
        seeds: case.base_seeds,
        fallback: &fallback,
    };
    let looked = catch_unwind(AssertUnwindSafe(|| base.lookup(&case.key)));
    assert_eq!(fallback.get().is_some(), case.after, "{context}: shared default readiness");
    let selected = match (looked, &case.outcome) {
        (Err(payload), Outcome::Base { index, len }) => {
            assert_eq!(table_failure(payload), (*index, *len), "{context}");
            assert!(case.diagnostics.is_empty());
            return;
        }
        (Err(payload), _) => panic!("{context}: unexpected base table failure {:?}", table_failure(payload)),
        (Ok(_), Outcome::Base { .. }) => panic!("{context}: lookup returned"),
        (Ok(cell), _) => cell,
    };
    let mut letters = String::new();
    let result = selected.source_rows(&case.params, case.cap, |e| letters.push(letter(e)));
    let native: String = case.diagnostics.chars().filter(|&c| c != 'D').collect();
    assert_eq!(letters, native, "{context}: loop diagnostics");
    match (&case.outcome, result) {
        (Outcome::Stop(CapacityStop::Position(stop)), Err(got)) => assert_eq!(got, *stop, "{context}"),
        (Outcome::Stop(CapacityStop::Position(_)), Ok(words)) => panic!("{context}: returned {words:?}"),
        (_, Ok(words)) => assert_eq!(Some(words), case.words, "{context}: four loop words"),
        (_, Err(stop)) => panic!("{context}: unexpected stop {stop:?}"),
    }
}

/// Stage B: `BaseLedger::capacity` on the same rows; the base table itself is a premise here.
fn stage_b(case: &Case, swap: bool) -> bool {
    if matches!(case.outcome, Outcome::Base { .. }) {
        return false;
    }
    let context = format!("case {} swap {swap} stage B", case.name);
    let ledger = BaseLedger {
        rows: case.base_rows.iter().map(|row| (row.key, cell(row, swap))).collect::<BTreeMap<_, _>>(),
        members: BTreeSet::new(),
    };
    let reserves = ReserveIndex {
        index: AddressIndex {
            rows: &case.reserve_rows,
            buckets: &case.reserve_table.0,
            controls: &case.reserve_table.1,
        },
        seeds: case.reserve_seeds,
    };
    let letters = RefCell::new(String::new());
    let exempt = Cell::new(None);
    let reserve = Cell::new(None);
    let result = catch_unwind(AssertUnwindSafe(|| {
        ledger.capacity(
            case.key,
            &case.params,
            case.cap,
            |key| {
                assert!(exempt.replace(Some(reserve_exempt(&key))).is_none());
                exempt.get().unwrap()
            },
            |key| {
                let found = reserves.lookup(&key);
                reserve.set(Some(found));
                found
            },
            |e| {
                letters.borrow_mut().push(match e {
                    CapacityOverflow::Position(e) => letter(e),
                    CapacityOverflow::Difference => 'D',
                })
            },
        )
    }));
    assert_eq!(*letters.borrow(), case.diagnostics, "{context}: diagnostics");
    let outcome = match result {
        Ok(Ok(value)) => Outcome::Value {
            value,
            exempt: exempt.get().expect("exemption evaluated"),
            reserve: match reserve.get() {
                None => Reserve::NotLooked,
                Some(None) => Reserve::Miss,
                Some(Some(w)) => Reserve::Hit(w),
            },
        },
        Ok(Err(stop)) => {
            assert_eq!(exempt.get(), None, "{context}: exemption after a stop");
            Outcome::Stop(stop)
        }
        Err(payload) => {
            assert_eq!(exempt.get(), Some(false), "{context}: reserve table reached only without exemption");
            let (index, len) = table_failure(payload);
            Outcome::Reserve { index, len }
        }
    };
    assert_eq!(outcome, case.outcome, "{context}");
    true
}

fn cases() -> Vec<Case> {
    let cases: Vec<Case> = VECTORS.lines().filter(|l| !l.starts_with('#')).map(parse).collect();
    assert_eq!(cases.len(), CASES);
    cases
}

#[test]
fn source_rows_match_node115_0x3beb980_mode_four_from_0x446be39() {
    quiet_model_panics();
    let cases = cases();
    for swap in [false, true] {
        for case in &cases {
            stage_a(case, swap);
        }
    }
}

#[test]
fn capacity_matches_node115_0x446bdd0_end_to_end() {
    quiet_model_panics();
    let cases = cases();
    let mut counts = BTreeMap::new();
    for swap in [false, true] {
        for case in &cases {
            let ran = stage_b(case, swap);
            let kind = match (&case.outcome, ran) {
                (_, false) => "premise: base table failure",
                (Outcome::Value { exempt: true, .. }, _) => "value, exempt",
                (Outcome::Value { reserve: Reserve::Hit(_), .. }, _) => "value, reserve hit",
                (Outcome::Value { .. }, _) => "value, reserve miss",
                (Outcome::Stop(CapacityStop::RequirementOutOfRange), _) => "requirement out of range",
                (Outcome::Stop(_), _) => "position stop",
                (Outcome::Reserve { .. }, _) => "reserve table failure",
                (Outcome::Base { .. }, true) => unreachable!(),
            };
            *counts.entry(kind).or_insert(0) += 1;
        }
    }
    let expected = BTreeMap::from(EXPECTED_COUNTS);
    assert_eq!(counts, expected);
}

/// Each count covers both store forms.
const EXPECTED_COUNTS: [(&str, usize); 7] = [
    ("premise: base table failure", 84),
    ("position stop", 218),
    ("requirement out of range", 128),
    ("reserve table failure", 56),
    ("value, exempt", 90),
    ("value, reserve hit", 532),
    ("value, reserve miss", 172),
];
