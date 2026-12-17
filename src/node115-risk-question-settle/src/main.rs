#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Node #115 0x3c08e50: settle a question outcome (see README.md). MIT.
use indexmap::map::RawEntryApiV1;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Code {
    NoPx = 0,
    Unknown = 8,
    Mismatch = 15,
}

#[repr(u16)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Missing = 0xfc,
    Static(&'static str) = 0x191,
    Sub(Code) = 0x193,
    S0(String, Vec<u64>, String) = 16,
    S1(String, Vec<u64>, String) = 17,
    S2(String, Vec<u64>, String) = 18,
    S3(String, Vec<u64>, String) = 19,
    S4(String, Vec<u64>, String) = 20,
    S5(String, Vec<u64>, String) = 21,
    S6(String, Vec<u64>, String) = 22,
    S7(String, Vec<u64>, String) = 23,
    S8(String, Vec<u64>, String) = 24,
    S9(String, Vec<u64>, String) = 25,
    S10(String, Vec<u64>, String) = 26,
    S11(String, Vec<u64>, String) = 27,
    S12(String, Vec<u64>, String) = 28,
    S13(String, Vec<u64>, String) = 29,
    S14(String, Vec<u64>, String) = 30,
    S15(String, Vec<u64>, String) = 31,
    S16(String, Vec<u64>, String) = 32,
    S17(String, Vec<u64>, String) = 33,
    S18(String, Vec<u64>, String) = 34,
    S19(String, Vec<u64>, String) = 35,
    S20(String, Vec<u64>, String) = 36,
    S21(String, Vec<u64>, String) = 37,
    S22(String, Vec<u64>, String) = 38,
    S23(String, Vec<u64>, String) = 39,
    B(Box<RiskError>) = 0x100,
    W(String, String, String, String, u64, u64) = 0x101,
    Last = 0x1a1,
}


#[derive(Clone)]
pub struct Row {
    pub wide: u128,
    pub rest: [u64; 16],
}

#[derive(Clone)]
#[repr(C)]
pub struct Question {
    pub name: String,
    pub description: String,
    pub fallback: u64,
    pub outcomes: BTreeSet<u64>,
    pub settled: std::collections::BTreeMap<u64, u64>,
    pub marker: std::cell::Cell<()>,
}

#[repr(C)]
pub struct Book {
    pub ids: IndexMap<u64, u64>,
    pub ids2: IndexMap<u64, u64>,
    pub rows: IndexMap<u64, Row>,
    pub questions: IndexMap<u64, Question>,
}

fn ids_of(first: u64, rest: &BTreeSet<u64>) -> impl Iterator<Item = u64> + '_ {
    std::iter::once(first).chain(rest.iter().copied())
}

impl Book {
    #[inline]
    fn question_of(&self, key: u64) -> Option<&Question> {
        self.questions.get(&key)
    }
}

#[inline(never)]
pub fn settle(book: &Book, outcome: u64, px: f64) -> Result<Option<u64>, RiskError> {
    let Some(&question) = book.ids2.get(&outcome) else {
        return Ok(None);
    };
    let Some(q) = book.question_of(question) else {
        return Err(RiskError::Sub(Code::Unknown));
    };
    if q.fallback == outcome {
        return Err(RiskError::Static("cannot settle fallback outcome"));
    }
    if px == 0.0 {
        return Ok(None);
    }
    if px == 1.0 {
        let ids: Vec<u64> = ids_of(q.fallback, &q.outcomes).collect();
        if ids.len() != 2 {
            return Err(RiskError::Static("cannot settle to 1 until all other outcomes are settled to 0"));
        }
        Ok(Some(q.fallback))
    } else {
        Err(RiskError::Static("question outcomes must be settled to exactly 0 or 1"))
    }
}

#[inline(never)]
pub fn other_ids2(b: &mut Book, k: u64) -> u64 { *b.ids2.entry(k).or_insert(0) }
#[inline(never)]
pub fn other_question(b: &mut Book, k: u64) -> u64 {
    b.questions.entry(k).or_insert_with(|| Question { name: String::new(), description: String::new(), fallback: 0, outcomes: BTreeSet::new(), settled: Default::default(), marker: Default::default() }).fallback
}
#[inline(never)]
pub fn raw_ids2(b: &Book, h: u64, k: u64) -> u64 { b.ids2.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| *r.1) }
#[inline(never)]
pub fn raw_question(b: &Book, h: u64, k: u64) -> u64 { b.questions.raw_entry_v1().from_key_hashed_nocheck(h, &k).map_or(0, |r| r.1.fallback) }

fn main() {
    black_box(settle as fn(&Book, u64, f64) -> Result<Option<u64>, RiskError>);
    black_box(other_ids2 as fn(&mut Book, u64) -> u64);
    black_box(other_question as fn(&mut Book, u64) -> u64);
    black_box(raw_ids2 as fn(&Book, u64, u64) -> u64);
    black_box(raw_question as fn(&Book, u64, u64) -> u64);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn book(outcomes: &[u64]) -> Book {
        let mut b = Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), questions: IndexMap::new() };
        for &o in outcomes.iter().chain([7u64].iter()) {
            b.ids2.insert(o, 100);
        }
        b.questions.insert(100, Question {
            name: String::new(), description: String::new(), fallback: 7,
            outcomes: outcomes.iter().copied().collect(), settled: Default::default(), marker: Default::default(),
        });
        b
    }

    fn msg(r: Result<Option<u64>, RiskError>) -> &'static str {
        match r {
            Err(RiskError::Static(m)) => m,
            Err(RiskError::Sub(Code::Unknown)) => "unknown",
            Ok(Some(_)) => "some",
            Ok(None) => "none",
            Err(_) => "other",
        }
    }

    #[test]
    fn settle_rules() {
        let b = book(&[1]);
        assert!(matches!(settle(&b, 9, 1.0), Ok(None)));
        assert_eq!(msg(settle(&b, 7, 1.0)), "cannot settle fallback outcome");
        assert!(matches!(settle(&b, 1, 0.0), Ok(None)));
        assert_eq!(msg(settle(&b, 1, 0.5)), "question outcomes must be settled to exactly 0 or 1");
        assert!(matches!(settle(&b, 1, 1.0), Ok(Some(7))));
        let b = book(&[1, 2]);
        assert_eq!(msg(settle(&b, 1, 1.0)), "cannot settle to 1 until all other outcomes are settled to 0");
        let mut b = book(&[1]);
        b.questions.clear();
        assert_eq!(msg(settle(&b, 1, 1.0)), "unknown");
        assert_eq!(std::mem::size_of::<RiskError>(), 0x78);
        assert_eq!(std::mem::size_of::<Question>(), 0x68);
    }
}
