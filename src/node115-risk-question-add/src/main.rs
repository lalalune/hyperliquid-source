#![forbid(unsafe_code)]
#![allow(dead_code)]
//! Node #115 0x3c093d0: add an outcome to a question (see README.md). MIT.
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LookupError {
    E0 = 0,
    E1 = 1,
    E2 = 2,
    E3 = 3,
    E4 = 4,
    E5 = 5,
    E6 = 6,
    E7 = 7,
    E8 = 8,
    E9 = 9,
    E10 = 10,
    E11 = 11,
    E12 = 12,
    E13 = 13,
    E14 = 14,
    E15 = 15,
    E16 = 16,
    E17 = 17,
    E18 = 18,
    E19 = 19,
    E20 = 20,
    E21 = 21,
    E22 = 22,
    E23 = 23,
    E24 = 24,
    E25 = 25,
    E26 = 26,
    E27 = 27,
    E28 = 28,
    E29 = 29,
    E30 = 30,
    E31 = 31,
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

impl Book {
    #[inline]
    fn question_of(&self, key: u64) -> Option<&Question> {
        self.questions.get(&key)
    }
}

#[inline(never)]
pub fn add_outcome(book: &mut Book, question: u64, outcome: u64) -> Result<Question, LookupError> {
    let q = book.questions.get_mut(&question).ok_or(LookupError::E24)?;
    q.outcomes.insert(outcome);
    book.ids2.insert(outcome, question);
    Ok(q.clone())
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

#[inline(never)]
pub fn copy_question(q: &Question) -> Question {
    q.clone()
}

fn main() {
    black_box(copy_question as fn(&Question) -> Question);
    black_box(add_outcome as fn(&mut Book, u64, u64) -> Result<Question, LookupError>);
    black_box(other_ids2 as fn(&mut Book, u64) -> u64);
    black_box(other_question as fn(&mut Book, u64) -> u64);
    black_box(raw_ids2 as fn(&Book, u64, u64) -> u64);
    black_box(raw_question as fn(&Book, u64, u64) -> u64);
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_outcome_rules() {
        let mut b = Book { ids: IndexMap::new(), ids2: IndexMap::new(), rows: IndexMap::new(), questions: IndexMap::new() };
        assert!(matches!(add_outcome(&mut b, 100, 1), Err(LookupError::E24)));
        b.questions.insert(100, Question {
            name: "q".to_string(), description: String::new(), fallback: 7,
            outcomes: BTreeSet::new(), settled: Default::default(), marker: Default::default(),
        });
        let q = add_outcome(&mut b, 100, 1).ok().unwrap();
        assert_eq!(q.outcomes.iter().copied().collect::<Vec<_>>(), vec![1]);
        assert_eq!(q.name, "q");
        let q = add_outcome(&mut b, 100, 1).ok().unwrap();
        assert_eq!(q.outcomes.len(), 1);
        assert_eq!(b.ids2.get(&1), Some(&100));
        assert_eq!(std::mem::size_of::<Question>(), 0x68);
    }
}
