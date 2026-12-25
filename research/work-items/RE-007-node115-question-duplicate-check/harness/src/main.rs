// SPDX-License-Identifier: MIT
#![forbid(unsafe_code)]
//! Checks of the outcome and question registry (node #115, risk). Compiled for comparison only, never executed.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use indexmap::IndexMap;
use std::collections::BTreeSet;
use std::hint::black_box;

/// Refusal codes; `Ok` of `Result<(), Code>` takes the value 10.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Code { C0, C1, C2, C3, C4, C5, C6, C7, Unknown, C9 }
/// Error of the exchange with a 16-bit tag; `Ok` of a result takes the tag 0x1a2.
#[repr(u16)]
pub enum RiskError {
    Msg(String) = 0,
    Pair(String, String) = 2,
    Static(&'static str) = 0x191,
    Sub(Code) = 0x193,
    Last = 0x1a1,
}
impl From<Code> for RiskError { fn from(c: Code) -> Self { RiskError::Sub(c) } }
/// Outcome row, 0x90 bytes aligned to 16: quote tokens of the two sides at +0x18 and +0x38.
#[repr(C)]
#[derive(Default, Clone)]
pub struct Outcome { pub wide: u128, pub b: u64, pub token0: u64, pub c: [u64; 3], pub token1: u64, pub d: [u64; 10] }
/// Question row, 0x68 bytes.
#[repr(C)]
#[derive(Default, Clone)]
pub struct Question { pub name: String, pub description: String, pub fallback: u64, pub outcomes: BTreeSet<u64>, pub settled: BTreeSet<u64> }
#[repr(C)]
pub struct QuestionSpec { pub name: String, pub description: String }
#[repr(C)]
pub struct SpotMeta { pub a: [u64; 6] }
#[repr(C)]
pub struct SpotClearinghouse { pub a: [u64; 2], pub meta: SpotMeta }
#[repr(C)]
pub struct Registry {
    pub ids: IndexMap<u64, u64>,
    pub standalone: IndexMap<u64, u64>,
    pub outcomes: IndexMap<u64, Outcome>,
    pub questions: IndexMap<u64, Question>,
}

/// Quote token of both sides of an outcome (stand-in body).
#[inline(never)]
pub fn quote_tokens(o: &Outcome, meta: &SpotMeta) -> (Result<u64, Code>, Result<u64, Code>) {
    black_box((o, meta));
    if black_box(1) == 2 { panic!("a") }
    (if black_box(true) { Ok(black_box(1)) } else { Err(black_box(Code::C0)) }, if black_box(true) { Ok(black_box(1)) } else { Err(black_box(Code::C0)) })
}
impl SpotClearinghouse {
    /// No balance of the outcome is left (stand-in body).
    #[inline(never)]
    pub fn check_zero_balances(&self, outcome: u64) -> Result<(), Code> {
        black_box((self, outcome));
        if black_box(1) == 2 { panic!("b") }
        if black_box(true) { Ok(()) } else { Err(black_box(Code::C1)) }
    }
}
impl Registry {
    /// 0x3c068c0
    pub fn outcome(&self, id: u64) -> Result<&Outcome, u8> { self.outcomes.get(&id).ok_or(4) }
    #[inline]
    fn outcome_opt(&self, id: u64) -> Option<&Outcome> { self.outcomes.get(&id) }
    #[inline]
    fn question_opt(&self, id: u64) -> Option<&Question> { self.questions.get(&id) }
    /// The question can take one more outcome with this quote token.
    fn question_for(&self, question: u64, quote: u64, meta: &SpotMeta) -> Result<&Question, RiskError> {
        let Some(q) = self.question_opt(question) else { return Err(RiskError::Sub(Code::Unknown)) };
        if q.outcomes.len() > 99 {
            return Err(RiskError::Static("too many outcomes for question"));
        }
        let own = {
            let Some(fallback) = self.outcome_opt(q.fallback) else { return Err(RiskError::Sub(Code::Unknown)) };
            let (a, b) = quote_tokens(fallback, meta);
            match (a.ok(), b.ok()) {
                (Some(a), Some(b)) if a == b => a,
                _ => return Err(RiskError::Sub(Code::Unknown)),
            }
        };
        if own != quote {
            return Err(RiskError::Static("outcome not compatible with question"));
        }
        Ok(q)
    }
    /// 0x3c09590
    #[inline(never)]
    pub fn check_new_named_outcome(&self, question: u64, outcome: u64, spot: &SpotClearinghouse) -> Result<(), RiskError> {
        let meta = &spot.meta;
        let quote = {
            let Some(o) = self.outcome_opt(outcome) else { return Err(RiskError::Sub(Code::Unknown)) };
            let (a, b) = quote_tokens(o, meta);
            match (a.ok(), b.ok()) {
                (Some(a), Some(b)) if a == b => a,
                _ => return Err(RiskError::Sub(Code::Unknown)),
            }
        };
        let q = self.question_for(question, quote, meta)?;
        if q.fallback == outcome {
            return Err(RiskError::Static("cannot register fallback as named outcome"));
        }
        if q.outcomes.contains(&outcome) || self.standalone.contains_key(&outcome) {
            return Err(RiskError::Static("outcome already associated"));
        }
        spot.check_zero_balances(outcome).map_err(RiskError::Sub)
    }
    /// 0x3c098e0
    #[inline(never)]
    pub fn check_new_question(&self, new: &QuestionSpec) -> Result<(), RiskError> {
        let (name, description) = (new.name.as_str(), new.description.as_str());
        let ids: BTreeSet<u64> = self.questions.keys().copied().collect();
        let questions = &self.questions;
        if ids.iter().any(|id| questions.get(id).is_some_and(|q| q.name == name && q.description == description)) {
            return Err(RiskError::Static("duplicate question"));
        }
        Ok(())
    }
    /// 0x3c025e0
    #[inline(never)]
    pub fn split_plan(&self, input: &Input) -> Result<Option<Plan>, u8> {
        let (side, total) = (input.side, input.units);
        let id = side.outcome;
        let o = self.outcome(id)?;
        let (t0, t1) = (o.token0, o.token1);
        let units = total / 1000;
        if units == 0 { return Ok(None) }
        {
            let single = vec![Leg { side, units: total }];
            Ok(Some(Plan {
                kind: Kind::C,
                single,
                legs: vec![Leg { side: Side { outcome: id, token: t0 }, units }, Leg { side: Side { outcome: id, token: t1 }, units }],
                mode: 0,
            }))
        }
    }
}
#[derive(Clone, Copy, Default)]
pub struct Side { pub outcome: u64, pub token: u64 }
#[derive(Clone, Copy, Default)]
pub struct Leg { pub side: Side, pub units: u64 }
#[repr(u64)]
pub enum Kind { A([u64; 20]) = 0, B([u64; 20]) = 1, C = 2 }
pub struct Input { pub side: Side, pub units: u64, pub cell: std::cell::UnsafeCell<()> }
pub struct Plan { pub kind: Kind, pub single: Vec<Leg>, pub legs: Vec<Leg>, pub mode: u8 }

/// Other users of u64-keyed maps, so that hash and lookup stay out of line as in the node.
#[inline(never)]
fn exercise<V: Default>(m: &mut IndexMap<u64, V>, k: &u64) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}
fn main() {
    macro_rules! users { ($($v:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $v>::new()), black_box(&42u64));)* }; }
    users!(Outcome, Question, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]));
    black_box(Registry::check_new_named_outcome as fn(&Registry, u64, u64, &SpotClearinghouse) -> Result<(), RiskError>);
    black_box(Registry::check_new_question as fn(&Registry, &QuestionSpec) -> Result<(), RiskError>);
    black_box(Registry::split_plan as fn(&Registry, &Input) -> Result<Option<Plan>, u8>);
}
