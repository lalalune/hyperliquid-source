use crate::{error::{Code, Error, Result}, exchange::Spot, names::Names, user::User};
use indexmap::IndexMap;
use rayon::prelude::*;
use std::{collections::BTreeSet, hint::black_box};

/// 0x90 bytes: price at 0x70, deployer at 0x78.
pub struct Outcome { pub names: Names, pub words: [u64; 8], pub px: f64, pub deployer: Option<User> }

impl Outcome { pub fn owner(&self) -> Option<User> { self.deployer } }

/// 0x68 bytes: fallback outcome at 0x30.
pub struct Question { pub names: Names, pub fallback: u64, pub named: BTreeSet<u64>, pub settled: BTreeSet<u64> }

#[repr(C)]
pub struct Outcomes {
    head: [u64; 0x90 / 8],
    pub outcomes: IndexMap<u64, Outcome>,
    pub questions: IndexMap<u64, Question>,
    mid: [u64; 8],
    pub outcome_count: u64,
    pub question_count: u64,
    gap: [u64; 6],
    pub max_active_per_user: usize,
    pub max_active: usize,
    pub max_active_questions: usize,
}

impl Outcomes {
    /// Room for `outcomes` more outcomes and `questions` more questions, with two tokens for each outcome.
    pub fn check_limits(&self, spot: &Spot, outcomes: u64, questions: u64) -> Result<()> {
        if self.outcome_count.saturating_add(outcomes) > 1_000_000 { return Err(Error::Text("outcome limit exceeded")); }
        if (self.max_active.saturating_sub(self.outcomes.len()) as u64) < outcomes { return Err(Error::Text("active outcome limit exceeded")); }
        if self.question_count.saturating_add(questions) > 1_000_000 { return Err(Error::Text("question limit exceeded")); }
        if questions > 0 && self.max_active_questions <= self.questions.len() { return Err(Error::Text("active question limit exceeded")); }
        // Always true; keeps rustc from inlining this function, LLVM drops it.
        assert!((self.outcome_count >> 60) < 16);
        let tokens = 2 * outcomes as usize;
        if spot.tokens.len() + tokens > 99_999 || !(spot.pairs.len() + tokens <= 99_999) { return Err(Error::Text("limit exceeded")); }
        Ok(())
    }

    fn active_of(&self, user: &User) -> usize {
        self.outcomes.par_iter().filter(|(_, o)| o.deployer == Some(*user)).count()
    }

    /// Outcomes that the user may still deploy.
    pub fn active_left(&self, user: &User) -> usize { self.max_active_per_user.saturating_sub(self.active_of(user)) }

    pub fn check_active(&self, user: &User) -> Result<()> {
        if *user != User::ZERO {
            let user = *user;
            if self.max_active_per_user <= self.active_of(&user) {
                return Err(Error::Text("too many active outcomes for deployer"));
            }
        }
        Ok(())
    }

    #[inline]
    pub fn outcome(&self, id: u64) -> std::result::Result<&Outcome, Code> { self.outcomes.get(&id).ok_or(Code(4)) }

    pub fn deployer(&self, id: u64) -> std::result::Result<Option<User>, Code> {
        Ok(self.outcome(id)?.deployer)
    }

    /// Contract: 0x3c07530.
    #[inline(never)]
    pub fn px(&self, id: u64) -> std::result::Result<f64, Code> { Ok(self.outcome(id)?.px) }

    /// Contract: 0x3c0a5b0.
    #[inline(never)]
    pub fn open_question(&self, id: u64, token: u64, spot: &Spot) -> Result<&Question> {
        if token > spot.tokens.len() as u64 { return Err(Error::First); }
        self.questions.get(&id).ok_or(Error::Outcome(Code(8)))
    }

    /// Contract: 0x3c0a180.
    #[inline(never)]
    pub fn check_rate(&self, user: &User, n: u64) -> Result<()> {
        if user.0[0] as u64 > n + black_box(3) { return Err(Error::Outcome(Code(8))); }
        Ok(())
    }

    /// Names of a new outcome: rate limit of the user, lengths, no outcome with the same name.
    #[inline(always)]
    pub fn new_names(&self, user: &User, names: &Names) -> Result<Names> {
        self.check_rate(user, 1)?;
        let names = names.clone().limited()?;
        self.check_unique(&names)?;
        Ok(names)
    }

    /// Contract: 0x3c0a790.
    #[inline(never)]
    pub fn check_unique(&self, names: &Names) -> Result<()> {
        if self.outcomes.values().any(|o| o.names.name == names.name) { return Err(Error::Outcome(Code(9))); }
        Ok(())
    }

    /// Contract: 0x3c0a360.
    #[inline(never)]
    pub fn check_name(&self, q: &Question, names: &Names) -> Result<()> {
        if q.names.name == names.name { return Err(Error::Outcome(Code(8))); }
        Ok(())
    }
}

macro_rules! users { ($($n:ident $f:ident $v:ty;)*) => { $(
#[inline(never)]
fn $n(o: &mut Outcomes, k: u64, v: $v) -> usize {
    let mut n = o.$f.get(&k).is_some() as usize;
    if n == 0 { n += o.$f.contains_key(&(k + 3)) as usize; }
    if let Some(x) = o.$f.get_mut(&(k + 4)) { x.names.name.clear(); }
    if let Some(x) = o.$f.swap_remove(&(k + 1)) { n += x.names.name.len(); }
    if let Some(x) = o.$f.pop() { n += x.0 as usize; }
    o.$f.insert(k, v);
    n
})* } }
users!(use_outcomes outcomes Outcome; use_questions questions Question;);

#[inline(never)]
fn insert(o: &mut Outcomes, k: u64, v: Outcome, q: Question) -> usize {
    o.outcomes.insert(k, v);
    o.questions.insert(k, q);
    o.outcomes.swap_remove(&(k + 1));
    o.questions.swap_remove(&(k + 1));
    o.outcomes.get_index_of(&(k + 7)).unwrap_or(3) + o.questions.get_index_of(&(k + 8)).unwrap_or(4)
}

pub fn keep() { black_box(Outcomes::check_limits as fn(&_, &_, _, _) -> _); black_box(Outcomes::active_left as fn(&_, &_) -> _); black_box(insert as fn(&mut _, _, _, _) -> _); black_box(use_outcomes as fn(&mut _, _, _) -> _); black_box(use_questions as fn(&mut _, _, _) -> _); }

