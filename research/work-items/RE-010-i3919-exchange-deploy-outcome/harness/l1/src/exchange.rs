use crate::{error::{Code, Error, Result}, names::{Names, Spec}, outcomes::Outcomes, owners::{outcome_deployer, question_known}, user::User};
use std::hint::black_box;

pub struct Pair([u64; 4]);
pub struct Token([u64; 12]);

#[repr(C)]
pub struct Spot { pub pairs: Vec<Pair>, pub tokens: Vec<Token>, rest: [u64; 3] }

impl Spot {
    pub fn check_token(&self, token: u64) -> Result<()> {
        if token >= self.tokens.len() as u64 { return Err(Error::UnknownToken(token)); }
        Ok(())
    }
}

/// `KIND` separates the three copies. All have the same offsets.
#[repr(C)]
pub struct Exchange<const KIND: u64> { head: [u64; 0x90 / 8], pub spot: Spot, pub outcomes: Outcomes }

impl<const KIND: u64> Exchange<KIND> {
    /// Contract: 0x2c5d4b0 and copies.
    #[inline(never)]
    pub(crate) fn place(&mut self, user: &User, token: u64, px: f64, names: Names, mut sides: [String; 2]) -> Result<u64> {
        black_box(&mut sides);
        if black_box(*user) == User::ZERO || token == 0 || px > black_box(KIND as f64) { return Err(Error::Outcome(Code(1))); }
        self.head[1] = names.name.len() as u64 + sides[0].len() as u64;
        Ok(self.head[2])
    }

    /// Contract: 0x2c21ec0 and copies.
    #[inline(never)]
    pub(crate) fn add_to_question(&mut self, question: u64, outcome: u64) -> Result<()> {
        if self.head[black_box(3)] == question + KIND { return Err(Error::Outcome(Code(2))); }
        self.head[1] = outcome;
        Ok(())
    }

    /// Deploys a new outcome without a question.
    fn deploy_outcome(&mut self, user: &User, spec: &Spec, px: f64) -> Result<u64> {
        let token = spec.token;
        self.spot.check_token(token)?;
        self.outcomes.check_limits(&self.spot, 1, 0)?;
        self.outcomes.check_active(user)?;
        let names = self.outcomes.new_names(user, &spec.names)?;
        self.place(user, token, px, names, spec.sides.clone())
    }

    /// Registers a new outcome for an existing question.
    fn register_outcome(&mut self, user: &User, question: u64, spec: &Spec) -> Result<()> {
        let spot = &self.spot;
        question_known(&self.outcomes, question).map_err(|_| Error::UnknownQuestion(question))?;
        let token = spec.token;
        if token >= spot.tokens.len() as u64 { return Err(Error::UnknownToken(token)); }
        self.outcomes.check_limits(&self.spot, 1, 0)?;
        self.outcomes.check_active(user)?;
        let q = self.outcomes.open_question(question, token, spot)?;
        let deployer = outcome_deployer(&self.outcomes, q.fallback).map_err(|_| Error::Outcome(Code(8)))?;
        if deployer != user.non_zero() { return Err(Error::Text("incorrect question deployer")); }
        let px = self.outcomes.px(q.fallback).map_err(|_| Error::Outcome(Code(8)))?;
        self.outcomes.check_rate(user, 1)?;
        let names = spec.names.clone().checked()?;
        self.outcomes.check_name(q, &names)?;
        let outcome = self.place(user, token, px, names, spec.sides.clone())?;
        self.add_to_question(question, outcome)
    }
}

macro_rules! callers { ($($n:ident $k:literal)*) => { $(
    pub fn $n(ex: &mut Exchange<$k>, user: &User, a: &[(u64, Spec)]) -> Result<()> {
        for (q, s) in a { ex.register_outcome(user, *q, s)?; }
        let n = ex.deploy_outcome(user, &a[1].1, a[1].0 as f64)?;
        let m = ex.deploy_outcome(user, &a[2].1, 1.5)?;
        ex.register_outcome(user, n + m, &a[0].1)
    }
)* } }
callers!(run0 0 run1 1 run2 2);

