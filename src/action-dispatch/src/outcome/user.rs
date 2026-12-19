//! UserOutcome (tag 0xd5), 0x283b5b0. Balances are read from the same
//! spot clearinghouse projection used for reward claims.
use super::{Outcome, Question, State};
use crate::selection::{
    load, ActionView, Admission, DispatchError,
    DispatchError::{OutcomeStatus, Rejected},
    HandlerContext,
};
use action_wire::Address;
use l1_shared::decimal_scaler::{scale_decimal_to_u64, ScalerMode};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Leg {
    pub outcome: u64,
    pub token: usize,
    pub units: u64,
}

/// Inputs for the next stage of 0x283b5b0. Each leg is a triple of
/// outcome ID, token index and token units in native iteration order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserOutcome<'a> {
    /// After 0x239e390, before the account preparation at 0x2a88af0.
    SplitWithAccountCheck {
        outcome: u64,
        quote: usize,
        amount: &'a str,
        class: u8,
    },
    Split {
        debit: Leg,
        credits: [Leg; 2],
    },
    /// 0x3c00900 receives the fallback or standalone ID and quote amount.
    Merge {
        debits: Vec<Leg>,
        credit: Leg,
        mode: u8,
    },
    Negate {
        debit: Leg,
        credits: Vec<Leg>,
    },
    /// An internal operation failure is passed to 0x2c269b0.
    Status(u8),
}

impl State {
    /// Status conversion at 0x2c269b0. The argument is the original caller
    /// for arm 79 and the deployer for the arm 90 settlement loop.
    pub fn finish_status(
        &mut self,
        user: Address,
        status: u8,
        restricted: &mut BTreeSet<Address>,
        mut diagnostic: impl FnMut(&Self, u32),
    ) -> Result<(), DispatchError> {
        if status == 0x25 {
            return Ok(());
        }
        self.paused = true;
        diagnostic(self, 4);
        if user != [0; 20] {
            restricted.insert(user);
        }
        Err(Rejected(0x155))
    }
}

impl Question {
    fn ids(&self) -> impl Iterator<Item = u64> + '_ {
        std::iter::once(self.fallback).chain(self.remaining.iter().copied())
    }
}

impl Admission<'_> {
    // 0x46dfab0 and 0x3c049a0. Each side must have exactly one
    // spot market. Both markets must have the same second token.
    fn outcome_quote(&self, outcome: &Outcome) -> Result<usize, u8> {
        let quote = |token: usize| {
            let Some([index]) = self
                .accounts
                .outcomes
                .token_spot_pairs
                .get(&token)
                .map(Vec::as_slice)
            else {
                return Err(0u8);
            };
            self.state
                .spot
                .pairs
                .get(*index)
                .map(|pair| pair[1])
                .ok_or(0u8)
        };
        let first = quote(outcome.tokens[0])?;
        if first != quote(outcome.tokens[1])? {
            return Err(15);
        }
        Ok(first)
    }

    fn available(&self, user: &Address, token: usize) -> u64 {
        self.accounts
            .rewards
            .spot
            .user_states
            .get(user)
            .and_then(|tokens| tokens.get(&token))
            .map_or(0, |b| b.total.saturating_sub(b.hold))
    }

    fn split<'a>(
        &mut self,
        user: Address,
        id: u64,
        amount: &'a str,
        ctx: &HandlerContext,
    ) -> Result<UserOutcome<'a>, DispatchError> {
        let state = &self.accounts.outcomes;
        let record = state.outcome(id)?;
        let quote = self.outcome_quote(record).map_err(|_| OutcomeStatus(8))?;
        if let Some(class) = self.accounts.windows.check(user, ctx)? {
            return Ok(UserOutcome::SplitWithAccountCheck {
                outcome: id,
                quote,
                amount,
                class,
            });
        }
        self.with_split(user, id, quote, amount, ctx, |_, split| Ok(split))
    }

    pub(crate) fn with_split<R>(
        &mut self,
        user: Address,
        id: u64,
        quote: usize,
        amount: &str,
        ctx: &HandlerContext,
        apply: impl FnOnce(&mut Self, UserOutcome<'static>) -> Result<R, DispatchError>,
    ) -> Result<R, DispatchError> {
        // The common exits at 0x2c3959c and 0x2c39664 also run after
        // failures from the amount and balance guards.
        let depth = &mut self.accounts.outcomes.split_count;
        *depth = depth.saturating_add(1);
        let result = self
            .split_legs(user, id, quote, amount, ctx)
            .and_then(|legs| apply(self, legs));
        let depth = &mut self.accounts.outcomes.split_count;
        *depth = depth.saturating_sub(1);
        result
    }

    fn split_legs(
        &self,
        user: Address,
        id: u64,
        quote: usize,
        amount: &str,
        ctx: &HandlerContext,
    ) -> Result<UserOutcome<'static>, DispatchError> {
        let state = &self.accounts.outcomes;
        let tokens = state.outcome(id)?.tokens;
        if state
            .associations
            .get(&id)
            .and_then(|q| state.questions.get(q))
            .is_some_and(|q| q.fallback == id)
        {
            return Err(OutcomeStatus(6));
        }
        let units = token_units(ctx, amount, quote)?;
        if !units.is_multiple_of(1000) {
            return Err(OutcomeStatus(1));
        }
        if self.available(&user, quote) < units {
            return Err(OutcomeStatus(2));
        }
        Ok(UserOutcome::Split {
            debit: Leg {
                outcome: id,
                token: quote,
                units,
            },
            credits: tokens.map(|token| Leg {
                outcome: id,
                token,
                units: units / 1000,
            }),
        })
    }

    fn merge(
        &self,
        user: Address,
        id: u64,
        amount: Option<&str>,
        ctx: &HandlerContext,
    ) -> Result<Option<UserOutcome<'static>>, DispatchError> {
        let record = self.accounts.outcomes.outcome(id)?;
        let quote = self.outcome_quote(record).map_err(|_| OutcomeStatus(8))?;
        let [a, b] = record.tokens;
        let available = self.available(&user, a).min(self.available(&user, b));
        let units = if let Some(text) = amount {
            let units = token_units(ctx, text, quote)?;
            if !units.is_multiple_of(1000) {
                return Err(OutcomeStatus(1));
            }
            if units / 1000 > available {
                return Err(OutcomeStatus(3));
            }
            units / 1000
        } else {
            available
        };
        Ok(merge_legs(
            id,
            quote,
            units,
            record.tokens.map(|t| (id, t)),
            ctx.mode_b9a,
        ))
    }

    fn merge_question(
        &self,
        user: Address,
        id: u64,
        amount: Option<&str>,
        ctx: &HandlerContext,
    ) -> Result<Option<UserOutcome<'static>>, DispatchError> {
        let state = &self.accounts.outcomes;
        let question = state.question(id)?;
        let mut inputs = Vec::new();
        let mut minimum = u64::MAX;
        for key in question.ids() {
            let row = state.outcomes.get(&key).ok_or(OutcomeStatus(8))?;
            let token = row.tokens[0];
            minimum = minimum.min(self.available(&user, token));
            inputs.push((key, token));
        }
        let units = match amount {
            Some(text) => token_units(ctx, text, inputs[0].1)?,
            None => minimum,
        };
        if units > minimum {
            return Err(OutcomeStatus(3));
        }
        if units == 0 {
            return Ok(None);
        }
        let quote = match self.outcome_quote(&state.outcomes[&question.fallback]) {
            Ok(q) => q,
            Err(code) => return Ok(Some(UserOutcome::Status(code))),
        };
        Ok(merge_legs(
            question.fallback,
            quote,
            units,
            inputs,
            ctx.mode_b9a,
        ))
    }

    fn negate(
        &self,
        user: Address,
        question_id: u64,
        outcome_id: u64,
        amount: &str,
        ctx: &HandlerContext,
    ) -> Result<UserOutcome<'static>, DispatchError> {
        let state = &self.accounts.outcomes;
        let question = state.question(question_id)?;
        let record = state.outcome(outcome_id)?;
        if question.fallback == outcome_id {
            return Err(OutcomeStatus(5));
        }
        if !question.remaining.contains(&outcome_id) {
            return Err(OutcomeStatus(4));
        }
        let token = record.tokens[1];
        let units = token_units(ctx, amount, token)?;
        if self.available(&user, token) < units {
            return Err(OutcomeStatus(3));
        }
        let mut credits = Vec::new();
        for id in question.ids().filter(|&x| x != outcome_id) {
            let output = state.outcomes.get(&id).ok_or(OutcomeStatus(8))?;
            credits.push(Leg {
                outcome: id,
                token: output.tokens[0],
                units,
            });
        }
        Ok(UserOutcome::Negate {
            debit: Leg {
                outcome: outcome_id,
                token,
                units,
            },
            credits,
        })
    }

    pub(crate) fn user_outcome<'a>(
        &mut self,
        user: Address,
        action: &ActionView<'a>,
        ctx: &HandlerContext,
    ) -> Result<Option<UserOutcome<'a>>, DispatchError> {
        if !self.accounts.outcomes.user_enabled {
            return Err(Rejected(0x92));
        }
        if self.accounts.outcomes.paused {
            return Err(OutcomeStatus(7));
        }
        if self.overrides.resolve(&user).is_some() {
            return Err(Rejected(0x15));
        }
        const NICHE: u64 = 1 << 63;
        let word = |offset| load(action.bytes, offset, 8);
        let raw = word(8)?;
        let index = if raw < NICHE { 3 } else { raw ^ NICHE };
        if index > 3 {
            return Err(DispatchError::InvalidOutcomeOp(raw));
        }
        let absent = matches!(index, 1 | 2) && word(0x10)? == NICHE;
        let amount = if absent {
            None
        } else {
            let text = action.text(if index == 3 { 8 } else { 0x10 })?;
            let decimal = HandlerContext::decimal(text)?;
            let scaled = scale_decimal_to_u64(decimal, ScalerMode::Exact, 5).map_err(Rejected)?;
            if !scaled.value.is_multiple_of(100_000) {
                return Err(Rejected(0x154));
            }
            Some(text)
        };
        match index {
            0 => self
                .split(user, word(0x28)?, amount.unwrap(), ctx)
                .map(Some),
            1 => self.merge(user, word(0x28)?, amount, ctx),
            2 => self.merge_question(user, word(0x28)?, amount, ctx),
            _ => self
                .negate(user, word(0x20)?, word(0x28)?, amount.unwrap(), ctx)
                .map(Some),
        }
    }
}

// The second conversion collapses the native amount errors into reason 1.
fn token_units(ctx: &HandlerContext, text: &str, token: usize) -> Result<u64, DispatchError> {
    ctx.units(text, token, ScalerMode::Exact)
        .map_err(|e| match e {
            Rejected(_) => OutcomeStatus(1),
            other => other,
        })
}

fn merge_legs(
    id: u64,
    quote: usize,
    units: u64,
    inputs: impl IntoIterator<Item = (u64, usize)>,
    mode: u8,
) -> Option<UserOutcome<'static>> {
    if units == 0 {
        return None;
    }
    let Some(credit) = units.checked_mul(1000) else {
        return Some(UserOutcome::Status(14));
    };
    Some(UserOutcome::Merge {
        debits: inputs
            .into_iter()
            .map(|(outcome, token)| Leg {
                outcome,
                token,
                units,
            })
            .collect(),
        credit: Leg {
            outcome: id,
            token: quote,
            units: credit,
        },
        mode,
    })
}
