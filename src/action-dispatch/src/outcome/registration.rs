//! The checks that a vote for new outcome tokens passes before the first
//! token is made (0x2c5d4b0): 0x2c60f60 for an outcome, 0x2c5fa80 for a
//! question with its outcomes and 0x2c607e0 for one more outcome of a
//! question. The interpreted runs are in
//! `research/work-items/RE-010-node115-outcome-registration-checks`. The
//! limits of a deployer do not hold for the zero address of a vote.
use super::vote::{bounded, DESCRIPTION_LIMIT, NAME_LIMIT, ROW_LIMIT};
use super::{Outcome, Owner, State};
use crate::l1_vote::{OutcomeArgsKey, OutcomeKey, VoteText};
use crate::selection::{
    DispatchError,
    DispatchError::{OutcomeMessage, OutcomeStatus, Rejected, UnknownQuestion},
};
use std::collections::{BTreeMap, BTreeSet};

/// Ids of outcomes and of questions stay below it.
const ID_LIMIT: u64 = 1_000_000;
/// Of all spot tokens, and of all spot pairs.
const SPOT_LIMIT: u64 = 99_999;
const DUPLICATE: DispatchError = OutcomeMessage("duplicate outcome name and description");

/// What the checks and the making of new outcomes read beside [`State`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Registry {
    /// How many spot tokens there are (+0xb8).
    pub tokens: u64,
    /// The quote token of each spot pair (+0x98).
    pub pair_quotes: Vec<u64>,
    /// +0x238 and +0x240.
    pub next_outcome: u64,
    pub next_question: u64,
    /// +0x250 and +0x260.
    pub outcomes_today: u64,
    pub daily_limit: u64,
    /// +0x280 and +0x288, for those that are not settled.
    pub outcome_limit: u64,
    pub question_limit: u64,
    /// The outcome of each token that has one (+0xd8).
    pub owners: BTreeMap<u64, u64>,
    /// Tokens for the next outcomes (+0x290), of which those before +0x258
    /// are passed over.
    pub free_tokens: BTreeSet<u64>,
    pub first_free_token: u64,
}

impl Registry {
    fn has_room(&self, state: &State, outcomes: u64, question: bool) -> Result<(), DispatchError> {
        if self.next_outcome.saturating_add(outcomes) > ID_LIMIT {
            return Err(OutcomeMessage("outcome limit exceeded"));
        }
        if self
            .outcome_limit
            .saturating_sub(state.outcomes.len() as u64)
            < outcomes
        {
            return Err(OutcomeMessage("active outcome limit exceeded"));
        }
        // Also for an outcome without a question, with one id more.
        if self.next_question.saturating_add(question.into()) > ID_LIMIT {
            return Err(OutcomeMessage("question limit exceeded"));
        }
        if question && self.question_limit <= state.questions.len() as u64 {
            return Err(OutcomeMessage("active question limit exceeded"));
        }
        // Each side is a token with a pair.
        if self.tokens.max(self.pair_quotes.len() as u64) + 2 * outcomes > SPOT_LIMIT {
            return Err(OutcomeMessage("limit exceeded"));
        }
        Ok(())
    }

    /// 0x3c0a180.
    fn has_room_today(&self, outcomes: u64) -> Result<(), DispatchError> {
        if self.daily_limit.saturating_sub(self.outcomes_today) < outcomes {
            return Err(OutcomeMessage("too many outcomes deployed today"));
        }
        Ok(())
    }

    fn has_token(&self, token: u64) -> Result<(), DispatchError> {
        if token >= self.tokens {
            return Err(Rejected(0xfa));
        }
        Ok(())
    }

    /// 0x46dfab0: the quote of a token with one pair.
    fn quote(&self, state: &State, token: usize) -> Option<u64> {
        match state.token_spot_pairs.get(&token)?[..] {
            [pair] => Some(self.pair_quotes[pair]),
            _ => None,
        }
    }
}

type Texts = (VoteText, VoteText);

/// 0x3675dd0.
fn check_texts((name, description): &Texts) -> Result<(), DispatchError> {
    bounded(name, NAME_LIMIT)?;
    bounded(description, DESCRIPTION_LIMIT)?;
    Ok(())
}

fn same((name, description): &Texts, outcome: &Outcome) -> bool {
    *name == outcome.name && *description == outcome.description
}

impl State {
    /// For a vote that [`Self::apply_vote`] answers with
    /// [`VoteStep::Register`](super::VoteStep::Register). Other votes pass.
    pub fn check_registration(
        &self,
        registry: &Registry,
        vote: &OutcomeKey,
    ) -> Result<(), DispatchError> {
        match vote {
            OutcomeKey::RegisterTokensAndStandaloneOutcome(args) => {
                registry.has_token(args.quote_token)?;
                registry.has_room(self, 1, false)?;
                registry.has_room_today(1)?;
                check_texts(&args.name_and_description)?;
                // 0x3c0a790 passes over the outcomes of questions.
                let mut alone = self
                    .outcomes
                    .iter()
                    .filter(|(id, _)| !self.associations.contains_key(id));
                if alone.any(|(_, outcome)| same(&args.name_and_description, outcome)) {
                    return Err(OutcomeMessage("duplicate standalone outcome"));
                }
                Ok(())
            }
            OutcomeKey::RegisterAndAssociateNamedOutcome { question, args } => {
                self.check_named(registry, *question, args)
            }
            OutcomeKey::RegisterTokensAndQuestion {
                quote_token,
                question_name_and_description: texts,
                fallback_name_and_description: fallback,
                named_outcomes: named,
            } => {
                let outcomes = named.len() as u64 + 1;
                registry.has_token(*quote_token)?;
                registry.has_room(self, outcomes, true)?;
                if named.len() > ROW_LIMIT {
                    return Err(Rejected(0x158));
                }
                registry.has_room_today(outcomes)?;
                check_texts(texts)?;
                // 0x3c098e0.
                if self
                    .questions
                    .values()
                    .any(|old| texts.0 == old.name && texts.1 == old.description)
                {
                    return Err(OutcomeMessage("duplicate question"));
                }
                check_texts(fallback)?;
                named.iter().try_for_each(check_texts)?;
                let mut seen = BTreeSet::new();
                if !named
                    .iter()
                    .chain([fallback])
                    .all(|texts| seen.insert(texts))
                {
                    return Err(DUPLICATE);
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn check_named(
        &self,
        registry: &Registry,
        question: u64,
        args: &OutcomeArgsKey,
    ) -> Result<(), DispatchError> {
        let question = self
            .questions
            .get(&question)
            .ok_or(UnknownQuestion(question))?;
        registry.has_token(args.quote_token)?;
        registry.has_room(self, 1, false)?;
        // 0x3c0a5b0.
        if question.remaining.len() >= ROW_LIMIT {
            return Err(OutcomeMessage("too many outcomes for question"));
        }
        let fallback = self
            .outcomes
            .get(&question.fallback)
            .ok_or(OutcomeStatus(8))?;
        match fallback.tokens.map(|token| registry.quote(self, token)) {
            [Some(a), Some(b)] if a == b => {
                if a != args.quote_token {
                    return Err(OutcomeMessage("outcome not compatible with question"));
                }
            }
            _ => return Err(OutcomeStatus(8)),
        }
        match fallback.owner {
            Owner::Canonical => {}
            Owner::Unset => return Err(OutcomeStatus(8)),
            Owner::Deployed(_) => return Err(OutcomeMessage("incorrect question deployer")),
        }
        registry.has_room_today(1)?;
        check_texts(&args.name_and_description)?;
        // 0x3c0a360 stops at the first one, of either kind.
        for id in std::iter::once(&question.fallback).chain(&question.remaining) {
            if same(
                &args.name_and_description,
                self.outcomes.get(id).ok_or(OutcomeStatus(8))?,
            ) {
                return Err(DUPLICATE);
            }
        }
        Ok(())
    }
}
