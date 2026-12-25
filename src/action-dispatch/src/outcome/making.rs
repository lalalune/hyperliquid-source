//! How a decided vote makes its outcomes: 0x2c60f60 for one outcome, 0x2c5fa80
//! for a question with its outcomes and 0x2c607e0 for one more outcome of a
//! question. The three make each outcome with 0x2c5d4b0 (timed copy
//! 0x55d8810, recording copy 0x55d7010). The interpreted runs are in
//! `research/work-items/RE-010-node115-outcome-registration`.
use super::{Outcome, Question, Registry, State};
use crate::l1_vote::{OutcomeKey, VoteText};
use crate::selection::{
    DispatchError,
    DispatchError::{OutcomeMessage, OutcomeStatus, Rejected},
};
use action_wire::Address;
use rust_decimal::Decimal;

/// The price that each side has at the start, as the raw value of its book.
const HALF: u64 = 50_000_000;
const SIDES: [&[u8]; 2] = [b"Yes", b"No"];
/// After it, the earlier effects stay and nothing more is accepted.
const FAILED: DispatchError = Rejected(0x155);

/// 0x3c0bdb0 and 0x3bf2880: the address that holds what a token has not issued.
pub fn token_address(token: u64) -> Address {
    let mut address = [0; 20];
    address[0] = 0x32;
    address[12..].copy_from_slice(&token.to_be_bytes());
    address
}

/// The arguments of 0x2c54de0 that are the same for each token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewToken {
    /// `o` and the index of the token.
    pub name: String,
    pub size_decimals: u8,
    pub wei_decimals: u8,
    pub max_gas: u64,
}

/// An event row of 0x241a3c0, tag 7. A question has one when it is made and
/// one for each outcome that it takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutcomeEvent<'a> {
    Outcome(u64, &'a Outcome),
    Question(u64, &'a Question),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alert {
    /// `exchange/impl_outcome.rs:355`: the outcomes are stopped.
    Stopped,
    /// `qtys/mod.rs:835`: the amounts of the holders do not add up to a word.
    HolderSum,
}

/// The parts of the exchange that the arm calls. An error is the reply of the
/// callee.
pub trait Exchange {
    /// The token has the status 0 of a quote token (clearinghouse +0x378) and
    /// a zero byte at +0x10 of its row.
    fn is_quote_token(&self, token: u64) -> bool;
    /// 0x2c54de0, for the zero address. The index is that of the next token.
    fn register_token(&mut self, token: NewToken) -> Result<(), DispatchError>;
    /// 0x2c55a20 with one user.
    fn user_genesis(&mut self, token: u64, user: Address, amount: u64)
        -> Result<(), DispatchError>;
    /// 0x2c52480.
    fn genesis(&mut self, token: u64, max_supply: u64) -> Result<(), DispatchError>;
    /// 0x2c53850, for the zero address. The index is that of the next pair.
    fn register_pair(
        &mut self,
        token: u64,
        quote: u64,
        price: Decimal,
    ) -> Result<(), DispatchError>;
    /// 0x2c57090 with zero for its two last numbers.
    fn register_liquidity(
        &mut self,
        pair: usize,
        start: &str,
        size: &str,
    ) -> Result<(), DispatchError>;
    /// The word at +0x108 of a book.
    fn set_price(&mut self, pair: usize, price: u64);
    /// The total and the hold.
    fn spot_balance(&self, user: Address, token: u64) -> (u64, u64);
    /// Clearinghouse +0x590.
    fn max_supply(&self, token: u64) -> Option<u64>;
    /// 0x3c6ddd0: each user but [`token_address`] with a total that is not zero.
    fn holders(&self, token: u64) -> Vec<(Address, u64)>;
    /// 0x2bfd360.
    fn send(
        &mut self,
        from: Address,
        to: Address,
        token: u64,
        amount: u64,
    ) -> Result<(), DispatchError>;
    fn event(&mut self, event: OutcomeEvent<'_>);
    /// 0x4524e40.
    fn alert(&mut self, alert: Alert);
}

/// 0x3bf2880 for both sides: a new outcome has issued nothing.
fn is_unissued(exchange: &impl Exchange, tokens: [usize; 2]) -> Result<(), DispatchError> {
    for token in tokens {
        let token = token as u64;
        let held = exchange.spot_balance(token_address(token), token).0;
        let issued = exchange
            .max_supply(token)
            .and_then(|supply| supply.checked_sub(held))
            .ok_or(OutcomeStatus(8))?;
        if issued != 0 {
            return Err(OutcomeStatus(9));
        }
    }
    Ok(())
}

impl State {
    /// For a vote that [`Self::apply_vote`] answers with
    /// [`VoteStep::Register`](super::VoteStep::Register). An error is the reply,
    /// but what was made before it stays.
    pub fn register(
        &mut self,
        registry: &mut Registry,
        exchange: &mut impl Exchange,
        vote: &OutcomeKey,
    ) -> Result<(), DispatchError> {
        self.check_registration(registry, vote)?;
        match vote {
            OutcomeKey::RegisterTokensAndStandaloneOutcome(args) => {
                let (yes, no) = &args.side_names;
                let texts = &args.name_and_description;
                self.make(registry, exchange, args.quote_token, texts, [yes, no], 0)?;
            }
            OutcomeKey::RegisterAndAssociateNamedOutcome { question, args } => {
                let fallback = &self.outcomes[&self.questions[question].fallback];
                let fee_scale = fallback.fee_scale;
                let (yes, no) = &args.side_names;
                let texts = &args.name_and_description;
                let quote = args.quote_token;
                let outcome = self.make(registry, exchange, quote, texts, [yes, no], fee_scale)?;
                self.associate(exchange, *question, outcome)?;
            }
            OutcomeKey::RegisterTokensAndQuestion {
                quote_token,
                question_name_and_description: (name, description),
                fallback_name_and_description,
                named_outcomes,
            } => {
                let mut make = |state: &mut Self, texts| {
                    state.make(registry, exchange, *quote_token, texts, SIDES, 0)
                };
                let fallback = make(self, fallback_name_and_description)?;
                let named = named_outcomes
                    .iter()
                    .map(|texts| make(self, texts))
                    .collect::<Result<Vec<_>, _>>()?;
                let question = Question {
                    name: name.clone(),
                    description: description.clone(),
                    fallback,
                    remaining: Default::default(),
                };
                let id = self.insert_question(registry, exchange, question)?;
                for outcome in named {
                    self.associate(exchange, id, outcome)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// 0x2c5d4b0, without the tests of 0x3c07de0 that the checks before it or
    /// the choice of the tokens leave without effect.
    fn make(
        &mut self,
        registry: &mut Registry,
        exchange: &mut impl Exchange,
        quote: u64,
        (name, description): &(VoteText, VoteText),
        sides: [&[u8]; 2],
        fee_scale: u64,
    ) -> Result<u64, DispatchError> {
        if !exchange.is_quote_token(quote) {
            return Err(Rejected(0x101));
        }
        for side in sides {
            super::vote::bounded(side, super::vote::NAME_LIMIT)?;
        }
        let tokens = match self.free_tokens(registry, quote) {
            Some(tokens) => tokens,
            None => {
                // The second one is made also after an error for the first.
                let tokens = [(); 2].map(|_| self.make_token(registry, exchange));
                let [first, second] = tokens;
                [first?, second?]
            }
        };
        for token in tokens {
            if registry.owners.contains_key(&token) {
                return Err(OutcomeMessage("outcome token already deployed"));
            }
            if exchange.spot_balance(token_address(token), token) != (u64::MAX, 0) {
                return Err(OutcomeMessage("token is not valid"));
            }
        }
        let id = registry.next_outcome;
        if self.outcomes.contains_key(&id) {
            return Err(OutcomeMessage("outcome unexpected"));
        }
        // 0x3c077a0.
        for token in tokens {
            registry.owners.insert(token, id);
            registry.free_tokens.remove(&token);
        }
        let outcome = Outcome {
            name: name.clone(),
            description: description.clone(),
            sides: sides.map(<[u8]>::to_vec),
            tokens: tokens.map(|token| token as usize),
            fee_scale,
            ..Default::default()
        };
        self.outcomes.insert(id, outcome.clone());
        registry.next_outcome += 1;
        registry.outcomes_today = registry.outcomes_today.saturating_add(1);
        for token in tokens {
            if self.open_side(registry, exchange, token, quote).is_err() {
                return Err(self.stop(exchange));
            }
        }
        exchange.event(OutcomeEvent::Outcome(id, &outcome));
        Ok(id)
    }

    /// 0x3c4af90: the first two that have no pair, or one with this quote.
    fn free_tokens(&self, registry: &Registry, quote: u64) -> Option<[u64; 2]> {
        let mut free = registry
            .free_tokens
            .range(registry.first_free_token..)
            .copied()
            .filter(
                |token| match self.token_spot_pairs.get(&(*token as usize)) {
                    Some(pairs) => match pairs[..] {
                        [] => true,
                        [pair] => registry.pair_quotes[pair] == quote,
                        _ => false,
                    },
                    None => true,
                },
            );
        Some([free.next()?, free.next()?])
    }

    /// 0x2c5cce0.
    fn make_token(
        &mut self,
        registry: &mut Registry,
        exchange: &mut impl Exchange,
    ) -> Result<u64, DispatchError> {
        let token = registry.tokens;
        exchange.register_token(NewToken {
            name: format!("o{token}"),
            size_decimals: 0,
            wei_decimals: 5,
            max_gas: 100_000,
        })?;
        registry.tokens += 1;
        registry.free_tokens.insert(token);
        exchange.user_genesis(token, token_address(token), u64::MAX)?;
        exchange.genesis(token, u64::MAX)?;
        Ok(token)
    }

    /// The pair of one side and its price.
    fn open_side(
        &mut self,
        registry: &mut Registry,
        exchange: &mut impl Exchange,
        token: u64,
        quote: u64,
    ) -> Result<(), DispatchError> {
        let pairs = self.token_spot_pairs.entry(token as usize).or_default();
        if pairs.is_empty() {
            exchange.register_pair(token, quote, Decimal::new(5, 1))?;
            let pair = registry.pair_quotes.len();
            registry.pair_quotes.push(quote);
            pairs.push(pair);
            exchange.register_liquidity(pair, "1.0", "1.0")?;
        }
        exchange.set_price(pairs[0], HALF);
        Ok(())
    }

    /// 0x3c08a60 and 0x2c5d0f0. The room for the question was checked before
    /// its outcomes were made.
    fn insert_question(
        &mut self,
        registry: &mut Registry,
        exchange: &mut impl Exchange,
        question: Question,
    ) -> Result<u64, DispatchError> {
        let id = registry.next_question;
        if self.questions.contains_key(&id) {
            return Err(OutcomeMessage("invalid question"));
        }
        is_unissued(exchange, self.outcomes[&question.fallback].tokens)?;
        self.associations.insert(question.fallback, id);
        registry.next_question += 1;
        exchange.event(OutcomeEvent::Question(id, &question));
        self.questions.insert(id, question);
        Ok(id)
    }

    /// 0x2c21ec0. Whoever holds the first side of the fallback gets as much of
    /// the first side of the new outcome.
    fn associate(
        &mut self,
        exchange: &mut impl Exchange,
        question: u64,
        outcome: u64,
    ) -> Result<(), DispatchError> {
        let tokens = self.outcomes[&outcome].tokens;
        is_unissued(exchange, tokens)?;
        let row = self.questions.get_mut(&question).unwrap();
        let holders = exchange.holders(self.outcomes[&row.fallback].tokens[0] as u64);
        // 0x3bf47e4..0x3bf481d saturates and goes on: each addition that is
        // over 2^64 - 1 has its own report.
        let mut sum = 0u64;
        for (_, amount) in &holders {
            sum = sum.checked_add(*amount).unwrap_or_else(|| {
                exchange.alert(Alert::HolderSum);
                u64::MAX
            });
        }
        row.remaining.insert(outcome);
        self.associations.insert(outcome, question);
        let token = tokens[0] as u64;
        for (user, amount) in holders {
            let sent = exchange.send(token_address(token), user, token, amount);
            if sent.is_err() {
                return Err(self.stop(exchange));
            }
        }
        exchange.event(OutcomeEvent::Question(question, &self.questions[&question]));
        Ok(())
    }

    fn stop(&mut self, exchange: &mut impl Exchange) -> DispatchError {
        self.paused = true;
        exchange.alert(Alert::Stopped);
        FAILED
    }
}
