//! New outcomes with their tokens and pairs, for the ledgers of a block.
//! `research/work-items/RE-010-node115-outcome-registration-ledger` has what
//! #115 leaves in them.
//!
//! Not kept here: the ledger event of each genesis balance, the tokens that a
//! user was ever credited with (exchange `+0x610`), the zero at `+0x0` of a
//! token row, and the events of the outcomes.

use std::collections::{BTreeMap, BTreeSet};

use action_dispatch::l1_vote::OutcomeKey;
use action_dispatch::outcome::{Alert, Decimal, Exchange, NewToken, OutcomeEvent, Registry, State};
use action_dispatch::selection::DispatchError::{self, Rejected};
use action_wire::Address;
use action_wire::user::nested::SpotDeploy;
use clearinghouse::spot_clearinghouse::{SpotClearinghouse, SpotTokenSpec};
use exchange::clock::ExchangeTime;
use l1_shared::decimal_scaler::Decimal96;
use node115_assets::{Px, SpotAsset, SpotMeta, SpotPairMeta, SpotTokenMeta, Token};
use node115_orderbook::Books;
use node115_staking::delegation::DelegationState;

use crate::l1_validators::L1Validators;
use crate::perp_ledger::PerpLedger;
use crate::quote_tokens::QuoteTokenState;
use crate::spot_deploy::{DeployGate, DeployRefusal, Genesis};
use crate::spot_deployment::{SpotMarketInputs, book, deploy_tag, registration_time};
use crate::spot_orders::FIRST_SPOT_ASSET;
use crate::spot_pairs::{Registrant, SpotPair};
use crate::spot_send::{self, TokenIds};
use crate::spot_token_deployment::{SpotTokenInputs, register_outcome_token};
use crate::user_vaults::Vaults;

/// A decided vote stands for no user.
const NOBODY: Registrant = Registrant { sender: [0; 20], validator: false };

/// The words of the exchange that only a registration reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// `+0x238` and `+0x240`.
    pub next_outcome: u64,
    pub next_question: u64,
    /// `+0x250` and `+0x260`.
    pub outcomes_today: u64,
    pub daily_limit: u64,
    /// `+0x280` and `+0x288`.
    pub outcome_limit: u64,
    pub question_limit: u64,
    /// `+0x258`.
    pub first_free_token: u64,
}

/// What a registration reads and changes besides the outcomes.
pub(crate) struct Spot<'a> {
    pub spot: &'a mut SpotClearinghouse,
    pub market: &'a mut SpotMarketInputs,
    pub tokens: &'a mut SpotTokenInputs,
    pub ids: &'a mut TokenIds,
    pub books: &'a mut Books<u32>,
    pub quotes: &'a QuoteTokenState,
    pub validators: &'a L1Validators,
    pub perps: &'a PerpLedger,
    pub vaults: &'a Vaults,
    pub native: Option<usize>,
    /// The pairs with a row at `+0x3fc8`.
    pub open_pairs: &'a mut BTreeSet<u64>,
    /// Exchange `+0xb9a`.
    pub chain: u8,
    pub now: ExchangeTime,
}

struct Ledger<'a, 'b> {
    parts: &'a mut Spot<'b>,
    /// Why hl-node cannot follow #115.
    unknown: Option<String>,
}

/// [`State::register`] on the ledgers. `Err` refuses the block.
pub(super) fn register(
    state: &mut State,
    counters: &mut Counters,
    parts: &mut Spot<'_>,
    vote: &OutcomeKey,
) -> Result<Result<(), DispatchError>, String> {
    parts.market.check_rows(parts.spot)?;
    let SpotMarketInputs { outcome_links, outcome_fixed, pairs, .. } = &*parts.market;
    let mut registry = Registry {
        tokens: parts.spot.tokens.len() as u64,
        pair_quotes: pairs.pairs.iter().map(|pair| pair.quote as u64).collect(),
        next_outcome: counters.next_outcome,
        next_question: counters.next_question,
        outcomes_today: counters.outcomes_today,
        daily_limit: counters.daily_limit,
        outcome_limit: counters.outcome_limit,
        question_limit: counters.question_limit,
        owners: outcome_links.iter().map(|(&token, &outcome)| (token as u64, outcome as u64)).collect(),
        free_tokens: outcome_fixed.iter().map(|&token| token as u64).collect(),
        first_free_token: counters.first_free_token,
    };
    state.token_spot_pairs = pairs.tokens.iter().map(|row| row.listed.clone()).enumerate().collect();
    let mut ledger = Ledger { parts, unknown: None };
    let reply = state.register(&mut registry, &mut ledger, vote);
    if let Some(reason) = ledger.unknown {
        return Err(reason);
    }
    state.token_spot_pairs.clear();
    parts.market.outcome_links = registry.owners.into_iter().map(|(token, outcome)| (token as usize, outcome as usize)).collect();
    parts.market.outcome_fixed = registry.free_tokens.into_iter().map(|token| token as usize).collect();
    counters.next_outcome = registry.next_outcome;
    counters.next_question = registry.next_question;
    counters.outcomes_today = registry.outcomes_today;
    Ok(reply)
}

impl Ledger<'_, '_> {
    fn reply<T>(&mut self, result: Result<Result<T, u16>, String>) -> Result<(), DispatchError> {
        match result {
            Ok(result) => result.map(drop).map_err(Rejected),
            Err(reason) => {
                self.unknown.get_or_insert(reason);
                Err(Rejected(0))
            }
        }
    }

    fn deploy<T>(&mut self, result: Result<Result<T, DeployRefusal>, String>) -> Result<(), DispatchError> {
        self.reply(result.map(|result| result.map_err(deploy_tag)))
    }

    /// `0x3bf61d0` for a token of the outcome that is made: in USDC, through the first pair of
    /// its quote token if it has to be. It has no price for a token of a fallback.
    fn price(&self, token: usize) -> Result<Option<u64>, String> {
        let pairs = &self.parts.market.pairs;
        let dollars = |token: usize| pairs.tokens[token].listed.iter().copied().find(|&pair| pairs.pairs[pair].quote == 0);
        let last = |pair: usize| {
            let live = book(self.parts.books, pair)?.and_then(|live| live.last_trade_px());
            Ok::<_, String>(live.map_or(pairs.books[pair].px, |px| px.0))
        };
        if let Some(pair) = dollars(token) {
            return last(pair).map(Some);
        }
        let Some(&first) = pairs.tokens[token].listed.first() else { return Ok(None) };
        let Some(quoted) = dollars(pairs.pairs[first].quote) else { return Ok(None) };
        let row = |t: &SpotTokenSpec| SpotTokenMeta { sz_decimals: t.sz_decimals, wei_decimals: t.wei_decimals };
        let pair = |p: &SpotPair| SpotPairMeta { base: Token(p.base as u64), quote: Token(p.quote as u64) };
        let meta = SpotMeta::new(pairs.pairs.iter().map(pair).collect(), self.parts.spot.tokens.iter().map(row).collect());
        let price = meta.scaled_product(SpotAsset(first as u64), last(quoted)?, last(first)?);
        price.map(Some).map_err(|error| format!("{error:?}"))
    }
}

impl Exchange for Ledger<'_, '_> {
    fn is_quote_token(&self, token: u64) -> bool {
        let token = token as usize;
        self.parts.quotes.status.get(&token) == Some(&0) && !self.parts.market.frozen.contains_key(&token)
    }

    fn register_token(&mut self, token: NewToken) -> Result<(), DispatchError> {
        let Spot { spot, market, tokens, ids, validators, perps, now, .. } = &mut *self.parts;
        let result = register_outcome_token(token, *now, (spot, market, tokens, ids), validators, perps);
        self.reply(result)
    }

    fn user_genesis(&mut self, token: u64, user: Address, amount: u64) -> Result<(), DispatchError> {
        let amount = amount.to_string();
        let action = SpotDeploy::UserGenesis {
            token,
            user_and_wei: vec![(user, &amount)],
            existing_token_and_wei: vec![],
            blacklist_users: None,
        };
        let Spot { spot, market, native, chain, .. } = &mut *self.parts;
        // Only the genesis of holders of other tokens reads them.
        let delegations = &DelegationState::default();
        let state = Genesis { spot, native: *native, delegations, chain: *chain };
        // The user is the system address of the token, and nobody owns it.
        let result = DeployGate::default().user_genesis(&market.pairs, state, |_| false, NOBODY, &action);
        self.deploy(result)
    }

    fn genesis(&mut self, token: u64, max_supply: u64) -> Result<(), DispatchError> {
        let action = SpotDeploy::Genesis { token, max_supply: &max_supply.to_string(), no_hyperliquidity: true };
        let Spot { spot, market, native, chain, .. } = &mut *self.parts;
        let delegations = &DelegationState::default();
        let state = Genesis { spot, native: *native, delegations, chain: *chain };
        let result = DeployGate::default().genesis(&mut market.pairs, state, &mut BTreeMap::new(), NOBODY, &action);
        self.deploy(result)
    }

    fn register_pair(&mut self, token: u64, quote: u64, price: Decimal) -> Result<(), DispatchError> {
        let price = Decimal96 {
            negative: price.is_sign_negative(),
            scale: price.scale() as _,
            mantissa: price.mantissa().unsigned_abs(),
        };
        let Spot { spot, market, quotes, now, .. } = &mut *self.parts;
        let result = registration_time(*now)
            .and_then(|now| market.pairs.register(spot, quotes, NOBODY, (token as usize, quote as usize), price, now));
        self.deploy(result.map(|result| result.map_err(DeployRefusal::Pair)))
    }

    /// `0x38bc000` places no order here, and the cost is zero.
    fn register_liquidity(&mut self, pair: usize, _start: &str, _size: &str) -> Result<(), DispatchError> {
        self.parts.open_pairs.insert(pair as u64);
        Ok(())
    }

    fn set_price(&mut self, pair: usize, price: u64) {
        self.parts.market.pairs.books[pair].px = price;
        // A live book keeps its own.
        if let Some(live) = self.parts.books.get_mut(&(FIRST_SPOT_ASSET + pair as u32)) {
            live.set_last_trade_px(Px(price));
        }
    }

    fn spot_balance(&self, user: Address, token: u64) -> (u64, u64) {
        let balance = self.parts.spot.user_balance(&user, token as usize);
        (balance.total, balance.hold)
    }

    fn max_supply(&self, token: u64) -> Option<u64> {
        self.parts.spot.token_to_max_supply.get(&(token as usize)).copied()
    }

    fn holders(&self, token: u64) -> Vec<(Address, u64)> {
        let system = action_dispatch::outcome::token_address(token);
        let users = self.parts.spot.user_states.iter().filter(|(user, _)| **user != system);
        users.filter_map(|(user, rows)| Some((*user, rows.get(&(token as usize))?.total))).filter(|&(_, total)| total != 0).collect()
    }

    fn send(&mut self, from: Address, to: Address, token: u64, amount: u64) -> Result<(), DispatchError> {
        let token = token as usize;
        let price = self.price(token);
        let Spot { spot, market, vaults, native, .. } = &mut *self.parts;
        let result = price.and_then(|price| spot_send::to_holder(spot, vaults, (*native, None, Some(market)), price, (from, to), token, amount));
        self.reply(result)
    }

    fn event(&mut self, _event: OutcomeEvent<'_>) {}

    fn alert(&mut self, _alert: Alert) {}
}

#[cfg(test)]
mod tests {
    use super::super::Outcomes;
    use super::*;
    use crate::http_server::outcome_meta;
    use crate::spot_pairs::{PairBook, PairToken};
    use action_dispatch::l1_vote::{OutcomeArgsKey, VoteText};
    use clearinghouse::spot_clearinghouse::SpotBalance;
    use info_api::response::extended::outcome_meta_json;
    use serde_json::{Value, json};

    const CASES: &str = include_str!("../../../../research/work-items/RE-010-node115-outcome-registration-ledger/cases.jsonl");

    fn number(value: &Value) -> u64 {
        value.as_u64().unwrap()
    }

    fn list(value: &Value) -> &[Value] {
        value.as_array().unwrap()
    }

    fn text(value: &Value) -> VoteText {
        value.as_str().unwrap().as_bytes().to_vec()
    }

    fn pair(values: &[Value]) -> (VoteText, VoteText) {
        (text(&values[0]), text(&values[1]))
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn address(value: &Value) -> Address {
        let text = value.as_str().unwrap();
        std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
    }

    fn vote(kind: &str, v: &[Value]) -> OutcomeKey {
        let args = |quote: &Value, texts: &[Value]| OutcomeArgsKey {
            quote_token: number(quote),
            name_and_description: pair(texts),
            side_names: pair(&texts[2..]),
        };
        match kind {
            "standalone" => OutcomeKey::RegisterTokensAndStandaloneOutcome(args(&v[0], &v[1..])),
            "associate" => OutcomeKey::RegisterAndAssociateNamedOutcome { question: number(&v[0]), args: args(&v[1], &v[2..]) },
            "question_tokens" => OutcomeKey::RegisterTokensAndQuestion {
                quote_token: number(&v[0]),
                question_name_and_description: pair(&v[1..]),
                fallback_name_and_description: pair(&v[3..]),
                named_outcomes: list(&v[5]).iter().map(|row| pair(list(row))).collect(),
            },
            _ => panic!("{kind}"),
        }
    }

    /// What a line leaves out.
    fn defaults() -> Value {
        json!({
            "specs": [["USDC", 8, 8], ["PURR", 0, 5], ["AQ", 2, 8], ["HYPE", 2, 8]], "quotes": {"0": 0}, "pairs": [[1, 0]], "prices": [],
            "free": [], "free_from": 0, "next_outcome": 10, "next_question": 5, "today": 3, "daily_limit": 50, "limit": 100,
            "native": 3, "supplies": [], "chain": 3, "balances": [], "time": [16_591_401, 4321, 98765], "duplicates": 0,
        })
    }

    struct Node {
        spot: SpotClearinghouse,
        market: SpotMarketInputs,
        tokens: SpotTokenInputs,
        ids: TokenIds,
        books: Books<u32>,
        quotes: QuoteTokenState,
        validators: L1Validators,
        perps: PerpLedger,
        vaults: Vaults,
        open_pairs: BTreeSet<u64>,
        native: Option<usize>,
        chain: u8,
        now: ExchangeTime,
    }

    fn give(spot: &mut SpotClearinghouse, row: &[Value]) {
        let entry_ntl = row.get(4).map_or(0, number);
        let balance = SpotBalance { total: number(&row[2]), hold: number(&row[3]), entry_ntl };
        spot.user_states.entry(address(&row[0])).or_default().insert(number(&row[1]) as usize, balance);
    }

    impl Node {
        fn new(case: &Value) -> Self {
            let words: Vec<_> = list(&case["time"]).iter().map(|word| number(word) as u32).collect();
            let mut spot = SpotClearinghouse::default();
            let mut market = SpotMarketInputs::default();
            for row in list(&case["specs"]) {
                let name = row[0].as_str().unwrap().to_owned();
                spot.tokens.push(SpotTokenSpec { name, sz_decimals: number(&row[1]) as u8, wei_decimals: number(&row[2]) as u8 });
                market.pairs.tokens.push(PairToken::default());
            }
            for (index, row) in list(&case["pairs"]).iter().enumerate() {
                let [base, quote] = [0, 1].map(|i| number(&row[i]) as usize);
                let registered = action_dispatch::set_referrer::Moment::new(1, 0, 0).unwrap();
                market.pairs.pairs.push(SpotPair { base, quote, registered });
                market.pairs.books.push(PairBook { spot: index, px: list(&case["prices"]).get(index).map_or(7, number) });
                market.pairs.tokens[base].listed.push(index);
            }
            market.outcome_fixed = list(&case["free"]).iter().map(|token| number(token) as usize).collect();
            for row in list(&case["balances"]) {
                give(&mut spot, list(row));
            }
            for row in list(&case["supplies"]) {
                spot.token_to_max_supply.insert(number(&row[0]) as usize, number(&row[1]));
            }
            let mut quotes = QuoteTokenState::default();
            for (token, status) in case["quotes"].as_object().unwrap() {
                quotes.status.insert(token.parse().unwrap(), number(status) as u8);
            }
            Self {
                native: spot.tokens.iter().position(|token| token.name == "HYPE"),
                spot,
                market,
                tokens: SpotTokenInputs { allow_duplicate_names: case["duplicates"] == 1, ..Default::default() },
                ids: TokenIds::new(),
                books: Books::new(),
                quotes,
                validators: L1Validators::sample(),
                perps: PerpLedger::default(),
                vaults: Vaults::default(),
                open_pairs: BTreeSet::new(),
                chain: number(&case["chain"]) as u8,
                now: ExchangeTime::from_words(words.try_into().unwrap()).unwrap(),
            }
        }

        fn parts(&mut self) -> Spot<'_> {
            Spot {
                spot: &mut self.spot,
                market: &mut self.market,
                tokens: &mut self.tokens,
                ids: &mut self.ids,
                books: &mut self.books,
                quotes: &self.quotes,
                validators: &self.validators,
                perps: &self.perps,
                vaults: &self.vaults,
                native: self.native,
                open_pairs: &mut self.open_pairs,
                chain: self.chain,
                now: self.now,
            }
        }

        /// What the packet reads, in its form, but for the parts that the module does not keep.
        fn ledger(&self, old: usize) -> Value {
            let pairs = &self.market.pairs;
            let token = |(i, row): (usize, &SpotTokenSpec)| {
                let listed = &pairs.tokens[i].listed;
                if i < old {
                    return json!([listed]);
                }
                assert_eq!(pairs.tokens[i].deployer, None);
                let (id, _) = self.ids.iter().find(|(_, index)| **index == i).unwrap();
                let new = &self.tokens.registrations[&i];
                let share = pairs.tokens[i].deployer_trading_fee_share;
                json!([row.name, row.sz_decimals, row.wei_decimals, listed, hex(id), new.gas_wei, new.gas_token, share, new.time.words()])
            };
            let time = registration_time(self.now).unwrap();
            let pair = |(i, row): (usize, &SpotPair)| {
                let words = if row.registered == time { self.now.words() } else { [0; 3] };
                json!([row.base, row.quote, words, pairs.books[i].px])
            };
            let balance = |(user, rows): (&Address, &BTreeMap<usize, SpotBalance>)| {
                let row = |(token, b): (&usize, &SpotBalance)| json!([hex(user), token, b.total, b.hold, b.entry_ntl]);
                rows.iter().map(row).collect::<Vec<_>>()
            };
            let staged = self.spot.token_to_genesis.iter().map(|(token, genesis)| {
                assert!(genesis.existing_token_balances.is_empty() && genesis.blacklist_users.is_empty());
                json!([token, genesis.user_balances.iter().map(|(user, wei)| json!([hex(user), wei])).collect::<Vec<_>>()])
            });
            json!({
                "tokens": self.spot.tokens.iter().enumerate().map(token).collect::<Vec<_>>(),
                "pairs": pairs.pairs.iter().enumerate().map(pair).collect::<Vec<_>>(),
                "users": self.spot.user_states.iter().flat_map(balance).collect::<Vec<_>>(),
                "staged": staged.collect::<Vec<_>>(),
                "supplies": self.spot.token_to_max_supply,
            })
        }
    }

    /// The same parts of a line.
    fn expected(ledger: &Value, old: usize) -> Value {
        let tokens = list(&ledger["tokens"]).iter().enumerate().map(|(i, row)| {
            let mut row = list(row).to_vec();
            // The word at +0x0 is set, to zero, with the first pair.
            row.remove(if i < old { 1 } else { 4 });
            json!(row)
        });
        let mut users = list(&ledger["users"]).to_vec();
        users.sort_by_key(|row| (row[0].as_str().unwrap().to_owned(), number(&row[1])));
        let supplies: BTreeMap<_, _> = list(&ledger["supplies"]).iter().map(|row| (number(&row[0]), number(&row[1]))).collect();
        json!({
            "tokens": tokens.collect::<Vec<_>>(), "pairs": ledger["pairs"], "users": users, "staged": ledger["staged"], "supplies": supplies,
        })
    }

    #[test]
    fn a_decided_vote_leaves_the_ledgers_of_the_interpreted_code() {
        let (mut cases, mut votes) = (0, 0);
        for line in CASES.lines() {
            let given: Value = serde_json::from_str(line).unwrap();
            let mut case = defaults();
            case.as_object_mut().unwrap().extend(given.as_object().unwrap().clone());
            let name = case["name"].as_str().unwrap();
            let mut node = Node::new(&case);
            let old = node.spot.tokens.len();
            let old_pairs = node.market.pairs.pairs.len() as u64;
            let mut outcomes = Outcomes::new(false, [].into(), [].into(), vec![]).with_counters(Counters {
                next_outcome: number(&case["next_outcome"]),
                next_question: number(&case["next_question"]),
                outcomes_today: number(&case["today"]),
                daily_limit: number(&case["daily_limit"]),
                outcome_limit: number(&case["limit"]),
                question_limit: 100,
                first_free_token: number(&case["free_from"]),
            });
            let mut steps = list(&case["steps"]).iter();
            for step in list(&case["votes"]) {
                let (kind, values) = step.as_object().unwrap().iter().next().unwrap();
                if kind == "give" {
                    give(&mut node.spot, list(values));
                    continue;
                }
                let reply = match &steps.next().unwrap()["reply"] {
                    Value::String(text) if text == "ok" => Ok(()),
                    Value::String(_) => Err(0x191),
                    row => Err(number(&row[0]) as u16),
                };
                let result = outcomes.apply(&vote(kind, list(values)), Ok(node.parts())).unwrap();
                assert_eq!(result, reply, "{name}");
                // Each state has one form, and it is read back.
                let bytes = Outcomes::encode(Some(&outcomes));
                outcomes = Outcomes::decode(&mut &bytes[..]).unwrap().unwrap();
                votes += 1;
            }
            assert_eq!(node.ledger(old), expected(&case["ledger"], old), "{name}");
            // Each new pair has a row at +0x3fc8.
            assert_eq!(node.open_pairs, (old_pairs..node.market.pairs.pairs.len() as u64).collect(), "{name}");
            let after = &case["after"];
            let ids = |rows: &BTreeMap<usize, usize>| json!(rows.iter().collect::<Vec<_>>());
            assert_eq!(ids(&node.market.outcome_links), after["owned"], "{name}");
            assert_eq!(json!(node.market.outcome_fixed), after["free"], "{name}");
            let counters = outcomes.counters().unwrap();
            assert_eq!(json!([counters.next_outcome, counters.next_question, counters.outcomes_today]), after["counters"], "{name}");
            assert_eq!(outcomes.rows(), json!([after["paused"], after["outcomes"], after["questions"], after["associations"]]), "{name}");
            cases += 1;
        }
        assert_eq!((cases, votes), (100, 182));
    }

    /// `outcomeMeta` after each vote of these cases, in the packet with outcomes that start at 0
    /// (RE-012-i11361-outcome-meta-live).
    #[test]
    fn the_reply_after_each_vote_is_that_of_the_interpreted_code() {
        const REPLIES: &str = include_str!("../../../../research/work-items/RE-012-i11361-outcome-meta-live/votes.jsonl");
        let mut lines = REPLIES.lines().map(|line| serde_json::from_str::<Value>(line).unwrap());
        let bodies = lines.next().unwrap();
        let mut votes = 0;
        for (line, want) in CASES.lines().zip(lines.by_ref()) {
            let given: Value = serde_json::from_str(line).unwrap();
            assert_eq!(given["name"], want["case"]);
            let mut case = defaults();
            case.as_object_mut().unwrap().extend(given.as_object().unwrap().clone());
            let mut node = Node::new(&case);
            let mut outcomes = Outcomes::new(false, [].into(), [].into(), vec![]).with_counters(Counters {
                next_outcome: 0,
                next_question: number(&case["next_question"]),
                outcomes_today: number(&case["today"]),
                daily_limit: number(&case["daily_limit"]),
                outcome_limit: number(&case["limit"]),
                question_limit: 100,
                first_free_token: number(&case["free_from"]),
            });
            let mut replies = list(&want["replies"]).iter();
            for step in list(&case["votes"]) {
                let (kind, values) = step.as_object().unwrap().iter().next().unwrap();
                if kind == "give" {
                    give(&mut node.spot, list(values));
                    continue;
                }
                let _ = outcomes.apply(&vote(kind, list(values)), Ok(node.parts())).unwrap();
                let meta = outcome_meta(Some(&outcomes), Some(&node.market), &node.spot.tokens, None).unwrap();
                let body = &bodies["bodies"][number(replies.next().unwrap()) as usize];
                assert_eq!(outcome_meta_json(&meta), body.as_str().unwrap(), "{} {votes}", given["name"]);
                votes += 1;
            }
            assert_eq!(replies.next(), None);
        }
        assert_eq!((votes, lines.next()), (182, None));
    }
}
