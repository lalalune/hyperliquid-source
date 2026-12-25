//! RE-010 #3924. How node #115 makes the tokens, pairs, outcomes and questions of a decided vote.
//!
//! `cases.jsonl`: 0x2913750 on one state and its votes per line, interpreted from entry to return. The callees of the
//! exchange are served, so each line has their arguments, and those that fail.
use action_dispatch::{
    l1_vote::{OutcomeArgsKey, OutcomeKey, VoteText},
    outcome::{
        token_address, Alert, Exchange, NewToken, Outcome, OutcomeEvent, Question, Registry, State,
        VoteStep,
    },
    selection::DispatchError,
};
use rust_decimal::Decimal;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-outcome-registration/cases.jsonl");
/// The reply of a callee that fails.
const FAILURE: DispatchError = DispatchError::Rejected(0xee);

fn text(value: &Value) -> VoteText {
    value.as_str().unwrap().as_bytes().to_vec()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

fn numbers(value: &Value) -> Vec<u64> {
    list(value).iter().map(number).collect()
}

fn pair(values: &[Value]) -> (VoteText, VoteText) {
    (text(&values[0]), text(&values[1]))
}

fn args(quote: &Value, texts: &[Value]) -> OutcomeArgsKey {
    OutcomeArgsKey {
        quote_token: number(quote),
        name_and_description: pair(texts),
        side_names: pair(&texts[2..]),
    }
}

fn vote(value: &Value) -> OutcomeKey {
    let (kind, v) = value.as_object().unwrap().iter().next().unwrap();
    let v = list(v);
    match kind.as_str() {
        "standalone" => OutcomeKey::RegisterTokensAndStandaloneOutcome(args(&v[0], &v[1..])),
        "associate" => OutcomeKey::RegisterAndAssociateNamedOutcome {
            question: number(&v[0]),
            args: args(&v[1], &v[2..]),
        },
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
        "quotes": {"0": 0, "1": 0}, "frozen": [], "free": [], "free_from": 0, "unowned": [],
        "next_outcome": 10, "next_question": 5, "today": 3, "tokens": 6, "holders": [], "fail": {},
        "limit": 100, "scale": 0,
        "outcomes": [[1, "a", "x", [2, 3]], [2, "b", "x", [4, 5]]],
        "questions": [[4, "q", "x", 1, [2]]], "associations": [[1, 4], [2, 4]],
        "owned": {"2": 1, "3": 1, "4": 2, "5": 2}, "pairs": [[2, 0], [3, 0], [4, 0], [5, 0]],
    })
}

fn string(text: &[u8]) -> &str {
    std::str::from_utf8(text).unwrap()
}

fn outcome_json(outcome: &Outcome) -> Value {
    json!({
        "name": string(&outcome.name), "description": string(&outcome.description),
        "sides": [string(&outcome.sides[0]), string(&outcome.sides[1])],
        "tokens": outcome.tokens, "scale": outcome.fee_scale,
    })
}

fn question_json(question: &Question) -> Value {
    json!({
        "name": string(&question.name), "description": string(&question.description),
        "fallback": question.fallback, "named": question.remaining,
    })
}

fn hex(address: [u8; 20]) -> String {
    address.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The harness of the packet: one call of a kind can fail, and only what the arm reads again changes.
#[derive(Default)]
struct Fake {
    log: Vec<Value>,
    fail: BTreeMap<String, u64>,
    counts: BTreeMap<String, u64>,
    quotes: BTreeSet<u64>,
    held: BTreeMap<u64, u64>,
    supplies: BTreeSet<u64>,
    holders: Vec<([u8; 20], u64)>,
    prices: Vec<u64>,
}

impl Fake {
    fn finish(&mut self, name: &str, mut row: Value) -> Result<(), DispatchError> {
        let count = self.counts.entry(name.into()).or_insert(0);
        let failed = self.fail.get(name) == Some(count);
        *count += 1;
        let values = row.as_array_mut().unwrap();
        values.insert(0, json!(name));
        if failed {
            values.push(json!("failed"));
        }
        self.log.push(row);
        if failed {
            return Err(FAILURE);
        }
        Ok(())
    }
}

impl Exchange for Fake {
    fn is_quote_token(&self, token: u64) -> bool {
        self.quotes.contains(&token)
    }

    fn register_token(&mut self, token: NewToken) -> Result<(), DispatchError> {
        let row = json!([
            token.name,
            token.size_decimals,
            token.wei_decimals,
            token.max_gas,
            0
        ]);
        self.finish("register_token", row)
    }

    fn user_genesis(
        &mut self,
        token: u64,
        user: [u8; 20],
        amount: u64,
    ) -> Result<(), DispatchError> {
        self.finish(
            "user_genesis",
            json!([token, hex(user), amount.to_string()]),
        )?;
        assert_eq!(user, token_address(token));
        self.held.insert(token, amount);
        Ok(())
    }

    fn genesis(&mut self, token: u64, max_supply: u64) -> Result<(), DispatchError> {
        self.finish("genesis", json!([token, max_supply.to_string(), 1]))?;
        self.supplies.insert(token);
        Ok(())
    }

    fn register_pair(
        &mut self,
        token: u64,
        quote: u64,
        price: Decimal,
    ) -> Result<(), DispatchError> {
        // Flags, high, low and middle word in memory. `serialize` has the high one last.
        let bytes = price.serialize();
        let words = [0, 12, 4, 8].map(|at| &bytes[at..at + 4]).concat();
        let price: String = words.iter().map(|byte| format!("{byte:02x}")).collect();
        self.finish("register_pair", json!([token, quote, price]))?;
        self.prices.push(9);
        Ok(())
    }

    fn register_liquidity(
        &mut self,
        pair: usize,
        start: &str,
        size: &str,
    ) -> Result<(), DispatchError> {
        self.finish("liquidity", json!([pair, start, size, 0, 0]))
    }

    fn set_price(&mut self, pair: usize, price: u64) {
        self.prices[pair] = price;
    }

    fn spot_balance(&self, user: [u8; 20], token: u64) -> (u64, u64) {
        assert_eq!(user, token_address(token));
        (self.held.get(&token).copied().unwrap_or(0), 0)
    }

    fn max_supply(&self, token: u64) -> Option<u64> {
        self.supplies.contains(&token).then_some(u64::MAX)
    }

    fn holders(&self, token: u64) -> Vec<([u8; 20], u64)> {
        if token == 2 {
            self.holders.clone()
        } else {
            vec![]
        }
    }

    fn send(
        &mut self,
        from: [u8; 20],
        to: [u8; 20],
        token: u64,
        amount: u64,
    ) -> Result<(), DispatchError> {
        self.finish("send", json!([hex(from), hex(to), token, amount]))
    }

    fn event(&mut self, event: OutcomeEvent<'_>) {
        self.log.push(match event {
            OutcomeEvent::Outcome(id, outcome) => {
                json!(["event", "outcome", id, outcome_json(outcome)])
            }
            OutcomeEvent::Question(id, question) => {
                json!(["event", "question", id, question_json(question)])
            }
        });
    }

    fn alert(&mut self, alert: Alert) {
        self.log.push(match alert {
            Alert::Stopped => json!(["alert", 4, "l1/src/exchange/impl_outcome.rs:355:50"]),
            Alert::HolderSum => json!(["alert", 0, "l1/src/qtys/mod.rs:835:1"]),
        });
    }
}

fn setup(case: &Value) -> (State, Registry, Fake) {
    let map = |key: &str| {
        let rows = case[key].as_object().unwrap().iter();
        rows.map(|(k, v)| (k.parse().unwrap(), number(v)))
            .collect::<BTreeMap<u64, u64>>()
    };
    let tokens = number(&case["tokens"]);
    let pairs: Vec<_> = list(&case["pairs"]).iter().map(numbers).collect();
    let mut state = State::default();
    for row in list(&case["outcomes"]) {
        let (name, description) = pair(&list(row)[1..]);
        let outcome = Outcome {
            name,
            description,
            sides: [b"Yes".into(), b"No".into()],
            tokens: [0, 1].map(|i| number(&row[3][i]) as usize),
            fee_scale: if row[0] == 1 {
                number(&case["scale"])
            } else {
                0
            },
            ..Default::default()
        };
        state.outcomes.insert(number(&row[0]), outcome);
    }
    for row in list(&case["questions"]) {
        let (name, description) = pair(&list(row)[1..]);
        let question = Question {
            name,
            description,
            fallback: number(&row[3]),
            remaining: numbers(&row[4]).into_iter().collect(),
        };
        state.questions.insert(number(&row[0]), question);
    }
    for row in list(&case["associations"]) {
        state.associations.insert(number(&row[0]), number(&row[1]));
    }
    for (i, row) in pairs.iter().enumerate() {
        let links = state.token_spot_pairs.entry(row[0] as usize).or_default();
        links.push(i);
    }
    let registry = Registry {
        tokens,
        pair_quotes: pairs.iter().map(|row| row[1]).collect(),
        next_outcome: number(&case["next_outcome"]),
        next_question: number(&case["next_question"]),
        outcomes_today: number(&case["today"]),
        daily_limit: 1000,
        outcome_limit: number(&case["limit"]),
        question_limit: 100,
        owners: map("owned"),
        free_tokens: numbers(&case["free"]).into_iter().collect(),
        first_free_token: number(&case["free_from"]),
    };
    let (frozen, unowned) = (numbers(&case["frozen"]), numbers(&case["unowned"]));
    let quotes = map("quotes").into_iter();
    let fails = case["fail"].as_object().unwrap().iter();
    let holders = list(&case["holders"]).iter().map(|row| {
        let digits = row[0].as_str().unwrap();
        let byte = |i: usize| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).unwrap();
        (std::array::from_fn(byte), number(&row[1]))
    });
    let exchange = Fake {
        fail: fails.map(|(k, v)| (k.clone(), number(v))).collect(),
        quotes: quotes
            .filter(|(token, status)| *status == 0 && !frozen.contains(token))
            .map(|(token, _)| token)
            .collect(),
        held: (0..tokens)
            .filter(|token| !unowned.contains(token))
            .map(|token| (token, u64::MAX))
            .collect(),
        supplies: (0..tokens).collect(),
        holders: holders.collect(),
        prices: vec![7; pairs.len()],
        ..Default::default()
    };
    (state, registry, exchange)
}

fn sorted(rows: &Value) -> Vec<Value> {
    let mut rows = list(rows).to_vec();
    rows.sort_by_key(|row| number(&row[0]));
    rows
}

#[test]
fn a_decided_vote_makes_the_outcomes_of_the_interpreted_code() {
    let (mut votes, mut replies, mut calls) = (0, BTreeMap::new(), BTreeMap::new());
    for line in CASES.lines() {
        let given: Value = serde_json::from_str(line).unwrap();
        let mut case = defaults();
        case.as_object_mut()
            .unwrap()
            .extend(given.as_object().unwrap().clone());
        let (mut state, mut registry, mut exchange) = setup(&case);
        for (value, step) in list(&case["votes"]).iter().zip(list(&case["steps"])) {
            let vote = vote(value);
            let result = state.apply_vote(&vote).and_then(|next| {
                assert_eq!(next, VoteStep::Register);
                state.register(&mut registry, &mut exchange, &vote)
            });
            let reply = match result {
                Ok(()) => json!("ok"),
                Err(DispatchError::OutcomeMessage(text)) => json!(text),
                Err(DispatchError::OutcomeStatus(byte)) => json!([0x193, byte]),
                Err(DispatchError::UnknownQuestion(id)) => json!([0xfd, id]),
                Err(DispatchError::Rejected(tag)) => json!([tag]),
                Err(error) => panic!("{error:?}"),
            };
            let name = &case["name"];
            assert_eq!(reply, step["reply"], "{name}");
            // The scan of the holders is a call in the binary.
            let log = list(&step["log"]).iter().filter(|row| row[0] != "holders");
            let log: Vec<_> = log.cloned().collect();
            assert_eq!(exchange.log, log, "{name}");
            for row in std::mem::take(&mut exchange.log) {
                *calls.entry(text(&row[0])).or_insert(0) += 1;
            }
            let after = &step["after"];
            let outcomes = state.outcomes.iter();
            let outcomes: Vec<_> = outcomes
                .map(|(id, row)| json!([id, outcome_json(row)]))
                .collect();
            assert_eq!(outcomes, sorted(&after["outcomes"]), "{name}");
            let questions = state.questions.iter();
            let questions: Vec<_> = questions
                .map(|(id, row)| json!([id, question_json(row)]))
                .collect();
            assert_eq!(questions, sorted(&after["questions"]), "{name}");
            for (map, key) in [
                (&state.associations, "associations"),
                (&registry.owners, "owned"),
            ] {
                let rows: Vec<_> = map.iter().map(|row| json!(row)).collect();
                assert_eq!(rows, sorted(&after[key]), "{name}");
            }
            assert_eq!(json!(registry.free_tokens), after["free"], "{name}");
            let counters = [
                registry.next_outcome,
                registry.next_question,
                registry.outcomes_today,
            ];
            assert_eq!(json!(counters), after["counters"], "{name}");
            assert_eq!(json!(exchange.prices), after["prices"], "{name}");
            assert_eq!(u64::from(state.paused), number(&after["paused"]), "{name}");
            let kind = reply
                .as_str()
                .map_or_else(|| reply.to_string(), str::to_owned);
            *replies.entry(kind).or_insert(0) += 1;
            votes += 1;
        }
    }
    assert_eq!(
        (CASES.lines().count(), votes, replies.len()),
        (265, 389, 15)
    );
    assert_eq!(
        [replies["ok"], replies["[341]"], replies["[238]"]],
        [215, 37, 45]
    );
    let calls = [
        &b"register_token"[..],
        b"register_pair",
        b"send",
        b"event",
        b"alert",
    ]
    .map(|name| calls[name]);
    assert_eq!(calls, [944, 903, 23, 750, 40]);
}
