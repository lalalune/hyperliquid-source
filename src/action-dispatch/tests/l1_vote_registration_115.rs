//! RE-010 #3924. The checks before node #115 registers what a decided vote adds to the outcomes.
//!
//! `cases.jsonl`: 0x2913750 on one state and one vote per line, interpreted up to the first token (0x2c5d4b0).
use action_dispatch::{
    l1_vote::{OutcomeArgsKey, OutcomeKey, VoteText},
    outcome::{Outcome, Owner, Question, Registry, State, VoteStep},
    selection::DispatchError,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const CASES: &str = include_str!(
    "../../../research/work-items/RE-010-node115-outcome-registration-checks/cases.jsonl"
);

fn text(value: &Value) -> VoteText {
    value.as_str().unwrap().as_bytes().to_vec()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap()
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

fn state(case: &Value) -> State {
    State {
        outcomes: list(&case["outcomes"])
            .iter()
            .map(|row| {
                let (name, description) = pair(&list(row)[1..]);
                let owner = match number(&row[4]) {
                    0 => Owner::Canonical,
                    1 => Owner::Deployed([0x99; 20]),
                    _ => Owner::Unset,
                };
                let tokens = [0, 1].map(|i| number(&row[3][i]) as usize);
                (
                    number(&row[0]),
                    Outcome {
                        owner,
                        name,
                        description,
                        tokens,
                        ..Default::default()
                    },
                )
            })
            .collect(),
        questions: list(&case["questions"])
            .iter()
            .map(|row| {
                let (name, description) = pair(&list(row)[1..]);
                let remaining = list(&row[4]).iter().map(number).collect();
                (
                    number(&row[0]),
                    Question {
                        name,
                        description,
                        fallback: number(&row[3]),
                        remaining,
                    },
                )
            })
            .collect(),
        associations: list(&case["associations"])
            .iter()
            .map(|row| (number(&row[0]), number(&row[1])))
            .collect(),
        token_spot_pairs: list(&case["links"])
            .iter()
            .map(|row| list(row).iter().map(|pair| number(pair) as usize).collect())
            .enumerate()
            .collect(),
        ..Default::default()
    }
}

fn registry(case: &Value) -> Registry {
    let mut pair_quotes: Vec<_> = list(&case["quotes"]).iter().map(number).collect();
    // A larger count is all that the binary reads of the other pairs.
    pair_quotes.resize(number(&case["pairs"]) as usize, 0);
    Registry {
        tokens: number(&case["tokens"]),
        pair_quotes,
        next_outcome: number(&case["next_outcome"]),
        next_question: number(&case["next_question"]),
        outcomes_today: number(&case["today"]),
        daily_limit: number(&case["daily_limit"]),
        outcome_limit: number(&case["outcomes_limit"]),
        question_limit: number(&case["questions_limit"]),
        ..Default::default()
    }
}

#[test]
fn the_checks_before_the_first_token_match_the_interpreted_ones() {
    let mut replies = BTreeMap::new();
    for line in CASES.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let (mut state, registry, vote) = (state(&case), registry(&case), vote(&case["vote"]));
        let result = state.apply_vote(&vote).and_then(|step| {
            assert_eq!(step, VoteStep::Register);
            state.check_registration(&registry, &vote)
        });
        let quote = match &vote {
            OutcomeKey::RegisterTokensAndQuestion { quote_token, .. } => *quote_token,
            OutcomeKey::RegisterTokensAndStandaloneOutcome(args)
            | OutcomeKey::RegisterAndAssociateNamedOutcome { args, .. } => args.quote_token,
            _ => unreachable!(),
        };
        let got = match result {
            Ok(()) => json!("make"),
            Err(DispatchError::OutcomeMessage(text)) => json!(text),
            Err(DispatchError::OutcomeStatus(byte)) => json!([0x193, byte]),
            Err(DispatchError::UnknownQuestion(id)) => json!([0xfd, id]),
            Err(DispatchError::Rejected(0xfa)) => json!([0xfa, quote]),
            Err(DispatchError::Rejected(tag)) => json!([tag]),
            Err(error) => panic!("{error:?}"),
        };
        let want = if case["reply"].get("make").is_some() {
            json!("make")
        } else {
            case["reply"].clone()
        };
        assert_eq!(got, want, "{}", case["name"]);
        let kind = got
            .as_str()
            .map_or_else(|| got[0].to_string(), str::to_owned);
        *replies.entry(kind).or_insert(0) += 1;
    }
    let count = |kind: &str| replies[kind];
    assert_eq!((CASES.lines().count(), replies.len()), (459, 17));
    assert_eq!(
        (
            count("make"),
            count("250"),
            count("253"),
            count("344"),
            count("403")
        ),
        (221, 30, 8, 12, 17)
    );
}
