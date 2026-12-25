//! RE-010 #3924. A decided vote on an outcome deployment against interpreted node #115.
//!
//! `cases.jsonl`: 0x2913750 with 0x2c59960 and all its callees, on one state per line and several votes in turn.
//! `order.jsonl`: 0x457d640 on every pair of the templates in its first line.
use action_dispatch::{
    l1_vote::{OutcomeArgsKey, OutcomeKey, SubDeployerKey, TemplateKey, TemplateRole, VoteText},
    outcome::{Outcome, Question, State, VoteStep},
    selection::DispatchError,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

const CASES: &str =
    include_str!("../../../research/work-items/RE-010-node115-l1-vote-outcome/cases.jsonl");
const ORDER: &str =
    include_str!("../../../research/work-items/RE-010-node115-l1-vote-outcome/order.jsonl");

fn text(value: &Value) -> VoteText {
    value.as_str().unwrap().as_bytes().to_vec()
}

fn number(value: &Value) -> u64 {
    value.as_u64().unwrap()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().unwrap()
}

fn template(value: &Value) -> TemplateKey {
    let role = &value["role"];
    let mut keyword_to_hint: Vec<_> = list(&value["hints"])
        .iter()
        .map(|hint| (text(&hint[0]), number(&hint[1]) as u8))
        .collect();
    keyword_to_hint.sort();
    TemplateKey {
        id: text(&value["id"]),
        role: if role == "question" {
            TemplateRole::Question
        } else if let Some(sides) = role.get("side") {
            TemplateRole::StandaloneOutcome([text(&sides[0]), text(&sides[1])])
        } else {
            TemplateRole::QuestionOutcome(text(&role["parent"]))
        },
        name_and_description: (text(&value["name"]), text(&value["description"])),
        keyword_to_hint,
    }
}

fn args(quote_token: &Value, texts: &[Value]) -> OutcomeArgsKey {
    OutcomeArgsKey {
        quote_token: number(quote_token),
        name_and_description: (text(&texts[0]), text(&texts[1])),
        side_names: (text(&texts[2]), text(&texts[3])),
    }
}

fn vote(value: &Value) -> OutcomeKey {
    let (kind, v) = value.as_object().unwrap().iter().next().unwrap();
    match kind.as_str() {
        "standalone" => OutcomeKey::RegisterTokensAndStandaloneOutcome(args(&v[0], &list(v)[1..])),
        "associate" => OutcomeKey::RegisterAndAssociateNamedOutcome {
            question: number(&v[0]),
            args: args(&v[1], &list(v)[2..]),
        },
        "question_tokens" => OutcomeKey::RegisterTokensAndQuestion {
            quote_token: number(&v[0]),
            question_name_and_description: (text(&v[1]), text(&v[2])),
            fallback_name_and_description: (text(&v[3]), text(&v[4])),
            named_outcomes: list(&v[5])
                .iter()
                .map(|row| (text(&row[0]), text(&row[1])))
                .collect(),
        },
        "outcome" => OutcomeKey::ChangeOutcomeDescription {
            outcome: number(&v[0]),
            description: text(&v[1]),
        },
        "question" => OutcomeKey::ChangeQuestionDescription {
            question: number(&v[0]),
            description: text(&v[1]),
        },
        "template" => OutcomeKey::RegisterTemplate(template(v)),
        "group" => OutcomeKey::RegisterTemplateGroup {
            question_template: template(&v[0]),
            named_outcome_templates: list(&v[1]).iter().map(template).collect(),
        },
        "sub" => OutcomeKey::SetSubDeployers(
            list(v)
                .iter()
                .map(|row| {
                    let user = u128::from_str_radix(row[2].as_str().unwrap(), 16).unwrap();
                    let mut address = [0; 20];
                    address[4..].copy_from_slice(&user.to_be_bytes());
                    SubDeployerKey {
                        variant: number(&row[1]) as u8,
                        user: address,
                        allowed: row[0] == 1,
                    }
                })
                .collect(),
        ),
        _ => panic!("{kind}"),
    }
}

fn state(value: &Value, paused: bool) -> State {
    let rows = |key: &str| {
        list(&value[key])
            .iter()
            .map(|row| (number(&row[0]), text(&row[1])))
            .collect::<Vec<_>>()
    };
    State {
        paused,
        outcomes: rows("outcomes")
            .into_iter()
            .map(|(id, description)| {
                (
                    id,
                    Outcome {
                        description,
                        ..Default::default()
                    },
                )
            })
            .collect(),
        questions: rows("questions")
            .into_iter()
            .map(|(id, description)| {
                (
                    id,
                    Question {
                        description,
                        ..Default::default()
                    },
                )
            })
            .collect(),
        templates: list(&value["templates"])
            .iter()
            .map(|row| (text(&row["id"]), template(row)))
            .collect(),
        ..Default::default()
    }
}

/// `cases.jsonl` writes a reply as its text for 0x191, and as its tag with the value beside it otherwise.
fn reply(result: Result<VoteStep, DispatchError>, registered: u64) -> Value {
    match result {
        Ok(VoteStep::Applied) => json!("ok"),
        Ok(VoteStep::Register) if registered == 0x1a2 => json!("ok"),
        Ok(VoteStep::Register) => json!([registered]),
        Ok(VoteStep::NotModelled) => json!("not modelled"),
        Err(DispatchError::OutcomeMessage(text)) => json!(text),
        Err(DispatchError::OutcomeStatus(byte)) => json!([0x193, byte]),
        Err(DispatchError::UnknownOutcome(id)) => json!([0xfc, id]),
        Err(DispatchError::UnknownQuestion(id)) => json!([0xfd, id]),
        Err(DispatchError::Rejected(tag)) => json!([tag]),
        Err(error) => panic!("{error:?}"),
    }
}

#[test]
fn a_decided_outcome_vote_matches_the_interpreted_arm() {
    let (mut votes, mut replies, mut registrations) = (0, BTreeMap::new(), 0);
    for line in CASES.lines() {
        let case: Value = serde_json::from_str(line).unwrap();
        let name = &case["name"];
        let mut state = state(&case["before"], case["paused"] == 1);
        // The binary only read a larger count of the stored templates.
        let filler = number(&case["stored"]) as usize - state.templates.len();
        let fill = |i: usize| format!("\u{0}filler {i}").into_bytes();
        for i in 0..filler {
            state
                .templates
                .insert(fill(i), template(&case["before"]["templates"][0]));
        }
        for (i, value) in list(&case["votes"]).iter().enumerate() {
            let result = state.apply_vote(&vote(value));
            let registers = case
                .get("registered")
                .is_some_and(|calls| !list(&calls[i]).is_empty());
            assert_eq!(result == Ok(VoteStep::Register), registers, "{name} {i}");
            registrations += usize::from(registers);
            let refused = if name == "register_refused" {
                0x2c
            } else {
                0x1a2
            };
            let got = reply(result, refused);
            assert_eq!(got, case["replies"][i], "{name} {i}");
            *replies.entry(got.to_string()).or_insert(0) += 1;
            votes += 1;
        }
        for i in 0..filler {
            state.templates.remove(&fill(i)).unwrap();
        }
        let after = if case["after"].is_null() {
            &case["before"]
        } else {
            &case["after"]
        };
        let want = self::state(after, false);
        assert_eq!(state.outcomes, want.outcomes, "{name}");
        assert_eq!(state.questions, want.questions, "{name}");
        assert_eq!(state.templates, want.templates, "{name}");
    }
    assert_eq!(
        (CASES.lines().count(), votes, registrations),
        (454, 568, 63)
    );
    assert_eq!(replies.len(), 27);
}

#[test]
fn templates_are_ordered_as_by_the_interpreted_compare() {
    let mut lines = ORDER
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap());
    let templates: Vec<_> = list(&lines.next().unwrap()).iter().map(template).collect();
    let rows: Vec<Value> = lines.collect();
    assert_eq!(rows.len(), templates.len());
    let differences = |cmp: &dyn Fn(&TemplateKey, &TemplateKey) -> std::cmp::Ordering| {
        let mut count = 0;
        for (a, row) in templates.iter().zip(&rows) {
            assert_eq!(list(row).len(), templates.len());
            count += templates
                .iter()
                .zip(list(row))
                .filter(|(b, want)| json!(cmp(a, b) as i8) != **want)
                .count();
        }
        count
    };
    assert_eq!(differences(&|a, b| a.cmp(b)), 0);
    // Other orders of the fields do not fit.
    let texts_first = |t: &TemplateKey| {
        (
            t.id.clone(),
            t.name_and_description.clone(),
            t.role.clone(),
            t.keyword_to_hint.clone(),
        )
    };
    let hints_first = |t: &TemplateKey| {
        (
            t.id.clone(),
            t.role.clone(),
            t.keyword_to_hint.clone(),
            t.name_and_description.clone(),
        )
    };
    let layout = |t: &TemplateKey| {
        (
            t.id.clone(),
            t.name_and_description.clone(),
            t.keyword_to_hint.clone(),
            t.role.clone(),
        )
    };
    assert!(differences(&|a, b| texts_first(a).cmp(&texts_first(b))) > 100);
    assert!(differences(&|a, b| hints_first(a).cmp(&hints_first(b))) > 100);
    assert!(differences(&|a, b| layout(a).cmp(&layout(b))) > 100);
}
