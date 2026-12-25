//! The choice `O`: what validators decide on the outcome markets.

use std::collections::BTreeMap;

use action_dispatch::l1_vote::{
    InstanceKey, OutcomeArgsKey, OutcomeKey, PricedInstanceKey, SettlementKey, SubDeployerKey, TemplateKey, TemplateRole, VoteText,
};
use action_dispatch::outcome::{Outcome, Question, State, VoteStep};
use action_dispatch::selection::DispatchError;
use action_wire::user::nested::outcome::{self as wire, OutcomeOperation};

use crate::ledgers::{put, take};

type Pair<'a> = (&'a str, &'a str);

fn text(text: &str) -> VoteText {
    text.as_bytes().to_vec()
}

fn pair((a, b): Pair<'_>) -> (VoteText, VoteText) {
    (text(a), text(b))
}

/// #115 keeps these maps by key, and does not read one with a repeated key.
fn by_key<V>(rows: impl Iterator<Item = (VoteText, V)>) -> Option<Vec<(VoteText, V)>> {
    let mut map = BTreeMap::new();
    for (key, value) in rows {
        if map.insert(key, value).is_some() {
            return None;
        }
    }
    Some(map.into_iter().collect())
}

fn args(args: wire::StandaloneOutcome<'_>) -> OutcomeArgsKey {
    OutcomeArgsKey {
        quote_token: args.quote_token,
        name_and_description: pair(args.name_and_description),
        side_names: pair(args.side_names),
    }
}

fn template(template: wire::OutcomeTemplate<'_>) -> Option<TemplateKey> {
    Some(TemplateKey {
        id: text(template.id),
        role: match template.role {
            wire::TemplateRole::StandaloneOutcome { side_names: (a, b) } => TemplateRole::StandaloneOutcome([text(a), text(b)]),
            wire::TemplateRole::Question => TemplateRole::Question,
            wire::TemplateRole::QuestionOutcome { parent } => TemplateRole::QuestionOutcome(text(parent)),
        },
        name_and_description: pair(template.name_and_description),
        keyword_to_hint: by_key(template.keyword_to_hint.into_iter().map(|(key, hint)| (text(key), hint as u8)))?,
    })
}

fn priced(instance: wire::TemplateInstance<'_>) -> Option<PricedInstanceKey> {
    Some(PricedInstanceKey {
        id: text(instance.id),
        keyword_to_value: by_key(instance.keyword_to_value.into_iter().map(pair))?,
        deployer_fee_scale: text(instance.deployer_fee_scale),
    })
}

fn instance(instance: wire::NamedOutcomeTemplateInstance<'_>) -> Option<InstanceKey> {
    Some(InstanceKey { id: text(instance.id), keyword_to_value: by_key(instance.keyword_to_value.into_iter().map(pair))? })
}

/// `None` also for the settlement of a question: how #115 orders its set
/// (`0x38ff720`) is not known, and the set is part of the key.
pub(super) fn key(operation: OutcomeOperation<'_>) -> Option<OutcomeKey> {
    use OutcomeOperation as Wire;
    Some(match operation {
        Wire::RegisterTokensAndStandaloneOutcome(outcome) => OutcomeKey::RegisterTokensAndStandaloneOutcome(args(outcome)),
        Wire::RegisterTokensAndQuestion(question) => OutcomeKey::RegisterTokensAndQuestion {
            quote_token: question.quote_token,
            question_name_and_description: pair(question.question_name_and_description),
            fallback_name_and_description: pair(question.fallback_name_and_description),
            named_outcomes: question.named_outcomes.into_iter().map(pair).collect(),
        },
        Wire::SettleOutcome(settlement) => OutcomeKey::SettleOutcome(SettlementKey {
            outcome: settlement.outcome,
            settle_fraction: text(settlement.settle_fraction),
            details: text(settlement.details),
            name_and_description: pair(settlement.name_and_description),
            side_names: pair(settlement.side_names),
        }),
        Wire::SettleQuestion2(_) => return None,
        Wire::ChangeOutcomeDescription(change) => {
            OutcomeKey::ChangeOutcomeDescription { outcome: change.outcome, description: text(change.description) }
        }
        Wire::RegisterAndAssociateNamedOutcome(named) => {
            OutcomeKey::RegisterAndAssociateNamedOutcome { question: named.question, args: args(named.args) }
        }
        Wire::ChangeQuestionDescription(change) => {
            OutcomeKey::ChangeQuestionDescription { question: change.question, description: text(change.description) }
        }
        Wire::RegisterTemplate(new) => OutcomeKey::RegisterTemplate(template(new)?),
        Wire::RegisterTemplateGroup(group) => OutcomeKey::RegisterTemplateGroup {
            question_template: template(group.question_template)?,
            named_outcome_templates: group.named_outcome_templates.into_iter().map(template).collect::<Option<_>>()?,
        },
        Wire::RegisterStandaloneOutcomeFromTemplate(new) => OutcomeKey::RegisterStandaloneOutcomeFromTemplate(priced(new)?),
        Wire::RegisterQuestionFromTemplate(question) => OutcomeKey::RegisterQuestionFromTemplate {
            question_template_instance: priced(question.question_template_instance)?,
            named_outcome_template_instances: question
                .named_outcome_template_instances
                .into_iter()
                .map(instance)
                .collect::<Option<_>>()?,
        },
        Wire::RegisterAndAssociateNamedOutcomeFromTemplate(named) => OutcomeKey::RegisterAndAssociateNamedOutcomeFromTemplate {
            question: named.question,
            named_outcome_template_instance: instance(named.named_outcome_template_instance)?,
        },
        Wire::SetSubDeployers(rows) => OutcomeKey::SetSubDeployers(
            rows.into_iter()
                .map(|row| SubDeployerKey { variant: row.variant as u8, user: row.user, allowed: row.allowed })
                .collect(),
        ),
    })
}

/// The outcome markets, their questions and the templates for both. It does
/// not have the venues of their deployers, so [`Self::new`] takes no
/// [`State`].
#[derive(Debug)]
pub struct Outcomes(State);

impl Outcomes {
    pub fn new(paused: bool, outcomes: BTreeMap<u64, Outcome>, questions: BTreeMap<u64, Question>, templates: Vec<TemplateKey>) -> Self {
        let templates = templates.into_iter().map(|template| (template.id.clone(), template)).collect();
        Self(State { paused, outcomes, questions, templates, ..Default::default() })
    }

    pub fn description(&self, outcome: u64) -> Option<&[u8]> {
        self.0.outcomes.get(&outcome).map(|outcome| &outcome.description[..])
    }

    pub fn templates(&self) -> impl Iterator<Item = &TemplateKey> {
        self.0.templates.values()
    }

    /// `0x2c59960`. `Err` is where hl-node cannot follow #115.
    pub(super) fn apply(&mut self, vote: &OutcomeKey) -> Result<Result<(), u16>, String> {
        match (vote, self.0.apply_vote(vote)) {
            (_, Ok(VoteStep::Applied)) => Ok(Ok(())),
            (_, Ok(VoteStep::Register)) => Err("a decided vote on new outcome tokens is not implemented".into()),
            (_, Ok(VoteStep::NotModelled)) => Err("a decided outcome vote is not implemented".into()),
            // It is refused here for a venue that is not there.
            (OutcomeKey::SetSubDeployers(_), Err(DispatchError::Rejected(0xef))) => Err("the outcome venues are not known".into()),
            (_, Err(DispatchError::Rejected(tag))) => Ok(Err(tag)),
            (_, Err(DispatchError::OutcomeMessage(_))) => Ok(Err(0x191)),
            (_, Err(DispatchError::OutcomeStatus(_))) => Ok(Err(0x193)),
            (_, Err(DispatchError::UnknownOutcome(_))) => Ok(Err(0xfc)),
            (_, Err(DispatchError::UnknownQuestion(_))) => Ok(Err(0xfd)),
            (_, Err(error)) => Err(format!("{error:?}")),
        }
    }

    /// One zero byte for `None`.
    pub(crate) fn encode(outcomes: Option<&Self>) -> Vec<u8> {
        let mut out = Vec::new();
        put(&mut out, outcomes.is_some());
        if let Some(Self(state)) = outcomes {
            let templates: Vec<_> = state.templates.values().collect();
            let rows = (state.paused, &state.outcomes, &state.questions, templates);
            put(&mut out, serde_json::to_vec(&rows).expect("outcomes encode to memory"));
        }
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        if !take::<bool>(input)? {
            return Ok(None);
        }
        let (paused, outcomes, questions, templates) =
            serde_json::from_slice(&take::<Vec<u8>>(input)?).map_err(|error| error.to_string())?;
        Ok(Some(Self::new(paused, outcomes, questions, templates)))
    }

    #[cfg(test)]
    pub fn sample() -> Self {
        let outcome = Outcome {
            owner: action_dispatch::outcome::Owner::Deployed([116; 20]),
            name: b"name".into(),
            description: b"text".into(),
            sides: [b"Yes".into(), b"No".into()],
            tokens: [117, 118],
            fee_scale: 123,
        };
        let question = Question { name: b"q".into(), description: b"d".into(), fallback: 119, remaining: [120, 121].into() };
        let template = |id: &str, role| TemplateKey {
            id: text(id),
            role,
            name_and_description: pair(("{a}", "{b}")),
            keyword_to_hint: vec![(text("a"), 0), (text("b"), 6)],
        };
        Self::new(
            true,
            [(119, outcome.clone()), (120, Outcome { owner: Default::default(), ..outcome })].into(),
            [(122, question)].into(),
            vec![
                template("one", TemplateRole::StandaloneOutcome([text("Yes"), text("No")])),
                template("two", TemplateRole::Question),
                template("three", TemplateRole::QuestionOutcome(text("two"))),
            ],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wire::{KeywordHint, OutcomeDescription, OutcomeTemplate, QuestionSettlement};

    #[test]
    fn a_keyword_map_is_kept_by_key_and_has_each_once() {
        let new = |keyword_to_hint| {
            key(OutcomeOperation::RegisterTemplate(OutcomeTemplate {
                id: "t",
                role: wire::TemplateRole::Question,
                name_and_description: ("", ""),
                keyword_to_hint,
            }))
        };
        let Some(OutcomeKey::RegisterTemplate(template)) = new(vec![("b", KeywordHint::Date), ("a", KeywordHint::UDecimal)]) else {
            panic!()
        };
        assert_eq!(template.keyword_to_hint, [(text("a"), 6), (text("b"), 1)]);
        assert_eq!(new(vec![("a", KeywordHint::Date), ("a", KeywordHint::Date)]), None);
        let settlement = QuestionSettlement { question: 1, outcome_settlements: vec![], name_and_description: ("", "") };
        assert_eq!(key(OutcomeOperation::SettleQuestion2(settlement)), None);
    }

    #[test]
    fn outcomes_have_one_encoding() {
        let bytes = Outcomes::encode(Some(&Outcomes::sample()));
        let read = Outcomes::decode(&mut &bytes[..]).unwrap();
        assert_eq!(Outcomes::encode(read.as_ref()), bytes);
        assert_eq!(Outcomes::encode(None), [0]);
        assert!(Outcomes::decode(&mut &bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn a_vote_on_what_is_not_kept_is_no_reply() {
        let mut outcomes = Outcomes::new(false, BTreeMap::new(), BTreeMap::new(), vec![]);
        assert!(outcomes.apply(&OutcomeKey::SetSubDeployers(vec![])).is_err());
        let args = OutcomeArgsKey { quote_token: 0, name_and_description: pair(("n", "")), side_names: pair(("a", "b")) };
        assert!(outcomes.apply(&OutcomeKey::RegisterTokensAndStandaloneOutcome(args)).is_err());
        let change = key(OutcomeOperation::ChangeOutcomeDescription(OutcomeDescription { outcome: 1, description: "" })).unwrap();
        assert_eq!(outcomes.apply(&change), Ok(Err(0xfc)));
    }
}
