//! The choice `O`: what validators decide on the outcome markets.

use std::collections::BTreeMap;

use action_dispatch::l1_vote::{
    InstanceKey, OutcomeArgsKey, OutcomeKey, PricedInstanceKey, SettlementKey, SubDeployerKey, TemplateKey, TemplateRole, VoteText,
};
use action_dispatch::outcome::{Outcome, Question, State, VoteStep};
use action_dispatch::selection::DispatchError;
use action_wire::user::nested::outcome::{self as wire, OutcomeOperation};

use super::registration::{Counters, Spot, register};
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
/// [`State`]. The addresses of the active ones are in the deployment inputs.
/// Nothing tells of a deactivated one or of the fee scale of the tracker
/// (`+0x248`). Blocks make none of them.
#[derive(Debug)]
pub struct Outcomes {
    state: State,
    /// Without them, a decided vote for new outcomes refuses the block. The
    /// other parts of a registration are in the spot ledgers.
    counters: Option<Counters>,
}

/// The JSON row. A file from before the counters ends without them.
#[derive(serde::Deserialize)]
struct Row(bool, BTreeMap<u64, Outcome>, BTreeMap<u64, Question>, Vec<TemplateKey>, #[serde(default)] Option<[u64; 7]>);

impl Outcomes {
    pub fn new(paused: bool, outcomes: BTreeMap<u64, Outcome>, questions: BTreeMap<u64, Question>, templates: Vec<TemplateKey>) -> Self {
        let templates = templates.into_iter().map(|template| (template.id.clone(), template)).collect();
        // `+0x120`: an open question has its fallback and those that are left.
        let with = |(&id, question): (&u64, &Question)| -> Vec<(u64, u64)> {
            question.remaining.iter().chain([&question.fallback]).map(|&outcome| (outcome, id)).collect()
        };
        let associations = questions.iter().flat_map(with).filter(|(outcome, _)| outcomes.contains_key(outcome)).collect();
        Self { state: State { paused, outcomes, questions, associations, templates, ..Default::default() }, counters: None }
    }

    pub fn with_counters(self, counters: Counters) -> Self {
        Self { counters: Some(counters), ..self }
    }

    pub fn counters(&self) -> Option<Counters> {
        self.counters
    }

    /// `0x2be5ebb`, in the begin-block work of the first block of a day.
    pub(crate) fn new_day(&mut self) {
        if let Some(counters) = &mut self.counters {
            counters.outcomes_today = 0;
        }
    }

    pub fn description(&self, outcome: u64) -> Option<&[u8]> {
        self.state.outcomes.get(&outcome).map(|outcome| &outcome.description[..])
    }

    /// #115 lists both in the order in which they were made, but the last row
    /// takes the place of one that is settled (`0x3ed3fd0`), and a question
    /// lists what was settled of it (`+0x50`). Neither is kept here. Each
    /// outcome gets the next number, so if none is missing, none was settled.
    pub(crate) fn listed(&self) -> Result<(&BTreeMap<u64, Outcome>, &BTreeMap<u64, Question>), &'static str> {
        let State { outcomes, questions, .. } = &self.state;
        let count = outcomes.len() as u64;
        let is_whole = outcomes.keys().copied().eq(0..count);
        // The next number tells whether one after the last row is missing.
        let is_all = is_whole && self.counters.is_some_and(|counters| counters.next_outcome == count);
        if is_all || questions.is_empty() && (is_whole || count < 2) {
            Ok((outcomes, questions))
        } else {
            Err("which outcomes were settled is not known")
        }
    }

    pub fn templates(&self) -> impl Iterator<Item = &TemplateKey> {
        self.state.templates.values()
    }

    /// `0x2c59960`. `Err` is where hl-node cannot follow #115.
    pub(super) fn apply(&mut self, vote: &OutcomeKey, spot: Result<Spot<'_>, String>) -> Result<Result<(), u16>, String> {
        let result = match self.state.apply_vote(vote) {
            Ok(VoteStep::Register) => {
                let counters = self.counters.as_mut().ok_or("the counters of the outcomes are not known")?;
                register(&mut self.state, counters, &mut spot?, vote)?.map(|()| VoteStep::Applied)
            }
            result => result,
        };
        match (vote, result) {
            (_, Ok(VoteStep::Applied | VoteStep::Register)) => Ok(Ok(())),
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
        if let Some(Self { state, counters }) = outcomes {
            let templates: Vec<_> = state.templates.values().collect();
            let rows = (state.paused, &state.outcomes, &state.questions, templates);
            let bytes = match counters {
                None => serde_json::to_vec(&rows),
                Some(c) => {
                    let words = [
                        c.next_outcome,
                        c.next_question,
                        c.outcomes_today,
                        c.daily_limit,
                        c.outcome_limit,
                        c.question_limit,
                        c.first_free_token,
                    ];
                    serde_json::to_vec(&(rows.0, rows.1, rows.2, rows.3, words))
                }
            };
            put(&mut out, bytes.expect("outcomes encode to memory"));
        }
        out
    }

    pub(crate) fn decode(input: &mut &[u8]) -> Result<Option<Self>, String> {
        if !take::<bool>(input)? {
            return Ok(None);
        }
        let Row(paused, outcomes, questions, templates, words) =
            serde_json::from_slice(&take::<Vec<u8>>(input)?).map_err(|error| error.to_string())?;
        let counters = words.map(
            |[next_outcome, next_question, outcomes_today, daily_limit, outcome_limit, question_limit, first_free_token]| Counters {
                next_outcome,
                next_question,
                outcomes_today,
                daily_limit,
                outcome_limit,
                question_limit,
                first_free_token,
            },
        );
        Ok(Some(Self { counters, ..Self::new(paused, outcomes, questions, templates) }))
    }

    /// In the form of RE-010-node115-outcome-registration-ledger.
    #[cfg(test)]
    pub fn rows(&self) -> serde_json::Value {
        use serde_json::json;
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let State { paused, outcomes, questions, associations, .. } = &self.state;
        let outcome = |(id, row): (&u64, &Outcome)| {
            let sides = row.sides.each_ref().map(|side| text(side));
            let (name, description) = (text(&row.name), text(&row.description));
            json!([id, {"name": name, "description": description, "sides": sides, "tokens": row.tokens, "scale": row.fee_scale}])
        };
        let question = |(id, row): (&u64, &Question)| {
            let (name, description) = (text(&row.name), text(&row.description));
            json!([id, {"name": name, "description": description, "fallback": row.fallback, "named": row.remaining}])
        };
        json!([
            u8::from(*paused),
            outcomes.iter().map(outcome).collect::<Vec<_>>(),
            questions.iter().map(question).collect::<Vec<_>>(),
            associations.iter().collect::<Vec<_>>(),
        ])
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
        .with_counters(Counters {
            next_outcome: 125,
            next_question: 126,
            outcomes_today: 127,
            daily_limit: 128,
            outcome_limit: 129,
            question_limit: 130,
            first_free_token: 131,
        })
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
        // A file from before the counters reads as it did.
        let old = Outcomes { counters: None, ..Outcomes::sample() };
        let old = Outcomes::encode(Some(&old));
        let read = Outcomes::decode(&mut &old[..]).unwrap();
        assert_eq!(read.as_ref().unwrap().counters(), None);
        assert_eq!(Outcomes::encode(read.as_ref()), old);
        assert!(Outcomes::decode(&mut &bytes[..bytes.len() - 1]).is_err());
    }

    /// Each case has the numbers of the outcomes, whether there is a question, and the next number.
    #[test]
    fn a_settled_outcome_is_noticed_where_the_reply_depends_on_it() {
        let cases = [
            (&[][..], false, None, true),
            (&[], false, Some(7), true),
            (&[5], false, Some(9), true),
            (&[0, 1, 2], false, None, true),
            (&[0, 1, 2], false, Some(9), true),
            (&[1, 2], false, Some(3), false),
            (&[0, 2], false, Some(3), false),
            (&[0, 1], true, Some(2), true),
            (&[0, 1], true, Some(3), false),
            (&[0, 1], true, None, false),
            (&[0], true, Some(1), true),
            (&[5], true, Some(6), false),
        ];
        for (ids, has_question, next, known) in cases {
            let rows = ids.iter().map(|&id| (id, Outcome::default())).collect();
            let questions = has_question.then(|| (0, Question { fallback: ids[0], ..Default::default() }));
            let mut outcomes = Outcomes::new(false, rows, questions.into_iter().collect(), vec![]);
            outcomes.counters = next.map(|next_outcome| Counters { next_outcome, ..Default::default() });
            assert_eq!(outcomes.listed().is_ok(), known, "{ids:?} {has_question} {next:?}");
        }
    }

    #[test]
    fn a_vote_on_what_is_not_kept_is_no_reply() {
        let mut outcomes = Outcomes::new(false, BTreeMap::new(), BTreeMap::new(), vec![]);
        assert!(outcomes.apply(&OutcomeKey::SetSubDeployers(vec![]), Err(String::new())).is_err());
        let args = OutcomeArgsKey { quote_token: 0, name_and_description: pair(("n", "")), side_names: pair(("a", "b")) };
        assert!(outcomes.apply(&OutcomeKey::RegisterTokensAndStandaloneOutcome(args), Err(String::new())).is_err());
        let change = key(OutcomeOperation::ChangeOutcomeDescription(OutcomeDescription { outcome: 1, description: "" })).unwrap();
        assert_eq!(outcomes.apply(&change, Err(String::new())), Ok(Err(0xfc)));
    }
}
