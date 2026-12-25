//! What a decided validator vote on an outcome deployment changes: the arm
//! 0x2c59960 (timed copy 0x55cfe90, recording copy 0x55d1ff0). It is that of
//! the action 88 for the zero address, without its venue and class checks.
//! The interpreted runs are in
//! `research/work-items/RE-010-node115-l1-vote-outcome`.
use super::{check_name, State, ZERO};
use crate::l1_vote::{OutcomeKey, TemplateKey, TemplateRole};
use crate::selection::{
    DispatchError,
    DispatchError::{OutcomeMessage, OutcomeStatus, Rejected, UnknownOutcome, UnknownQuestion},
};
use std::collections::BTreeSet;

const TOO_LONG: DispatchError = Rejected(0x158);
/// Also the limit of the names of outcomes and questions.
pub(super) const NAME_LIMIT: usize = 100;
pub(super) const DESCRIPTION_LIMIT: usize = 3_000;
/// 100 less the nine bytes of `template:`.
const TEMPLATE_ID_LIMIT: usize = 91;
const KEYWORD_LIMIT: usize = 30;
/// 0x4525870 for the keywords of a template, and 0x2c5a1f0 for rows.
pub(super) const ROW_LIMIT: usize = 100;
/// 0x4525a80, which also refuses none.
const GROUP_LIMIT: usize = 10;
/// 0x448e3b0.
const TEMPLATE_LIMIT: usize = 10_000;

/// How far [`State::apply_vote`] follows a vote that it does not refuse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteStep {
    Applied,
    /// The checks before the registration of new tokens passed (0x2c60f60,
    /// 0x2c5fa80 and 0x2c607e0). Its own ones are
    /// [`State::check_registration`], and the rest is not part of this model.
    Register,
    /// A settlement, a template instance or the sub-deployers of a venue.
    NotModelled,
}

pub(super) fn bounded(text: &[u8], limit: usize) -> Result<&[u8], DispatchError> {
    if text.len() > limit {
        return Err(TOO_LONG);
    }
    Ok(text)
}

fn check_id(id: &[u8]) -> Result<(), DispatchError> {
    if id.is_empty() || id.len() > TEMPLATE_ID_LIMIT {
        return Err(OutcomeMessage("invalid template id"));
    }
    Ok(())
}

/// 0x44c0660.
fn check_template(template: &TemplateKey) -> Result<(), DispatchError> {
    check_id(&template.id)?;
    match &template.role {
        TemplateRole::StandaloneOutcome(sides) => {
            for side in sides {
                bounded(side, NAME_LIMIT)?;
            }
        }
        TemplateRole::Question => {}
        TemplateRole::QuestionOutcome(parent) => check_id(parent)?,
    }
    bounded(&template.name_and_description.0, NAME_LIMIT)?;
    bounded(&template.name_and_description.1, DESCRIPTION_LIMIT)?;
    if template.keyword_to_hint.len() > ROW_LIMIT {
        return Err(TOO_LONG);
    }
    for (keyword, _) in &template.keyword_to_hint {
        // 0x44b8050.
        bounded(keyword, KEYWORD_LIMIT)?;
        if keyword.is_empty() || keyword.iter().any(|byte| b"{|}:".contains(byte)) {
            return Err(OutcomeMessage("invalid template keyword"));
        }
    }
    Ok(())
}

/// 0x4492f10: each `{keyword}` occurs in the name, the description or a side.
fn check_keywords(template: &TemplateKey) -> Result<(), DispatchError> {
    let (name, description) = &template.name_and_description;
    let mut texts = vec![name, description];
    if let TemplateRole::StandaloneOutcome(sides) = &template.role {
        texts.extend(sides);
    }
    for (keyword, _) in &template.keyword_to_hint {
        let mark = [b"{", &keyword[..], b"}"].concat();
        if !texts
            .iter()
            .any(|text| text.windows(mark.len()).any(|part| part == mark))
        {
            return Err(OutcomeMessage("unused template keyword"));
        }
    }
    Ok(())
}

impl State {
    /// An error is the reply and leaves the state unchanged.
    pub fn apply_vote(&mut self, vote: &OutcomeKey) -> Result<VoteStep, DispatchError> {
        if self.paused {
            return Err(OutcomeStatus(7));
        }
        match vote {
            OutcomeKey::RegisterTokensAndStandaloneOutcome(args)
            | OutcomeKey::RegisterAndAssociateNamedOutcome { args, .. } => {
                check_name(bounded(&args.name_and_description.0, NAME_LIMIT)?)?;
                return Ok(VoteStep::Register);
            }
            OutcomeKey::RegisterTokensAndQuestion {
                question_name_and_description: (question, _),
                fallback_name_and_description: (fallback, _),
                named_outcomes,
                ..
            } => {
                check_name(bounded(question, NAME_LIMIT)?)?;
                check_name(bounded(fallback, NAME_LIMIT)?)?;
                if named_outcomes.len() > ROW_LIMIT {
                    return Err(TOO_LONG);
                }
                for (name, _) in named_outcomes {
                    check_name(bounded(name, NAME_LIMIT)?)?;
                }
                return Ok(VoteStep::Register);
            }
            // 0x3c08910 and 0x3c08d00 look for the row first.
            OutcomeKey::ChangeOutcomeDescription {
                outcome,
                description,
            } => {
                let row = self
                    .outcomes
                    .get_mut(outcome)
                    .ok_or(UnknownOutcome(*outcome))?;
                row.description = bounded(description, DESCRIPTION_LIMIT)?.to_vec();
            }
            OutcomeKey::ChangeQuestionDescription {
                question,
                description,
            } => {
                let row = self
                    .questions
                    .get_mut(question)
                    .ok_or(UnknownQuestion(*question))?;
                row.description = bounded(description, DESCRIPTION_LIMIT)?.to_vec();
            }
            OutcomeKey::RegisterTemplate(template) => {
                check_template(template)?;
                self.register_template(template)?;
            }
            OutcomeKey::RegisterTemplateGroup {
                question_template,
                named_outcome_templates,
            } => {
                self.register_group(question_template, named_outcome_templates)?;
            }
            OutcomeKey::SetSubDeployers(rows) => {
                if rows.len() > ROW_LIMIT {
                    return Err(TOO_LONG);
                }
                if !self.venues.contains_key(&ZERO) {
                    return Err(Rejected(0xef));
                }
                return Ok(VoteStep::NotModelled);
            }
            OutcomeKey::SettleOutcome(_)
            | OutcomeKey::SettleQuestion2 { .. }
            | OutcomeKey::RegisterStandaloneOutcomeFromTemplate(_)
            | OutcomeKey::RegisterQuestionFromTemplate { .. }
            | OutcomeKey::RegisterAndAssociateNamedOutcomeFromTemplate { .. } => {
                return Ok(VoteStep::NotModelled)
            }
        }
        Ok(VoteStep::Applied)
    }

    /// 0x448ec10, after [`check_template`].
    fn register_template(&mut self, template: &TemplateKey) -> Result<(), DispatchError> {
        self.check_new_ids(&[template])?;
        match &template.role {
            TemplateRole::StandaloneOutcome(sides) => {
                if sides
                    .iter()
                    .any(|side| side.is_empty() || side.len() > TEMPLATE_ID_LIMIT)
                {
                    return Err(OutcomeMessage("invalid template side name"));
                }
            }
            TemplateRole::Question => {}
            TemplateRole::QuestionOutcome(parent) => {
                let parent = self
                    .templates
                    .get(parent)
                    .ok_or(OutcomeMessage("invalid template id"))?;
                if parent.role != TemplateRole::Question {
                    return Err(OutcomeMessage("parent template is not a question template"));
                }
            }
        }
        check_keywords(template)?;
        self.templates.insert(template.id.clone(), template.clone());
        Ok(())
    }

    /// 0x44c1cf0, then 0x448d7b0.
    fn register_group(
        &mut self,
        question: &TemplateKey,
        named: &[TemplateKey],
    ) -> Result<(), DispatchError> {
        if named.is_empty() || named.len() > GROUP_LIMIT {
            return Err(TOO_LONG);
        }
        let templates: Vec<_> = std::iter::once(question).chain(named).collect();
        for template in &templates {
            check_template(template)?;
        }
        if question.role != TemplateRole::Question {
            return Err(OutcomeMessage("template is not a question template"));
        }
        let is_child = |template: &TemplateKey| matches!(&template.role, TemplateRole::QuestionOutcome(parent) if *parent == question.id);
        if !named.iter().all(is_child) {
            return Err(OutcomeMessage(
                "named outcome template does not have the question template as parent",
            ));
        }
        self.check_new_ids(&templates)?;
        for template in &templates {
            check_keywords(template)?;
        }
        self.templates.extend(
            templates
                .into_iter()
                .map(|template| (template.id.clone(), template.clone())),
        );
        Ok(())
    }

    /// 0x448e3b0.
    fn check_new_ids(&self, templates: &[&TemplateKey]) -> Result<(), DispatchError> {
        let mut seen = BTreeSet::new();
        if templates
            .iter()
            .any(|t| self.templates.contains_key(&t.id) || !seen.insert(&t.id))
        {
            return Err(OutcomeMessage("template already registered"));
        }
        if self.templates.len() + templates.len() > TEMPLATE_LIMIT {
            return Err(OutcomeMessage("limit exceeded"));
        }
        Ok(())
    }
}
