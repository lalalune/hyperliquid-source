//! Operations that deploy and settle outcome markets.
use crate::types::{Address, Index, L1Map, Text};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutcomeArgs {
    pub quote_token: Index,
    pub name_and_description: (Text, Text),
    pub side_names: (Text, Text),
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutcomeSettlement {
    pub outcome: Index,
    pub settle_fraction: Text,
    pub details: Text,
    pub name_and_description: (Text, Text),
    pub side_names: (Text, Text),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HintKind {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum TemplateRole {
    StandaloneOutcome { side_names: (Text, Text) },
    Question,
    QuestionOutcome { parent: Text },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Template {
    pub id: Text,
    pub role: TemplateRole,
    pub name_and_description: (Text, Text),
    pub keyword_to_hint: L1Map<Text, HintKind>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TemplateInstance {
    pub id: Text,
    pub keyword_to_value: L1Map<Text, Text>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PricedTemplateInstance {
    pub id: Text,
    pub keyword_to_value: L1Map<Text, Text>,
    pub deployer_fee_scale: Text,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SubDeployerVariant {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetSubDeployerInput {
    pub variant: SubDeployerVariant,
    pub user: Address,
    pub allowed: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum OutcomeDeployOperation {
    RegisterTokensAndStandaloneOutcome(OutcomeArgs),
    RegisterTokensAndQuestion {
        quote_token: Index,
        question_name_and_description: (Text, Text),
        fallback_name_and_description: (Text, Text),
        named_outcomes: Vec<(Text, Text)>,
    },
    SettleOutcome(OutcomeSettlement),
    SettleQuestion2 {
        question: Index,
        outcome_settlements: BTreeSet<OutcomeSettlement>,
        name_and_description: (Text, Text),
    },
    ChangeOutcomeDescription {
        outcome: Index,
        description: Text,
    },
    RegisterAndAssociateNamedOutcome {
        question: Index,
        args: OutcomeArgs,
    },
    ChangeQuestionDescription {
        question: Index,
        description: Text,
    },
    RegisterTemplate(Template),
    RegisterTemplateGroup {
        question_template: Template,
        named_outcome_templates: Vec<Template>,
    },
    RegisterStandaloneOutcomeFromTemplate(PricedTemplateInstance),
    RegisterQuestionFromTemplate {
        question_template_instance: PricedTemplateInstance,
        named_outcome_template_instances: Vec<TemplateInstance>,
    },
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: Index,
        named_outcome_template_instance: TemplateInstance,
    },
    SetSubDeployers(Vec<SetSubDeployerInput>),
}
