//! Operations that deploy and settle outcome markets.
use crate::types::{Address, Index, L1Map, Text};
use crate::unvalidated::UnvalidatedCollection;
use serde::Serialize;
use std::collections::BTreeSet;

/// One value for each side: names of an outcome, or the tokens of a spot pair.
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Clone, Debug)]
pub struct SideMap<T = Text>(pub (T, T));

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeArgs {
    pub quote_token: Index,
    pub name_and_description: (Text, Text),
    pub side_names: SideMap,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeSettlement {
    pub outcome: Index,
    pub settle_fraction: Text,
    pub details: Text,
    pub name_and_description: (Text, Text),
    pub side_names: SideMap,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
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

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum UnvalidatedTemplateRole {
    StandaloneOutcome { side_names: SideMap },
    Question,
    QuestionOutcome { parent: Text },
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub id: Text,
    pub role: UnvalidatedTemplateRole,
    pub name_and_description: (Text, Text),
    pub keyword_to_hint: UnvalidatedCollection<L1Map<Text, HintKind>>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct TemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct PricedTemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
    pub deployer_fee_scale: Text,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum SubDeployerVariant {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct SetSubDeployerInput {
    pub variant: SubDeployerVariant,
    pub user: Address,
    pub allowed: bool,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndQuestion {
    pub quote_token: Index,
    pub question_name_and_description: (Text, Text),
    pub fallback_name_and_description: (Text, Text),
    pub named_outcomes: UnvalidatedCollection<Vec<(Text, Text)>>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SettleQuestion2 {
    pub question: Index,
    pub outcome_settlements: UnvalidatedCollection<BTreeSet<OutcomeSettlement>>,
    pub name_and_description: (Text, Text),
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTemplateGroup {
    pub question_template: Template,
    pub named_outcome_templates: UnvalidatedCollection<Vec<Template>>,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum OutcomeDeployOperation {
    RegisterTokensAndStandaloneOutcome(OutcomeArgs),
    RegisterTokensAndQuestion(RegisterTokensAndQuestion),
    SettleOutcome(OutcomeSettlement),
    SettleQuestion2(SettleQuestion2),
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
    RegisterTemplateGroup(RegisterTemplateGroup),
    RegisterStandaloneOutcomeFromTemplate(PricedTemplateInstance),
    RegisterQuestionFromTemplate {
        question_template_instance: PricedTemplateInstance,
        named_outcome_template_instances: UnvalidatedCollection<Vec<TemplateInstance>>,
    },
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: Index,
        named_outcome_template_instance: TemplateInstance,
    },
    SetSubDeployers(UnvalidatedCollection<Vec<SetSubDeployerInput>>),
}
