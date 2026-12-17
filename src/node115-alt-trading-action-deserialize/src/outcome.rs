//! Operations that deploy and settle outcome markets.
use crate::types::{Address, Index, L1Map, Text};
use crate::unvalidated::UnvalidatedCollection;
use serde::Deserialize;
use std::collections::BTreeSet;

/// One value for each side: names of an outcome, or the tokens of a spot pair.
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct SideMap<T = Text>(pub (T, T));

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct UnvalidatedOutcomeNameAndDescription(pub Text, pub Text);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndOutcomeArgs {
    pub quote_token: Index,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub side_names: SideMap,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleOutcomeArgs {
    pub outcome: Index,
    pub settle_fraction: Text,
    pub details: Text,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub side_names: SideMap,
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
pub enum UnvalidatedTemplateRole {
    StandaloneOutcome { side_names: SideMap },
    Question,
    QuestionOutcome { parent: Text },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTemplateArgs {
    pub id: Text,
    pub role: UnvalidatedTemplateRole,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub keyword_to_hint: UnvalidatedCollection<L1Map<Text, HintKind>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedNamedOutcomeTemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedTemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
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
pub struct SetSubDeployerInput {
    pub variant: SubDeployerVariant,
    pub user: Address,
    pub allowed: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndQuestionArgs {
    pub quote_token: Index,
    pub question_name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub fallback_name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub named_outcomes: UnvalidatedCollection<Vec<UnvalidatedOutcomeNameAndDescription>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleQuestionArgs {
    pub question: Index,
    pub outcome_settlements: UnvalidatedCollection<BTreeSet<SettleOutcomeArgs>>,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTemplateGroupArgs {
    pub question_template: RegisterTemplateArgs,
    pub named_outcome_templates: UnvalidatedCollection<Vec<RegisterTemplateArgs>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum OutcomeDeployOperation {
    RegisterTokensAndStandaloneOutcome(RegisterTokensAndOutcomeArgs),
    RegisterTokensAndQuestion(RegisterTokensAndQuestionArgs),
    SettleOutcome(SettleOutcomeArgs),
    SettleQuestion2(SettleQuestionArgs),
    ChangeOutcomeDescription {
        outcome: Index,
        description: Text,
    },
    RegisterAndAssociateNamedOutcome {
        question: Index,
        args: RegisterTokensAndOutcomeArgs,
    },
    ChangeQuestionDescription {
        question: Index,
        description: Text,
    },
    RegisterTemplate(RegisterTemplateArgs),
    RegisterTemplateGroup(RegisterTemplateGroupArgs),
    RegisterStandaloneOutcomeFromTemplate(UnvalidatedTemplateInstance),
    RegisterQuestionFromTemplate {
        question_template_instance: UnvalidatedTemplateInstance,
        named_outcome_template_instances:
            UnvalidatedCollection<Vec<UnvalidatedNamedOutcomeTemplateInstance>>,
    },
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: Index,
        named_outcome_template_instance: UnvalidatedNamedOutcomeTemplateInstance,
    },
    SetSubDeployers(UnvalidatedCollection<Vec<SetSubDeployerInput>>),
}
