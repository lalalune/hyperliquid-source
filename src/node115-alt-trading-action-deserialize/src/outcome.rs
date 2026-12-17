//! Operations that deploy and settle outcome markets.
use crate::types::{Address, L1Map, Text};
use crate::unvalidated::{Unvalidated, UnvalidatedCollection};
use crate::vote_global::Token;
use serde::Deserialize;
use std::collections::BTreeSet;

/// Names of the two sides of an outcome.
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct SideNames(pub [Text; 2]);

/// One value for each side: names of an outcome, or the tokens of a spot pair.
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct SideMap<T = Text>(pub (T, T));

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct UnvalidatedOutcomeNameAndDescription(pub Text, pub Text);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndOutcomeArgs {
    pub quote_token: Unvalidated<Token>,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub side_names: SideNames,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleOutcomeArgs {
    pub outcome: Unvalidated<Token>,
    pub settle_fraction: Text,
    pub details: Text,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub side_names: SideNames,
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
    StandaloneOutcome { side_names: SideNames },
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
    pub quote_token: Unvalidated<Token>,
    pub question_name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub fallback_name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub named_outcomes: UnvalidatedCollection<Vec<UnvalidatedOutcomeNameAndDescription>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleQuestionArgs {
    pub question: Unvalidated<Token>,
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
        outcome: Unvalidated<Token>,
        description: Text,
    },
    RegisterAndAssociateNamedOutcome {
        question: Unvalidated<Token>,
        args: RegisterTokensAndOutcomeArgs,
    },
    ChangeQuestionDescription {
        question: Unvalidated<Token>,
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
        question: Unvalidated<Token>,
        named_outcome_template_instance: UnvalidatedNamedOutcomeTemplateInstance,
    },
    SetSubDeployers(UnvalidatedCollection<Vec<SetSubDeployerInput>>),
}
