//! Operations that deploy and settle outcome markets.
use crate::types::Address;
use crate::unvalidated::{Unvalidated, UnvalidatedMap, UnvalidatedSet, UnvalidatedString, UnvalidatedVec};
use crate::vote_global::Token;
use serde::Deserialize;

/// Names of the two sides of an outcome.
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct SideNames(pub [UnvalidatedString; 2]);

/// One value for each side: names of an outcome, or the tokens of a spot pair.
#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct SideMap<T = UnvalidatedString>(pub (T, T));

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct UnvalidatedOutcomeNameAndDescription(pub UnvalidatedString, pub UnvalidatedString);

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
    pub settle_fraction: UnvalidatedString,
    pub details: UnvalidatedString,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub side_names: SideNames,
}

/// Placeholder word of an outcome template.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct UnvalidatedKeyword(pub UnvalidatedString);

#[derive(Deserialize)]
pub struct UnvalidatedKeywordToHint(pub UnvalidatedMap<UnvalidatedKeyword, HintKind>);

#[derive(Deserialize)]
pub struct UnvalidatedKeywordToValue(pub UnvalidatedMap<UnvalidatedKeyword, UnvalidatedString>);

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
    QuestionOutcome { parent: UnvalidatedString },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTemplateArgs {
    pub id: UnvalidatedString,
    pub role: UnvalidatedTemplateRole,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub keyword_to_hint: UnvalidatedKeywordToHint,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedNamedOutcomeTemplateInstance {
    pub id: UnvalidatedString,
    pub keyword_to_value: UnvalidatedKeywordToValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedTemplateInstance {
    pub id: UnvalidatedString,
    pub keyword_to_value: UnvalidatedKeywordToValue,
    pub deployer_fee_scale: UnvalidatedString,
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
    pub named_outcomes: UnvalidatedVec<UnvalidatedOutcomeNameAndDescription>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleQuestionArgs {
    pub question: Unvalidated<Token>,
    pub outcome_settlements: UnvalidatedSet<SettleOutcomeArgs>,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTemplateGroupArgs {
    pub question_template: RegisterTemplateArgs,
    pub named_outcome_templates: UnvalidatedVec<RegisterTemplateArgs>,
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
        description: UnvalidatedString,
    },
    RegisterAndAssociateNamedOutcome {
        question: Unvalidated<Token>,
        args: RegisterTokensAndOutcomeArgs,
    },
    ChangeQuestionDescription {
        question: Unvalidated<Token>,
        description: UnvalidatedString,
    },
    RegisterTemplate(RegisterTemplateArgs),
    RegisterTemplateGroup(RegisterTemplateGroupArgs),
    RegisterStandaloneOutcomeFromTemplate(UnvalidatedTemplateInstance),
    RegisterQuestionFromTemplate {
        question_template_instance: UnvalidatedTemplateInstance,
        named_outcome_template_instances:
            UnvalidatedVec<UnvalidatedNamedOutcomeTemplateInstance>,
    },
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: Unvalidated<Token>,
        named_outcome_template_instance: UnvalidatedNamedOutcomeTemplateInstance,
    },
    SetSubDeployers(UnvalidatedVec<SetSubDeployerInput>),
}
