//! Operations that deploy and settle outcome markets.
use crate::perp::SetSubDeployerInput;
use crate::types::*;
use serde::Deserialize;

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub struct UnvalidatedOutcomeNameAndDescription(pub Text, pub Text);

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndOutcomeArgs {
    pub quote_token: Token,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub side_names: SideNames,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleOutcomeArgs {
    pub outcome: Token,
    pub settle_fraction: Str,
    pub details: Text,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub side_names: SideNames,
}

#[derive(Deserialize)]
pub struct UnvalidatedKeywordToHint(pub UnvalidatedCollection<L1Map<Text, HintKind>>);
#[derive(Deserialize)]
pub struct UnvalidatedKeywordToValue(pub UnvalidatedCollection<L1Map<Text, Text>>);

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
    StandaloneOutcome { side_names: SideNames },
    Question,
    QuestionOutcome { parent: Text },
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTemplateArgs {
    pub id: Str,
    pub role: TemplateRole,
    pub name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub keyword_to_hint: UnvalidatedKeywordToHint,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedNamedOutcomeTemplateInstance {
    pub id: Str,
    pub keyword_to_value: UnvalidatedKeywordToValue,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedTemplateInstance {
    pub id: Str,
    pub keyword_to_value: UnvalidatedKeywordToValue,
    pub deployer_fee_scale: Str,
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
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndQuestionArgs {
    pub quote_token: Token,
    pub question_name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub fallback_name_and_description: UnvalidatedOutcomeNameAndDescription,
    pub named_outcomes: UnvalidatedVec<UnvalidatedOutcomeNameAndDescription>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleQuestionArgs {
    pub question: Token,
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
        outcome: Token,
        description: Text,
    },
    RegisterAndAssociateNamedOutcome {
        question: Token,
        args: RegisterTokensAndOutcomeArgs,
    },
    ChangeQuestionDescription {
        question: Token,
        description: Text,
    },
    RegisterTemplate(RegisterTemplateArgs),
    RegisterTemplateGroup(RegisterTemplateGroupArgs),
    RegisterStandaloneOutcomeFromTemplate(UnvalidatedTemplateInstance),
    RegisterQuestionFromTemplate {
        question_template_instance: UnvalidatedTemplateInstance,
        named_outcome_template_instances: UnvalidatedVec<UnvalidatedNamedOutcomeTemplateInstance>,
    },
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: Token,
        named_outcome_template_instance: UnvalidatedNamedOutcomeTemplateInstance,
    },
    SetSubDeployers(UnvalidatedVec<SetSubDeployerInput<SubDeployerVariant>>),
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum UserOutcomeAction {
    SplitOutcome {
        outcome: Token,
        amount: Str,
    },
    MergeOutcome {
        outcome: Token,
        amount: Option<Str>,
    },
    MergeQuestion {
        question: Token,
        amount: Option<Str>,
    },
    NegateOutcome {
        question: Token,
        outcome: Token,
        amount: Str,
    },
}

#[derive(Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ActivateOutcomeDeployerAction {
    Activate { venue_name: Text },
    Deactivate,
}

#[derive(Deserialize)]
#[serde(
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum SpotUserAction {
    ToggleSpotDusting { opt_out: bool },
}
