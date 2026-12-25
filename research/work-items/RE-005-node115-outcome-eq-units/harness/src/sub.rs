//! Sub-deployer rows of an outcome deployment.
use base_types::Address;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum SubDeployerVariant {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SetSubDeployerInput {
    pub variant: SubDeployerVariant,
    pub user: Address,
    pub allowed: bool,
}

crate::filler!(filler);
crate::user!(user);
