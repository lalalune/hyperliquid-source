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
    /// Stand-in: with a plain `bool` rustc copies the 22-byte row in one move, the node copies it in three.
    pub allowed: Option<bool>,
}

crate::filler!(filler);
crate::user!(user);
