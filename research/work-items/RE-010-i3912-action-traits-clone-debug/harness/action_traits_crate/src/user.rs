//! Small payload enums of users, signers and venue deployers.
//!
//! Each action has its own module, as in the target (`l1/src/action/user_outcome.rs`, `withdraw3.rs`).
//! rustc builds its codegen units from modules, so this decides what LLVM inlines.
use crate::types::DecimalString;
use crate::unvalidated::{Unvalidated, UnvalidatedString};
use crate::validator::CSigner;
use chrono::NaiveDateTime;
use serde::Serialize;

pub use activate_outcome_deployer::*;
pub use agent_enable_dex_abstraction::*;
pub use c_signer::*;
pub use claim_rewards::*;
pub use noop::*;
pub use spot_user::*;
pub use testnet_reassess_fees::*;
pub use user_outcome::*;

pub mod user_outcome {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub struct Outcome(pub u64);

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub struct Question(pub u64);

    #[derive(Serialize, Clone, Debug, PartialEq)]
    #[serde(rename_all = "camelCase")]
    pub enum UserOutcomeAction {
        SplitOutcome {
            outcome: Unvalidated<Outcome>,
            amount: Unvalidated<DecimalString>,
        },
        MergeOutcome {
            outcome: Unvalidated<Outcome>,
            amount: Option<Unvalidated<DecimalString>>,
        },
        MergeQuestion {
            question: Unvalidated<Question>,
            amount: Option<Unvalidated<DecimalString>>,
        },
        NegateOutcome {
            question: Unvalidated<Question>,
            outcome: Unvalidated<Outcome>,
            amount: Unvalidated<DecimalString>,
        },
    }
}

pub mod c_signer {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub struct Time(pub NaiveDateTime);

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub enum CSignerAction {
        #[serde(rename = "unjailSelf")]
        UnjailSelf,
        #[serde(rename = "jailSelf")]
        JailSelf,
        #[serde(rename = "voteJail")]
        VoteJail { signer: CSigner, jail_until: Time },
    }
}

pub mod activate_outcome_deployer {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum ActivateOutcomeDeployerAction {
        Activate { venue_name: UnvalidatedString },
        Deactivate,
    }
}

pub mod spot_user {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    #[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
    pub enum SpotUserAction {
        ToggleSpotDusting { opt_out: bool },
    }
}

pub mod testnet_reassess_fees {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub struct TestnetReassessFeesAction {}
}

pub mod noop {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub struct NoopAction;
}

pub mod claim_rewards {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub struct ClaimRewardsAction;
}

pub mod agent_enable_dex_abstraction {
    use super::*;

    #[derive(Serialize, Clone, Debug, PartialEq)]
    pub struct AgentEnableDexAbstractionAction;
}
