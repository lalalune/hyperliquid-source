use alt_state_decode::{
    votes::OutcomeSubDeployerActionVariant, Address, Hash32, L1Map, Proposal, Time, User,
};
macro_rules! consumers {
    ($name:ident, $key:ty, $value:ty) => {
        pub mod $name {
            use super::*;
            pub type Row = ($key, $value);

            pub fn append(rows: &mut Vec<Row>, row: Row) {
                rows.push(row)
            }

            pub fn collect(rows: Vec<Row>) -> Option<L1Map<$key, $value>> {
                L1Map::from_unique_rows(rows)
            }
        }
    };
}
use serde::Deserialize;
use std::collections::BTreeSet;
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct OutcomeDeployer(pub Address);
#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct L1TxHash(pub Hash32);

#[derive(Deserialize)]
pub struct DeployerState {
    pub at: Time,
    pub ndo: u64,
    pub vnm: String,
    pub a: bool,
    #[serde(default)]
    pub sd: L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>>,
}
consumers!(deployer, OutcomeDeployer, DeployerState);
consumers!(proposal, L1TxHash, Proposal);
use alt_state_decode::{CValidator, CValidatorStakes, Round, UserUsd, ValueState};
#[derive(serde::Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct BridgeValidator(pub Hash32);
pub type Votes = ValueState<BridgeValidator, CValidator, ()>;
consumers!(vote, UserUsd, Votes);
consumers!(stakes, Round, CValidatorStakes);
