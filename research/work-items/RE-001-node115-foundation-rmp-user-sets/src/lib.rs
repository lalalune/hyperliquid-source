use alt_state_decode::{
    agents::MultiSigSigners, votes::OutcomeSubDeployerActionVariant, L1Map, User, ValidatorState,
};
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3StarSubDeployerVariant {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}
#[derive(Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3SubDeployerActionVariant {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    #[serde(alias = "setFeeScale")]
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Hip3Star(Hip3StarSubDeployerVariant),
}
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
consumers!(outcome, OutcomeSubDeployerActionVariant, BTreeSet<User>);
consumers!(hip3, Hip3SubDeployerActionVariant, BTreeSet<User>);
consumers!(multi, User, MultiSigSigners);
consumers!(val, User, ValidatorState);
