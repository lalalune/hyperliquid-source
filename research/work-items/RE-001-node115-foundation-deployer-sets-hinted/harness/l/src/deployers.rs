//! Sub-deployer action maps to user sets, read from MessagePack (second crate copy, hinted capacity).
use crate::{votes::OutcomeSubDeployerActionVariant, L1Map, User};
use std::collections::BTreeSet;

#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3StarSubDeployerVariant { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(serde::Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3SubDeployerActionVariant {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps,
    SetFundingMultipliers, SetMarginModes,
    #[serde(alias = "setFeeScale")]
    SetDeployerFees,
    SetFundingInterestRates, DisableDex, SetPerpAnnotation, MigrateDexQuoteToken, SetFundingClamps,
    Hip3Star(Hip3StarSubDeployerVariant),
}

pub fn run(b: &[u8]) {
    drop(std::hint::black_box(rmp_serde::from_slice::<L1Map<Hip3SubDeployerActionVariant, BTreeSet<User>>>(b)));
    drop(std::hint::black_box(rmp_serde::from_slice::<L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>>>(b)));
}
