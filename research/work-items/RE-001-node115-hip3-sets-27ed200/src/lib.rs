use alt_state_decode::User;
use serde::Deserialize as De;
use small_map::SmallMap;
use std::{collections::BTreeSet, hint::black_box};

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum StarAction { ModifyApproval, ModifyBackstopLiquidatorApproval, SetReduceOnly, Cancel, CancelAll, Order, SendAsset, SetOracle }
#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub enum Hip3DeployAction {
    RegisterAsset, SetOracle, InsertMarginTable, SetFeeRecipient, HaltTrading, SetMarginTableIds, SetOpenInterestCaps,
    SetFundingMultipliers, SetMarginModes,
    #[serde(alias = "setFeeScale")]
    SetDeployerFees, SetFundingInterestRates, DisableDex, SetPerpAnnotation,
    MigrateDexQuoteToken, SetFundingClamps, Hip3Star(StarAction),
}

type Hip = SmallMap<Hip3DeployAction, BTreeSet<User>>;

#[inline(never)]
pub fn exercise(data: &[u8]) {
    black_box(walk as fn(_));
    drop(black_box(rmp_serde::from_slice::<Hip>(data)));
    if let Ok(text) = std::str::from_utf8(data) {
        drop(black_box(serde_json::from_str::<Hip>(text)));
    }
}

#[inline(never)]
pub fn walk(users: BTreeSet<User>) {
    for user in users {
        black_box(user);
    }
}
