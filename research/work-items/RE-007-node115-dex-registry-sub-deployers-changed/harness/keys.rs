/// Inner 8-variant `hip3Star` sub-action enum (niche bytes `0..=7`, outer ord `15`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StarAction {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}

/// Outer 16-variant (`15` unit + `1` nested `Star(StarAction)` = `23` total)
/// HIP-3 sub-deployer action key enum. Rust niche layout places `Star(0..=7)`
/// in raw bytes `0..=7` while `Ord` sorts the `15` unit variants (`0..=14`,
/// raw bytes `8..=22`) before `Star` (`15`, raw bytes `0..=7`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Hip3DeployActionVariant {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Star(StarAction),
}

