#![forbid(unsafe_code)]
#![allow(dead_code)]
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum NodeInfoRequest {
    FileSnapshot { request: String, out_path: String, include_height_in_output: bool },
    ActiveAssetData { user: [u8; 20] },
    ApprovedBuilders { user: [u8; 20] },
    Aqav2InterestHistory { user: [u8; 20] },
    BoleReserveState { user: [u8; 20] },
    BoleUserState { user: [u8; 20] },
    ClearinghouseState { user: [u8; 20] },
    Delegations { user: [u8; 20] },
    DelegatorSummary { user: [u8; 20] },
    ExtraAgents { user: [u8; 20] },
    FrontendOpenOrders { user: [u8; 20] },
    LeadingVaults { user: [u8; 20] },
    MarginTable { user: [u8; 20] },
    MaxBuilderFee { user: [u8; 20] },
    Meta { user: [u8; 20] },
    OpenOrders { user: [u8; 20] },
    OutcomeDeployerLimits { user: [u8; 20] },
    PerpAnnotation { user: [u8; 20] },
    PerpDexLimits { user: [u8; 20] },
    PerpDexStatus { user: [u8; 20] },
    PerpsAtOpenInterestCap { user: [u8; 20] },
    SettledOutcome { user: [u8; 20] },
    SettledQuestion { user: [u8; 20] },
    SpotClearinghouseState { user: [u8; 20] },
    SpotDeployState { user: [u8; 20] },
    SpotMeta { user: [u8; 20] },
    SubAccounts { user: [u8; 20] },
    SubAccounts2 { user: [u8; 20] },
    TokenAnnotation { user: [u8; 20] },
    UserAbstraction { user: [u8; 20] },
    UserDexAbstraction { user: [u8; 20] },
    UserFees { user: [u8; 20] },
    UserRateLimit { user: [u8; 20] },
    UserRole { user: [u8; 20] },
    UserStarState { user: [u8; 20] },
    UserToMultiSigSigners { user: [u8; 20] },
    UserVaultEquities { user: [u8; 20] },
    VaultSummaries { user: [u8; 20] },
    Votes { user: [u8; 20] },
    WebData2 { user: [u8; 20] },
    WebData3 { user: [u8; 20] },
    UnitPlaceholder0,
    UnitPlaceholder1,
    UnitPlaceholder2,
    UnitPlaceholder3,
    UnitPlaceholder4,
    UnitPlaceholder5,
    UnitPlaceholder6,
    UnitPlaceholder7,
    UnitPlaceholder8,
    UnitPlaceholder9,
    UnitPlaceholder10,
    UnitPlaceholder11,
    UnitPlaceholder12,
    UnitPlaceholder13,
}

#[inline(never)]
pub fn parse(s: &str) -> usize {
    match serde_json::from_str::<NodeInfoRequest>(s) {
        Ok(r) => std::mem::size_of_val(&r) + (std::mem::discriminant(&r) == std::mem::discriminant(&NodeInfoRequest::UnitPlaceholder0)) as usize,
        Err(_) => 0,
    }
}
