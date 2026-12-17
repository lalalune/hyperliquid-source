//! Structs and enum variants, found from their MessagePack readers. A module states the address
//! of its reader. Fields typed `Quantity`, `Map`, `List` and `Wrap` state the reader that #115
//! calls for them. `New` is a newtype whose name #115 does not keep. Variants named `V` and a
//! number only hold a place: the tags of the variants are those in #115.
use crate::stand_ins::*;
use serde::Deserialize;
use std::{collections::BTreeSet, num::*};

#[derive(Deserialize, Default)]
pub struct Address(pub Hash<20>);
#[derive(Deserialize, Default)]
pub struct Decibps(pub u64);
#[derive(Deserialize, Default)]
pub struct Nonce(pub u64);
#[derive(Deserialize, Default)]
pub struct Outcome(pub usize);
#[derive(Deserialize, Default)]
pub struct SettledOutcome(pub usize);
#[derive(Deserialize, Default)]
pub struct UnvalidatedString(pub String);
#[derive(Deserialize, Default)]
pub struct User(pub Hash<20>);
/// A unit enum with 3 variants.
#[derive(Deserialize, Clone, Copy, Default)]
pub enum E3 { #[default] A0, A1, A2 }
/// A unit enum with 4 variants.
#[derive(Deserialize, Clone, Copy, Default)]
pub enum E4 { #[default] A0, A1, A2, A3 }
/// A unit enum with 5 variants.
#[derive(Deserialize, Clone, Copy, Default)]
pub enum E5 { #[default] A0, A1, A2, A3, A4 }
#[derive(Deserialize, Default)]
pub struct Unvalidated<T>(pub T);

/// A field type only: its own reader is not matched here.
pub mod at_190be40 {
    use super::*;
    #[derive(Deserialize)]
    pub struct GasAuctionChangeParams {
        pub m: u64,
        pub s: Option<u64>,
        pub d: Option<NonZeroU64>,
        pub i: Option<NonZeroU64>,
    }
}

pub mod at_1934080 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct EvmEscrowLimits {
        pub n: usize,
        pub m: Unvalidated<NonZeroU64>,
    }
}

pub mod at_19968d0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct DeployerState {
        pub at: Time,
        pub ndo: usize,
        pub vnm: String,
        pub a: bool,
        #[serde(default)]
        pub sd: New<Map<InlineMap<DWords<3>>, 0x19f0340>>,
    }
}

pub mod at_19b50a0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct QuestionSpec {
        pub N: String,
        pub D: String,
        pub u: Outcome,
        pub o: List<Tree, 0x196ff20>,
        #[serde(default)]
        pub so: List<Tree, 0x1ab8ba0>,
    }
}

pub mod at_1a05030 {
    use super::*;
    #[derive(Deserialize)]
    pub struct MarginTableSerde {
        pub description: String,
        pub margin_tiers: List<Vec<[u8; 24]>, 0x1b525f0>,
        #[serde(default)]
        pub collateral_token: New<usize>,
    }
}

pub mod at_1a34f80 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct RegisterAssetRequest2 {
        pub coin: New<New<New<New<String>>>>,
        pub szDecimals: u8,
        pub oraclePx: Unvalidated<String>,
        pub marginTableId: Unvalidated<NonZeroU32>,
        pub marginMode: New<New<Wrap<E3, 0x17b2c60>>>,
    }
}

pub mod at_1a44d90 {
    use super::*;
    #[derive(Deserialize)]
    pub struct EpochState {
        pub validator_states: Map<InlineMap<Dropped<103>>, 0x19861b0>,
        #[serde(default)]
        pub start_time: New<Time>,
    }
}

pub mod at_1a62250 {
    use super::*;
    #[derive(Deserialize)]
    pub struct UserAndNonce {
        #[serde(alias = "user")]
        pub u: New<Hash<20>>,
        #[serde(alias = "nonce")]
        pub n: Nonce,
    }
}

pub mod at_1a7a660 {
    use super::*;
    #[derive(Deserialize)]
    pub struct RawMarginTable {
        pub description: String,
        pub marginTiers: New<List<Vec<[u8; 16]>, 0x1b84280>>,
    }
}

pub mod at_1afe870 {
    use super::*;
    #[derive(Deserialize)]
    pub struct SubAccount {
        #[serde(alias = "name")]
        pub n: String,
        #[serde(alias = "sub_account_user")]
        pub s: User,
        #[serde(alias = "master")]
        pub m: User,
    }
}

pub mod at_1b158c0 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct OrderBuilderInfo {
        pub b: New<Hash<20>>,
        pub f: New<u64>,
        #[serde(default)]
        pub s: List<Vec<[u64; 4]>, 0x1b082c0>,
    }
}

pub mod at_1b409c0 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct SubBuilder {
        pub b: New<Hash<20>>,
        pub s: Decibps,
    }
}

pub mod at_1b88bf0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct SettledQuestionSpec {
        pub N: String,
        pub D: String,
        pub u: SettledOutcome,
        pub o: List<Tree, 0x1ab8ba0>,
    }
}

pub mod at_1b9b820 {
    use super::*;
    #[derive(Deserialize)]
    pub struct PendingWithdrawals {
        pub queue: Map<InlineMap<Dropped<39>>, 0x1962530>,
        pub user_to_total_withdrawal: Map<TreeMap<[u8; 40]>, 0x1ab6d30>,
    }
}

/// A field type only: its own reader is not matched here.
pub mod at_1ba3890 {
    use super::*;
    #[derive(Deserialize)]
    pub struct RegisterTokensAndOutcomeArgs {
        pub quoteToken: usize,
        pub nameAndDescription: Wrap<(String, String), 0x19119f0>,
        pub sideNames: Wrap<[String; 2], 0x17cc4d0>,
    }
}

pub mod at_1bafad0 {
    use super::*;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub struct BoleAction {
        pub operation: New<New<Wrap<E4, 0x17b16c0>>>,
        pub token: New<usize>,
        pub amount: Option<New<String>>,
    }
}

pub mod at_1c25cd0 {
    use super::*;
    #[derive(Deserialize)]
    pub struct OutcomeSideSpec {
        pub t: New<usize>,
        pub n: String,
    }
}

pub mod at_1c49f40 {
    use super::*;
    #[derive(Deserialize)]
    pub struct ReceiptWire {
        pub tx_type: Wrap<E5, 0x17b3720>,
        pub success: bool,
        pub cumulative_gas_used: u64,
        pub logs: List<Vec<DWords<10>>, 0x1ae5af0>,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum GossipPriorityGasAuctionChange {
    /// Reader 0x1a12480.
    EnableAndRestart {
        #[serde(alias = "n_open_positions")]
        n: NonZeroU64,
        #[serde(alias = "perp_to_position")]
        p: at_190be40::GasAuctionChangeParams,
    },
    #[serde(skip)]
    V1,
}

#[derive(Deserialize)]
pub enum OutcomeDeployOperation {
    #[serde(skip)]
    V0,
    #[serde(skip)]
    V1(String, [u64; 19]),
    #[serde(skip)]
    V2(Owned<2>),
    #[serde(skip)]
    V3,
    /// Reader 0x19b1410.
    ChangeOutcomeDescription {
        outcome: New<usize>,
        description: UnvalidatedString,
    },
    /// Reader 0x1c484f0.
    RegisterAndAssociateNamedOutcome {
        question: New<usize>,
        args: at_1ba3890::RegisterTokensAndOutcomeArgs,
    },
    /// Reader 0x19432f0.
    ChangeQuestionDescription {
        question: usize,
        description: UnvalidatedString,
    },
    #[serde(skip)]
    V7,
    #[serde(skip)]
    V8(Owned<2>),
    #[serde(skip)]
    V9,
    #[serde(skip)]
    RegisterQuestionFromTemplate_,
    #[serde(skip)]
    RegisterAndAssociateNamedOutcomeFromTemplate_,
    #[serde(skip)]
    V12,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum SetBole {
    #[serde(skip)]
    V0(Tag, [u64; 29]),
    #[serde(skip)]
    V1(Owned<0>),
    #[serde(skip)]
    V2,
    #[serde(skip)]
    V3(Owned<1>),
    #[serde(skip)]
    V4,
    /// Reader 0x1ab2bc0.
    BackstopLiquidatorTokenParams {
        t: usize,
        p: Option<String>,
        P: Option<String>,
        c: Option<New<New<u64>>>,
    },
    #[serde(skip)]
    V6(Owned<2>),
    #[serde(skip)]
    V7,
    #[serde(skip)]
    V8(Owned<3>),
    #[serde(skip)]
    V9,
    /// Reader 0x1a29e50.
    TestnetAction {
        u: New<New<New<Hash<20>>>>,
        a: at_1bafad0::BoleAction,
    },
    #[serde(skip)]
    V11(Owned<4>),
    #[serde(skip)]
    V12,
    #[serde(skip)]
    V13(Owned<5>),
    #[serde(skip)]
    V14,
    #[serde(skip)]
    V15,
    #[serde(skip)]
    V16,
    #[serde(skip)]
    V17,
    /// Reader 0x1b99ea0.
    Adl {
        t: usize,
        w: Unvalidated<u64>,
    },
    /// Reader 0x193e520.
    ResetIndex {
        t: usize,
        s: bool,
    },
}

#[derive(Deserialize)]
pub enum SetUsdcRouting {
    #[serde(skip)]
    V0,
    /// Reader 0x19c0bd0.
    PreferCctp {
        i: u64,
        a: Unvalidated<u64>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ValidatorL1VoteAction {
    #[serde(skip)]
    V0,
    #[serde(skip)]
    V1(String, [u64; 19]),
    #[serde(skip)]
    V2(Owned<2>),
    #[serde(skip)]
    V3,
    #[serde(skip)]
    V4,
    #[serde(skip)]
    V5(Owned<5>),
    #[serde(skip)]
    V6,
    #[serde(skip)]
    V7,
    #[serde(skip)]
    V8(Owned<2>),
    #[serde(skip)]
    V9,
    #[serde(skip)]
    V10,
    #[serde(skip)]
    V11(Owned<5>),
    #[serde(skip)]
    V12,
    #[serde(skip)]
    V13,
    #[serde(skip)]
    V14(Owned<2>),
    #[serde(skip)]
    V15,
    #[serde(skip)]
    V16,
    #[serde(skip)]
    V17(Owned<5>),
    #[serde(skip)]
    V18,
    /// Reader 0x1afb620.
    ModifyAqav2 {
        token: New<usize>,
        technicalStaker: User,
        treasuryStaker: User,
        treasuryEvmAddress: Address,
        evmRebalanceContract: Address,
    },
}

#[derive(Deserialize)]
pub enum VoteGlobalAction {
    #[serde(skip)]
    V0(Tag, [u64; 29]),
    #[serde(skip)]
    V1(Owned<0>),
    #[serde(skip)]
    V2,
    #[serde(skip)]
    V3,
    #[serde(skip)]
    V4,
    #[serde(skip)]
    V5,
    #[serde(skip)]
    V6,
    #[serde(skip)]
    V7,
    #[serde(skip)]
    V8,
    #[serde(skip)]
    V9,
    #[serde(skip)]
    V10,
    #[serde(skip)]
    V11,
    #[serde(skip)]
    V12,
    #[serde(skip)]
    V13,
    #[serde(skip)]
    V14,
    #[serde(skip)]
    V15,
    #[serde(skip)]
    V16,
    #[serde(skip)]
    V17,
    #[serde(skip)]
    V18,
    #[serde(skip)]
    V19,
    #[serde(skip)]
    V20(Owned<1>),
    #[serde(skip)]
    V21,
    #[serde(skip)]
    V22,
    #[serde(skip)]
    V23,
    #[serde(skip)]
    V24,
    #[serde(skip)]
    V25,
    #[serde(skip)]
    V26,
    #[serde(skip)]
    V27,
    #[serde(skip)]
    V28,
    #[serde(skip)]
    V29,
    #[serde(skip)]
    V30,
    #[serde(skip)]
    V31,
    #[serde(skip)]
    V32,
    #[serde(skip)]
    V33,
    #[serde(skip)]
    V34,
    #[serde(skip)]
    V35,
    #[serde(skip)]
    V36,
    #[serde(skip)]
    V37,
    #[serde(skip)]
    V38,
    #[serde(skip)]
    V39(Owned<2>),
    #[serde(skip)]
    V40,
    #[serde(skip)]
    V41,
    #[serde(skip)]
    V42,
    #[serde(skip)]
    V43,
    #[serde(skip)]
    V44,
    #[serde(skip)]
    V45,
    #[serde(skip)]
    V46,
    #[serde(skip)]
    V47,
    #[serde(skip)]
    V48,
    #[serde(skip)]
    V49,
    #[serde(skip)]
    V50,
    #[serde(skip)]
    V51,
    #[serde(skip)]
    V52,
    /// Reader 0x1a95fa0.
    HaltPerpTrading {
        a: New<u32>,
        i: bool,
    },
    #[serde(skip)]
    V54,
    /// Reader 0x1c4d220.
    ModifyReferrer {
        c: String,
        n: Option<New<usize>>,
        u: New<Hash<20>>,
    },
    /// Reader 0x19a2810.
    ModifyNonCirculatingSupply {
        t: New<usize>,
        a: New<List<Vec<[u8; 20]>, 0x196cb10>>,
        r: New<List<Vec<[u8; 20]>, 0x196cb10>>,
    },
    #[serde(skip)]
    V57,
    /// Reader 0x18fc810.
    ModifyCStakingPeriods {
        s: Option<New<NonZeroU64>>,
        j: Option<Unvalidated<NonZeroU64>>,
    },
    #[serde(skip)]
    V59,
    #[serde(skip)]
    V60,
    #[serde(skip)]
    V61,
    /// Reader 0x18db750.
    SetReserveAccumulator {
        o: New<u64>,
        d: Unvalidated<String>,
        m: Unvalidated<String>,
    },
    /// Reader 0x1c51440.
    UnjailSigner {
        s: New<Hash<20>>,
    },
    #[serde(skip)]
    V64(Owned<3>),
    #[serde(skip)]
    V65,
    #[serde(skip)]
    V66,
    #[serde(skip)]
    V67,
    #[serde(skip)]
    V68,
    #[serde(skip)]
    V69,
    #[serde(skip)]
    V70,
    #[serde(skip)]
    V71,
    #[serde(skip)]
    V72,
    #[serde(skip)]
    V73,
    #[serde(skip)]
    V74,
    /// Reader 0x18cb8a0.
    SetEvmBlockDuration {
        i: bool,
        s: Unvalidated<NonZeroU64>,
    },
    /// Reader 0x1b54550.
    SetEvmPrecompileEnabled {
        a: New<Hash<20>>,
        e: bool,
    },
    #[serde(skip)]
    V77,
    #[serde(skip)]
    V78,
    #[serde(skip)]
    V79,
    #[serde(skip)]
    V80,
    /// Reader 0x1a3e0a0.
    EnableQuoteToken {
        t: usize,
        a: bool,
    },
    #[serde(skip)]
    V82,
    #[serde(skip)]
    V83,
    #[serde(skip)]
    V84,
    /// Reader 0x1a97400.
    SetPerpDexOpenInterestSzCapPerPerp {
        d: Option<String>,
        o: Unvalidated<u64>,
    },
    /// Reader 0x1a6ee60.
    SetPerpDexOpenInterestCap {
        d: Option<String>,
        o: Unvalidated<u64>,
    },
    /// Reader 0x1ab9c70.
    SetPerpDexDailyPxRange {
        d: Option<String>,
        r: Unvalidated<NonZeroU64>,
    },
    /// Reader 0x1bc14f0.
    SetPerpDexMaxNUsersWithPositions {
        d: Option<String>,
        m: Unvalidated<usize>,
    },
    #[serde(skip)]
    V89,
    #[serde(skip)]
    V90(Owned<4>),
    #[serde(skip)]
    V91,
    /// Reader 0x1bcfb40.
    SetCoreWriterActionEnabled {
        v: u8,
        a: Unvalidated<u64>,
        e: bool,
    },
    #[serde(skip)]
    V93,
    #[serde(skip)]
    V94,
    #[serde(skip)]
    V95,
    #[serde(skip)]
    V96,
    #[serde(skip)]
    V97,
    #[serde(skip)]
    V98,
    #[serde(skip)]
    V99,
    #[serde(skip)]
    V100,
    /// Reader 0x1ae7580.
    SetOutcomeFeeScale {
        scale: New<New<String>>,
    },
    #[serde(skip)]
    V102,
    #[serde(skip)]
    V103,
    #[serde(skip)]
    V104,
    #[serde(skip)]
    V105,
    #[serde(skip)]
    V106,
    #[serde(skip)]
    V107,
    #[serde(skip)]
    V108,
    #[serde(skip)]
    V109,
    /// Reader 0x1c132f0.
    SetOutcomeConstants {
        mti: Option<Unvalidated<usize>>,
        mdo: Option<Unvalidated<usize>>,
        mdod: Option<Unvalidated<usize>>,
        mnd: Option<Unvalidated<usize>>,
        mao: Option<Unvalidated<usize>>,
        mnao: Option<Unvalidated<usize>>,
        mnaq: Option<Unvalidated<usize>>,
        den: Option<bool>,
    },
    #[serde(skip)]
    V111,
    #[serde(skip)]
    V112(Owned<5>),
    #[serde(skip)]
    V113,
    #[serde(skip)]
    V114,
    #[serde(skip)]
    V115,
    #[serde(skip)]
    V116,
    /// Reader 0x1b6fc50.
    SetL1HashAdditionalRequirements {
        t: New<New<New<String>>>,
    },
    /// Reader 0x199ba30.
    SetFinishedDepositVotePruneDuration {
        t: New<New<New<String>>>,
    },
    #[serde(skip)]
    V119,
    #[serde(skip)]
    V120,
    #[serde(skip)]
    V121,
    #[serde(skip)]
    V122,
    #[serde(skip)]
    V123,
    #[serde(skip)]
    V124,
    /// Reader 0x1c34ac0.
    SetAqav2InterestEnabled {
        t: usize,
        e: bool,
    },
    #[serde(skip)]
    V126,
    #[serde(skip)]
    V127,
    #[serde(skip)]
    V128,
    #[serde(skip)]
    V129,
    #[serde(skip)]
    V130,
    #[serde(skip)]
    V131,
    #[serde(skip)]
    V132,
    #[serde(skip)]
    V133,
}
