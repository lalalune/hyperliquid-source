//! The Main and Hip3 alternatives of the named `moh` field.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MainOrHip3 {
    Main(Main),
    Hip3(Box<Hip3>),
}

impl Value for MainOrHip3 {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        match variant(c, byte)? {
            "Main" => Ok(Self::Main(Main::read(c, None)?)),
            "Hip3" => Ok(Self::Hip3(Box::new(Hip3::read(c, None)?))),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for MainOrHip3 {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Main(main) => w.record([("Main", main)]),
            Self::Hip3(hip) => w.record([("Hip3", hip.as_ref())]),
        }
    }
}

named_record!(Main {
    asset_to_recent_oi: BTreeMap<u64, Signed> = "asset_to_recent_oi",
    override_max_oi_per_second: BTreeMap<u64, u64> = "override_max_oi_per_second",
    reset_recent_oi_bucket_guard: BucketGuard = "reset_recent_oi_bucket_guard",
    assets_at_open_interest_cap: BTreeSet<u64> = "assets_at_open_interest_cap",
});

named_record!(Hip3 {
    limits: Limits = "limits",
    schema: Schema = "schema",
    state: Hip3State = "state",
    backstop: Backstop = "hip3_backstop_liquidator_state" or Backstop { deposits: SeqMap(Vec::new()) },
    star: Option<StarState> = "ss" or None,
    fees: SeqMap<FeeState, u64> = "df" or SeqMap(Vec::new()),
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits(pub Hip3Limits);

impl Value for Limits {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        record(c, byte).map(Self)
    }
}

impl Encode for Limits {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

named_record!(Schema {
    name: String = "name",
    full_name: String = "full_name",
    deployer: User = "deployer",
    oracle_updater: Option<User> = "oracle_updater",
    fee_recipient: Option<User> = "fee_recipient",
    asset_to_oi_cap: BTreeMap<u64, u64> = "asset_to_oi_cap",
    sub_deployers: BTreeMap<Action, BTreeSet<User>> = "sub_deployers",
});

// Compare the outer variant before any hip3Star subvariant. Even the
// last ordinary action precedes the first star action on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Action {
    Ordinary(Deploy),
    Star(StarAction),
}

impl Value for Action {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        if c.bytes.get(c.at) != Some(&0x81) {
            return Deploy::read(c, byte).map(Self::Ordinary);
        }
        if variant(c, byte)? != "hip3Star" {
            return Err(GuardError::UnknownVariant);
        }
        StarAction::read(c, None).map(Self::Star)
    }
}

impl Encode for Action {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Ordinary(action) => action.encode(w),
            Self::Star(action) => w.record([("hip3Star", action)]),
        }
    }
}

text_enum!(Deploy {
    RegisterAsset = "registerAsset",
    SetOracle = "setOracle",
    InsertMarginTable = "insertMarginTable",
    SetFeeRecipient = "setFeeRecipient",
    HaltTrading = "haltTrading",
    SetMarginTableIds = "setMarginTableIds",
    SetOpenInterestCaps = "setOpenInterestCaps",
    SetFundingMultipliers = "setFundingMultipliers",
    SetMarginModes = "setMarginModes",
    SetDeployerFees = "setDeployerFees",
    SetFundingInterestRates = "setFundingInterestRates",
    DisableDex = "disableDex",
    SetPerpAnnotation = "setPerpAnnotation",
    MigrateDexQuoteToken = "migrateDexQuoteToken",
    SetFundingClamps = "setFundingClamps",
});

text_enum!(StarAction {
    ModifyApproval = "modifyApproval",
    ModifyBackstopLiquidatorApproval = "modifyBackstopLiquidatorApproval",
    SetReduceOnly = "setReduceOnly",
    Cancel = "cancel",
    CancelAll = "cancelAll",
    Order = "order",
    SendAsset = "sendAsset",
    SetOracle = "setOracle",
});

named_record!(Hip3State {
    last_settlement_time: DateTime = "last_settlement_time",
    deploy_time: DateTime = "deploy_time",
    n_reserve_deployments_used: u64 = "n_reserve_deployments_used",
    disabled_state: DisabledState = "disabled_state",
    m: bool = "m",
});

text_enum!(DisabledState {
    Na = "Na",
    UserDisabled = "UserDisabled",
    ValidatorDisabled = "ValidatorDisabled",
    M = "m",
});

named_record!(Backstop {
    deposits: SeqMap<u64> = "user_to_deposit",
});

named_record!(StarState {
    approved: BTreeMap<User, Option<Approval>> = "as" or BTreeMap::new(),
    mes: BTreeMap<u64, u64> = "mes" or BTreeMap::new(),
});

named_record!(Approval {
    r: bool = "r" or false,
    b: bool = "b" or false,
});

named_record!(FeeState {
    fee: Fee = "df",
    last_change: Option<DateTime> = "lct",
});

named_record!(Fee {
    scale: Float = "fs",
    growth: GrowthMode = "gm",
});

text_enum!(GrowthMode {
    Enabled = "enabled",
    Disabled = "disabled",
    Blocked = "blocked",
});
