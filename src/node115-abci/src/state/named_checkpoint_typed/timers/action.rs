//! Internally tagged values within a delayed action. Only the named spelling
//! is handled here. A subset of the nested deployment and vote enums is
//! supported. Each accepted variant has its own typed payload.

use super::super::super::state_guards::body;
use super::super::super::state_scalars::Token as WireToken;
use super::{
    Cursor, DateTime, Encode, GuardError, Keys, ScalarError, SignedAmount, Unexpected, User,
    UserMap, Value, Writer, marker, named_record, octet, refuse_byte, text, wire,
};
use node115_chain_name_codec::ChainName;
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

// Some actions flatten a second, externally tagged operation immediately
// after "type". Others put that operation under an additional field.
trait Entry: Sized {
    fn read_entry(c: &mut Cursor<'_>) -> Result<Self, GuardError>;
    fn write_entry(&self, w: &mut Writer<'_>) -> wire::Result;
}

macro_rules! operations {
    ($name:ident { $($key:literal => $variant:ident($payload:ty),)* }) => {
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub enum $name { $($variant($payload),)* }

        impl Entry for $name {
            fn read_entry(c: &mut Cursor<'_>) -> Result<Self, GuardError> {
                match text(c)? {
                    $($key => Ok(Self::$variant(<$payload>::read(c, None)?)),)*
                    _ => Err(GuardError::UnknownVariant),
                }
            }
            fn write_entry(&self, w: &mut Writer<'_>) -> wire::Result {
                match self {
                    $(Self::$variant(value) => {
                        w.text($key)?;
                        value.encode(w)
                    },)*
                }
            }
        }
        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                marker(c, 0x81)?;
                Self::read_entry(c)
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.map(1)?;
                self.write_entry(w)
            }
        }
    };
}

macro_rules! labels {
    ($name:ident { $($key:literal => $variant:ident,)* }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name { $($variant,)* }
        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                match text(c)? {
                    $($key => Ok(Self::$variant),)*
                    _ => Err(GuardError::UnknownVariant),
                }
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.text(match self { $(Self::$variant => $key,)* })
            }
        }
    };
}

macro_rules! small_number {
    ($name:ident, $ty:ty) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
        pub struct $name(pub $ty);
        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                let n = u64::read(c, byte)?;
                <$ty>::try_from(n)
                    .map(Self)
                    .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(n)).into())
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                u64::from(self.0).encode(w)
            }
        }
    };
}

small_number!(Asset, u32);
small_number!(ChainId, u32);
small_number!(Byte, u8);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Nil;

impl Value for Nil {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0xc0)?;
        Ok(Self)
    }
}

impl Encode for Nil {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.nil()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Chain(pub ChainName);

impl Value for Chain {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        ChainName::read(c, byte).map(Self)
    }
}

impl Encode for Chain {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.text(self.0.name())
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn hex<const N: usize>(value: &str, fixed: bool) -> Result<[u8; N], GuardError> {
    let digits = value
        .strip_prefix("0x")
        .ok_or(GuardError::HexLength)?
        .as_bytes();
    if digits.is_empty() || digits.len() > N * 2 || (fixed && digits.len() != N * 2) {
        return Err(GuardError::HexLength);
    }
    let mut bytes = [0; N];
    for (i, &digit) in digits.iter().rev().enumerate() {
        let n = HEX
            .iter()
            .position(|&ch| ch == digit)
            .ok_or(GuardError::HexChar(digit as char, digits.len() - 1 - i))?;
        bytes[N - 1 - i / 2] |= (n as u8) << (4 * (i % 2));
    }
    Ok(bytes)
}

fn encode_hex(bytes: &[u8], fixed: bool) -> String {
    let mut value = String::from("0x");
    for &b in bytes {
        for nibble in [b >> 4, b & 15] {
            if fixed || value.len() > 2 || nibble != 0 {
                value.push(HEX[nibble as usize] as char);
            }
        }
    }
    if value.len() == 2 {
        value.push('0');
    }
    value
}

macro_rules! hex_type {
    ($name:ident,$n:literal,$fixed:literal) => {
        #[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
        pub struct $name(pub [u8; $n]);
        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                hex(text(c)?, $fixed).map(Self)
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.text(&encode_hex(&self.0, $fixed))
            }
        }
    };
}

hex_type!(Cloid, 16, true);
hex_type!(Hash, 32, true);
hex_type!(Uint256, 32, false);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EvmBytes(pub Vec<u8>);

impl Value for EvmBytes {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let (m, token) = c.token()?;
        if !matches!(token, WireToken::Bin) {
            return Err(ScalarError::Marker(m).into());
        }
        Ok(Self(body(c, m)?.to_vec()))
    }
}

impl Encode for EvmBytes {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let n = u32::try_from(self.0.len()).map_err(|_| ())?;
        match n {
            0..=255 => w.0.extend_from_slice(&[0xc4, n as u8]),
            256..=65535 => {
                w.0.push(0xc5);
                w.0.extend_from_slice(&(n as u16).to_be_bytes());
            }
            _ => {
                w.0.push(0xc6);
                w.0.extend_from_slice(&n.to_be_bytes());
            }
        }
        w.0.extend_from_slice(&self.0);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidatorBytes(pub [u8; 32]);

impl Value for ValidatorBytes {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0xdc)?;
        if c.be(2)? != 32 {
            return Err(GuardError::SliceLength);
        }
        let mut data = [0; 32];
        for b in &mut data {
            *b = octet(c)?;
        }
        Ok(Self(data))
    }
}

impl Encode for ValidatorBytes {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.map(u64::from).encode(w)
    }
}

named_record!(Signature {
    r: Uint256 = "r",
    s: Uint256 = "s",
    v: Byte = "v",
});

named_record!(ValidatorSignature {
    r_bytes: ValidatorBytes = "R_bytes",
    s_bytes: ValidatorBytes = "s_bytes",
});

/// One canonical power-validator-signer string, ordered by those three fields.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ValidatorProfile {
    pub power: u64,
    pub validator: User,
    pub signer: User,
}

impl Value for ValidatorProfile {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let mut parts = text(c)?.split('-');
        let mut next = || parts.next().ok_or(GuardError::SliceLength);
        let power = next()?.parse().map_err(|_| GuardError::UnknownVariant)?;
        let validator = User(hex(next()?, true)?);
        let signer = User(hex(next()?, true)?);
        if parts.next().is_some() {
            return Err(GuardError::SliceLength);
        }
        Ok(Self {
            power,
            validator,
            signer,
        })
    }
}

impl Encode for ValidatorProfile {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.text(&format!(
            "{}-{}-{}",
            self.power,
            encode_hex(&self.validator.0, true),
            encode_hex(&self.signer.0, true)
        ))
    }
}

named_record!(ValidatorSet {
    profiles: BTreeSet<ValidatorProfile> = "profiles",
    epoch: u64 = "epoch",
});

/// In an internally tagged action the Ip payload is dotted decimal text.
/// PriorityTracker uses four integers at the corresponding position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProfileIp(pub std::net::Ipv4Addr);

impl Value for ProfileIp {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x81)?;
        if text(c)? != "Ip" {
            return Err(GuardError::UnknownVariant);
        }
        text(c)?
            .parse()
            .map(Self)
            .map_err(|_| GuardError::UnknownVariant)
    }
}

impl Encode for ProfileIp {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.record([("Ip", &self.0.to_string())])
    }
}

named_record!(RegistrationProfile {
    node_ip: ProfileIp = "node_ip",
    name: String = "name",
    description: String = "description",
    delegations_disabled: bool = "delegations_disabled",
    commission_bps: u64 = "commission_bps",
    signer: User = "signer",
});

named_record!(Registration {
    profile: RegistrationProfile = "profile",
    unjailed: bool = "unjailed",
    initial_wei: u64 = "initial_wei",
});

named_record!(ChangeProfile {
    node_ip: Option<ProfileIp> = "node_ip",
    name: Option<String> = "name",
    description: Option<String> = "description",
    unjailed: bool = "unjailed",
    disable_delegations: Option<bool> = "disable_delegations",
    commission_bps: Option<u64> = "commission_bps",
    signer: Option<User> = "signer",
});

operations!(ValidatorOperation {
    "register" => Register(Registration),
    "unregister" => Unregister(Nil),
    "changeProfile" => ChangeProfile(ChangeProfile),
});

named_record!(VoteJail {
    signer: User = "signer",
    jail_until: DateTime = "jail_until",
});

operations!(SignerOperation {
    "jailSelf" => JailSelf(Nil),
    "unjailSelf" => UnjailSelf(Nil),
    "voteJail" => VoteJail(VoteJail),
});

named_record!(Stakers {
    token: u64 = "token",
    technical_staker: User = "technicalStaker",
    treasury_staker: User = "treasuryStaker",
    treasury_evm_address: User = "treasuryEvmAddress",
    evm_rebalance_contract: User = "evmRebalanceContract",
});

operations!(ValidatorVote {
    "D" => D(String),
    "Q" => Q((User,bool)),
    "E" => E(Stakers),
});

operations!(GlobalVote {
    "b" => B(u64),
    "k" => K(bool),
});

named_record!(ScalarUpdates {
    usdt_usdc_px: Option<String> = "usdtUsdcPx",
    native_px: Option<String> = "nativePx",
});

labels!(Operation {
    "borrow" => Borrow,
    "supply" => Supply,
    "repay" => Repay,
    "withdraw" => Withdraw,
});

labels!(Abstraction {
    "e" => E,
    "i" => I,
    "z" => Z,
    "u" => UnifiedAccount,
    "p" => PortfolioMargin,
});

labels!(Category {
    "accelerated" => Accelerated,
    "constitutional" => Constitutional,
    "ecosystem" => Ecosystem,
    "electoral" => Electoral,
});

labels!(Choice {
    "yes" => Yes,
    "no" => No,
    "abstain" => Abstain,
});

labels!(Role {
    "technical" => Technical,
    "treasury" => Treasury,
});

labels!(AddressEncoding {
    "hex" => Hex,
    "base58" => Base58,
});

labels!(EthEventKind {
    "Deposit" => Deposit,
    "InvalidatedWithdrawal" => InvalidatedWithdrawal,
    "RequestedWithdrawal" => RequestedWithdrawal,
    "FinalizedWithdrawal" => FinalizedWithdrawal,
    "FinalizedValidatorSetUpdate" => FinalizedValidatorSetUpdate,
    "RequestedValidatorSetUpdateEvent" => RequestedValidatorSetUpdateEvent,
});

named_record!(EthEventId {
    block: u64 = "b",
    transaction: u64 = "t",
    event: EthEventKind = "e",
    index: u64 = "i",
    hash: Hash = "h",
});

named_record!(Deposit {
    user: User = "user",
    usd: u64 = "usd",
    eth_id: EthEventId = "ethId",
});

named_record!(ToggleSpotDusting {
    opt_out: bool = "optOut",
});

named_record!(TokenSpec {
    name: String = "name",
    sz_decimals: Byte = "szDecimals",
    wei_decimals: Byte = "weiDecimals",
});

named_record!(Token {
    token: u64 = "token",
});

operations!(SpotDeploy {
    "registerToken" => RegisterToken(TokenSpec),
    "enableQuoteToken" => EnableQuoteToken(Token),
});

named_record!(HaltTrading {
    coin: String = "coin",
    is_halted: bool = "isHalted",
});

operations!(PerpDeploy {
    "disableDex" => DisableDex(String),
    "haltTrading" => HaltTrading(HaltTrading),
});

named_record!(ChangeOutcomeDescription {
    outcome: u64 = "outcome",
    description: String = "description",
});

operations!(OutcomeDeploy {
    "changeOutcomeDescription" => ChangeOutcomeDescription(ChangeOutcomeDescription),
});

named_record!(Activate {
    venue_name: String = "venueName",
});

operations!(OutcomeDeployer {
    "activate" => Activate(Activate),
    "deactivate" => Deactivate(Nil),
});

named_record!(SplitOutcome {
    outcome: u64 = "outcome",
    amount: String = "amount",
});

named_record!(MergeOutcome {
    outcome: u64 = "outcome",
    amount: Option<String> = "amount",
});

named_record!(MergeQuestion {
    question: u64 = "question",
    amount: Option<String> = "amount",
});

named_record!(NegateOutcome {
    question: u64 = "question",
    outcome: u64 = "outcome",
    amount: String = "amount",
});

operations!(UserOutcome {
    "splitOutcome" => SplitOutcome(SplitOutcome),
    "mergeOutcome" => MergeOutcome(MergeOutcome),
    "mergeQuestion" => MergeQuestion(MergeQuestion),
    "negateOutcome" => NegateOutcome(NegateOutcome),
});

named_record!(Nonce {
    nonce: u64 = "nonce",
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FinalizeInput {
    Create(Nonce),
    FirstStorageSlot,
    CustomStorageSlot,
}

impl Value for FinalizeInput {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            marker(c, 0x81)?;
            if text(c)? == "create" {
                return Nonce::read(c, None).map(Self::Create);
            }
            return Err(GuardError::UnknownVariant);
        }
        match text(c)? {
            "firstStorageSlot" => Ok(Self::FirstStorageSlot),
            "customStorageSlot" => Ok(Self::CustomStorageSlot),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for FinalizeInput {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Create(n) => w.record([("create", n)]),
            Self::FirstStorageSlot => w.text("firstStorageSlot"),
            Self::CustomStorageSlot => w.text("customStorageSlot"),
        }
    }
}

// A nested multisig payload here has a single, non-multisig action. The
// local bound is checked before recursing on both read and write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NestedAction(pub Box<Action>);

impl Value for NestedAction {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        Action::read_inner(c, false).map(|v| Self(Box::new(v)))
    }
}

impl Encode for NestedAction {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if matches!(self.0.as_ref(), Action::MultiSig { .. }) {
            return Err(());
        }
        self.0.encode(w)
    }
}

named_record!(MultiSigPayload {
    multi_sig_user: User = "multiSigUser",
    outer_signer: User = "outerSigner",
    action: NestedAction = "action",
});

mod trading;
pub use trading::*;

// A single action map starts with "type", then either a fixed list of keys
// (some omitted at their default) or one flattened operation. Keep the tag,
// order, defaults and payload type together for both directions.
macro_rules! actions {
    ($($tag:literal => $name:ident $(( $binding:ident : $payload:ty ))?
        $({ $($field:ident : $ty:ty = $key:literal $(or $default:expr)?,)* })?,)*) => {
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub enum Action {
            $($name $(($payload))? $({ $($field: $ty,)* })?,)*
        }

        impl Action {
            fn read_inner(c: &mut Cursor<'_>, outer: bool) -> Result<Self, GuardError> {
                let mut keys = Keys::start(c)?;
                let tag = keys.take::<String>(c, "type")?.ok_or(GuardError::MissingField("type"))?;
                if !outer && tag == "multiSig" { return Err(GuardError::UnknownVariant); }
                let action = match tag.as_str() {
                    $($tag => Self::$name
                        $(({
                            if keys.left != 1 { return Err(GuardError::UnknownVariant); }
                            keys.left = 0;
                            <$payload>::read_entry(c)?
                        }))?
                        $({$($field: named_record!(@read keys.take(c, $key)?, $key $(,$default)?),)*})?,
                    )*
                    _ => return Err(GuardError::UnknownVariant),
                };
                if keys.left != 0 { return Err(GuardError::UnknownVariant); }
                Ok(action)
            }

            pub fn tag(&self) -> &'static str {
                match self { $(Self::$name {..} => $tag,)* }
            }
        }

        impl Value for Action {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                Self::read_inner(c, true)
            }
        }

        impl Encode for Action {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                match self {
                    $(Self::$name $(($binding))? $({$($field,)*})? => {
                        $(
                            w.map(2)?;
                            w.text("type")?;
                            w.text($tag)?;
                            $binding.write_entry(w)
                        )?
                        $(
                            w.sparse([
                                ("type", Some(&$tag as &dyn Encode)),
                                $(($key, actions!(@emit $field $(,$default)?)),)*
                            ])
                        )?
                    },)*
                }
            }
        }
    };
    (@emit $v:expr) => { Some($v as &dyn Encode) };
    (@emit $v:expr,$d:expr) => { (*$v != $d).then_some($v as &dyn Encode) };
}

actions! {
    "noop" => Noop {},
    "approveAgent" => ApproveAgent {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        agent_address: User = "agentAddress",
        agent_name: Option<String> = "agentName",
        nonce: u64 = "nonce",
    },
    "batchModify" => BatchModify {
        modifies: Vec<Modify> = "modifies",
        a: bool = "a" or false,
    },
    "cancel" => Cancel {
        cancels: Vec<Cancel> = "cancels",
        f: bool = "f" or false,
    },
    "cancelByCloid" => CancelByCloid {
        cancels: Vec<CancelByCloid> = "cancels",
        f: bool = "f" or false,
    },
    "claimRewards" => ClaimRewards {},
    "createSubAccount" => CreateSubAccount { name: String = "name", },
    "createVault" => CreateVault {
        name: String = "name",
        description: String = "description",
        initial_usd: u64 = "initialUsd",
        nonce: u64 = "nonce",
        max_usdc_fee: Option<u64> = "maxUsdcFee" or None,
    },
    "evmRawTx" => EvmRawTx { data: EvmBytes = "data", },
    "ForceIncreaseEpochAction" => ForceIncreaseEpoch {
        validators_and_signatures: BTreeMap<Hash, Signature> = "validatorsAndSignatures",
        new_active_epoch: u64 = "newActiveEpoch",
        nonce: u64 = "nonce",
    },
    "liquidate" => Liquidate {
        user: User = "user",
        default_liquidator: User = "defaultLiquidator",
        request: LiquidateRequest = "request",
    },
    "linkStakingUser" => LinkStakingUser {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        user: User = "user",
        is_finalize: bool = "isFinalize",
        nonce: u64 = "nonce",
    },
    "modify" => Modify {
        oid: OrderId = "oid",
        order: Order = "order",
        a: bool = "a" or false,
    },
    "NetChildVaultPositionsAction" => NetChildVaultPositions {
        child_vault_addresses: BTreeSet<User> = "childVaultAddresses",
        assets: BTreeSet<Asset> = "assets",
    },
    "order" => Order {
        orders: Vec<Order> = "orders",
        grouping: Grouping = "grouping",
        builder: Option<OrderBuilderInfo> = "builder" or None,
    },
    "registerReferrer" => RegisterReferrer { code: String = "code", },
    "RegisterValidatorAction" => RegisterValidator {
        validator: Hash = "validator",
        signature: ValidatorSignature = "signature",
        cold_user: User = "coldUser",
        cold_user_signature: Signature = "coldUserSignature",
        nonce: u64 = "nonce",
    },
    "CValidatorAction" => CValidator(op: ValidatorOperation),
    "scheduleCancel" => ScheduleCancel { time: Option<u64> = "time" or None, },
    "setDisplayName" => SetDisplayName { display_name: String = "displayName", },
    "VoteGlobalAction" => VoteGlobal(op: GlobalVote),
    "validatorL1Vote" => ValidatorL1Vote(op: ValidatorVote),
    "validatorL1Stream" => ValidatorL1Stream { risk_free_rate: String = "riskFreeRate", },
    "validatorL1Status" => ValidatorL1Status { v: Option<User> = "v", },
    "validatorL1UpdateReferenceOracle" => ValidatorL1UpdateReferenceOracle {
        oracle_pxs: BTreeMap<String,String> = "oraclePxs",
        external_perp_pxs: BTreeMap<String,String> = "externalPerpPxs",
        scalar_updates: ScalarUpdates = "scalarUpdates",
    },
    "SetGlobalAction" => SetGlobal {
        pxs: Vec<(Option<String>,Option<String>)> = "pxs",
        external_perp_pxs: BTreeMap<String,String> = "externalPerpPxs",
        usdt_usdc_px: Option<String> = "usdtUsdcPx",
        native_px: Option<String> = "nativePx",
    },
    "setReferrer" => SetReferrer { code: String = "code", },
    "spotDeploy" => SpotDeploy(op: SpotDeploy),
    "spotUser" => SpotUser { toggle_spot_dusting: ToggleSpotDusting = "toggleSpotDusting", },
    "spotSend" => SpotSend {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        destination: String = "destination",
        token: String = "token",
        amount: String = "amount",
        time: u64 = "time",
    },
    "SignValidatorSetUpdateAction" => SignValidatorSetUpdate {
        validator_set: ValidatorSet = "validatorSet",
        signature: Signature = "signature",
    },
    "subAccountModify" => SubAccountModify {
        sub_account_user: User = "subAccountUser",
        name: Option<String> = "name",
    },
    "subAccountTransfer" => SubAccountTransfer {
        sub_account_user: User = "subAccountUser",
        is_deposit: bool = "isDeposit",
        usd: u64 = "usd",
    },
    "subAccountSpotTransfer" => SubAccountSpotTransfer {
        sub_account_user: User = "subAccountUser",
        is_deposit: bool = "isDeposit",
        token: String = "token",
        amount: String = "amount",
    },
    "tokenDelegate" => TokenDelegate {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        validator: User = "validator",
        wei: u64 = "wei",
        is_undelegate: bool = "isUndelegate",
        nonce: u64 = "nonce",
    },
    "twapCancel" => TwapCancel { asset: Asset = "a", twap_id: u64 = "t", },
    "twapOrder" => TwapOrder {
        twap: Twap = "twap",
        details: Option<TwapDetails> = "details" or None,
    },
    "updateIsolatedMargin" => UpdateIsolatedMargin {
        asset: Asset = "asset",
        is_buy: bool = "isBuy",
        ntli: SignedAmount = "ntli",
    },
    "topUpIsolatedOnlyMargin" => TopUpIsolatedOnlyMargin {
        asset: Asset = "asset",
        leverage: String = "leverage",
    },
    "updateLeverage" => UpdateLeverage {
        asset: Asset = "asset",
        is_cross: bool = "isCross",
        leverage: Leverage = "leverage",
    },
    "usdSend" => UsdSend {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        destination: String = "destination",
        amount: String = "amount",
        time: u64 = "time",
    },
    "ValidatorSignWithdrawalAction" => ValidatorSignWithdrawal {
        user: User = "user",
        destination: User = "destination",
        usd: u64 = "usd",
        nonce: u64 = "nonce",
        signature: Signature = "signature",
    },
    "vaultDistribute" => VaultDistribute {
        vault_address: User = "vaultAddress",
        usd: u64 = "usd",
    },
    "vaultModify" => VaultModify {
        vault_address: User = "vaultAddress",
        allow_deposits: Option<bool> = "allowDeposits",
        always_close_on_withdraw: Option<bool> = "alwaysCloseOnWithdraw",
    },
    "vaultTransfer" => VaultTransfer {
        vault_address: User = "vaultAddress",
        is_deposit: bool = "isDeposit",
        usd: u64 = "usd",
    },
    "VoteEthDepositAction" => VoteEthDeposit {
        user: User = "user",
        usd: u64 = "usd",
        eth_id: EthEventId = "ethId",
    },
    "VoteEthFinalizedValidatorSetUpdateAction" => VoteEthFinalizedValidatorSetUpdate {
        validator_set: ValidatorSet = "validatorSet",
    },
    "VoteEthFinalizedWithdrawalAction" => VoteEthFinalizedWithdrawal {
        user: User = "user",
        destination: User = "destination",
        nonce: u64 = "nonce",
        usd: u64 = "usd",
        eth_tx_hash: Hash = "ethTxHash",
    },
    "withdraw3" => Withdraw3 {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        destination: String = "destination",
        amount: String = "amount",
        time: u64 = "time",
    },
    "govPropose" => GovPropose {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        title: String = "title",
        description: String = "description",
        category: Category = "category",
        nonce: u64 = "nonce",
    },
    "govVote" => GovVote {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        id: Hash = "id",
        choice: Choice = "choice",
        nonce: u64 = "nonce",
    },
    "usdClassTransfer" => UsdClassTransfer {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        amount: String = "amount",
        to_perp: bool = "toPerp",
        nonce: u64 = "nonce",
    },
    "multiSig" => MultiSig {
        signature_chain_id: Uint256 = "signatureChainId",
        signatures: Vec<Signature> = "signatures",
        payload: MultiSigPayload = "payload",
    },
    "convertToMultiSigUser" => ConvertToMultiSigUser {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        signers: String = "signers",
        nonce: u64 = "nonce",
    },
    "approveBuilderFee" => ApproveBuilderFee {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        max_fee_rate: String = "maxFeeRate",
        builder: User = "builder",
        nonce: u64 = "nonce",
    },
    "startFeeTrial" => StartFeeTrial {
        perp_add_base_rate: String = "perpAddBaseRate",
        perp_cross_base_rate: String = "perpCrossBaseRate",
        spot_add_base_rate: String = "spotAddBaseRate",
        spot_cross_base_rate: String = "spotCrossBaseRate",
    },
    "SystemBoleAction" => SystemBole {
        operation: Operation = "operation",
        token: u64 = "token",
        wei: Option<u64> = "wei",
    },
    "SystemSpotSendAction" => SystemSpotSend {
        destination: User = "destination",
        token: u64 = "token",
        wei: u64 = "wei",
    },
    "deployerSendToEvmForFrozenUser" => DeployerSendToEvmForFrozenUser {
        frozen_user: User = "frozenUser",
        token: u64 = "token",
    },
    "SystemUsdClassTransferAction" => SystemUsdClassTransfer {
        ntl: u64 = "ntl",
        to_perp: bool = "toPerp",
    },
    "CSignerAction" => CSigner(op: SignerOperation),
    "cWithdraw" => CWithdraw {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        wei: u64 = "wei",
        nonce: u64 = "nonce",
    },
    "cDeposit" => CDeposit {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        wei: u64 = "wei",
        nonce: u64 = "nonce",
    },
    "cUserModify" => CUserModify {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        extend_long_term_staking: bool = "extendLongTermStaking",
        nonce: u64 = "nonce",
    },
    "reassessFees" => ReassessFees {},
    "evmUserModify" => EvmUserModify { using_big_blocks: Option<bool> = "usingBigBlocks", },
    "reserveRequestWeight" => ReserveRequestWeight {
        weight: u64 = "weight",
        destination: Option<User> = "destination" or None,
    },
    "finalizeEvmContract" => FinalizeEvmContract {
        token: u64 = "token",
        input: FinalizeInput = "input",
    },
    "perpDeploy" => PerpDeploy(op: PerpDeploy),
    "sendAsset" => SendAsset {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        destination: String = "destination",
        source_dex: String = "sourceDex",
        destination_dex: String = "destinationDex",
        token: String = "token",
        amount: String = "amount",
        from_sub_account: String = "fromSubAccount",
        nonce: u64 = "nonce",
    },
    "SystemApproveBuilderFeeAction" => SystemApproveBuilderFee {
        max_fee_rate: u64 = "maxFeeRate",
        builder: User = "builder",
    },
    "SystemSendAssetAction" => SystemSendAsset {
        destination: User = "destination",
        from_sub_account: Option<User> = "fromSubAccount",
        source_dex_or_spot: Option<u64> = "sourceDexOrSpot",
        destination_dex_or_spot: Option<u64> = "destinationDexOrSpot",
        token: u64 = "token",
        wei: u64 = "wei",
    },
    "agentEnableDexAbstraction" => AgentEnableDexAbstraction {},
    "userDexAbstraction" => UserDexAbstraction {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        user: User = "user",
        enabled: bool = "enabled",
        nonce: u64 = "nonce",
    },
    "borrowLend" => BorrowLend {
        operation: Operation = "operation",
        token: u64 = "token",
        amount: Option<String> = "amount",
    },
    "sendToEvmWithData" => SendToEvmWithData {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        token: String = "token",
        amount: String = "amount",
        source_dex: String = "sourceDex",
        destination_recipient: String = "destinationRecipient",
        address_encoding: AddressEncoding = "addressEncoding",
        destination_chain_id: ChainId = "destinationChainId",
        gas_limit: u64 = "gasLimit",
        data: EvmBytes = "data",
        nonce: u64 = "nonce",
    },
    "userPortfolioMargin" => UserPortfolioMargin {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        user: User = "user",
        enabled: bool = "enabled",
        nonce: u64 = "nonce",
    },
    "userSetAbstraction" => UserSetAbstraction {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        user: User = "user",
        abstraction: Abstraction = "abstraction",
        nonce: u64 = "nonce",
    },
    "agentSetAbstraction" => AgentSetAbstraction { abstraction: Abstraction = "abstraction", },
    "userOutcome" => UserOutcome(op: UserOutcome),
    "gossipPriorityBid" => GossipPriorityBid {
        slot_id: u64 = "slotId",
        ip: String = "ip",
        max_gas: Option<u64> = "maxGas",
    },
    "agentSendAsset" => AgentSendAsset {
        destination: String = "destination",
        source_dex: String = "sourceDex",
        destination_dex: String = "destinationDex",
        token: String = "token",
        amount: String = "amount",
        from_sub_account: String = "fromSubAccount",
        nonce: u64 = "nonce",
    },
    "hip3LiquidatorTransfer" => Hip3LiquidatorTransfer {
        dex: String = "dex",
        ntl: u64 = "ntl",
        is_deposit: bool = "isDeposit",
    },
    "l1ValidatorVoteBridgeDeposit" => L1ValidatorVoteBridgeDeposit { action: Deposit = "action", },
    "authorizeAqav2Role" => AuthorizeAqav2Role { token: u64 = "token", role: Role = "role", },
    "stakingLinkDisableTradingUser" => StakingLinkDisableTradingUser {
        signature_chain_id: Uint256 = "signatureChainId",
        hyperliquid_chain: Chain = "hyperliquidChain",
        trading_user: User = "tradingUser",
        nonce: u64 = "nonce",
    },
    "voteL1Hash" => VoteL1Hash {
        height: u64 = "height",
        l1_hash: Hash = "l1Hash",
        signature: Signature = "signature",
    },
    "voteAbciDigest" => VoteAbciDigest {
        height: u64 = "height",
        abci_digest: Hash = "abciDigest",
        signature: Signature = "signature",
    },
    "activateOutcomeDeployer" => ActivateOutcomeDeployer(op: OutcomeDeployer),
    "trailingStop" => TrailingStop {
        asset: Asset = "asset",
        is_buy: bool = "isBuy",
        sz: String = "sz",
        reduce_only: bool = "reduceOnly",
        retracement: Retracement = "retracement",
        activation_px: Option<String> = "activationPx",
    },
    "outcomeDeploy" => OutcomeDeploy {
        venue: String = "venue",
        operation: OutcomeDeploy = "operation",
    },
    "cDeposit2" => CDeposit2 { wei: u64 = "wei", },
}
