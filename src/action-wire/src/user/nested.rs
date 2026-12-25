//! Nested L1 action fields at the #115 Action serialization boundary.
//! See RE-005-node115-validator-wire for input layouts and signing calls.
use super::{
    l1::WriteValue,
    msgpack::{prefixed_hex, Writer},
    named::{hex, Decode, Reader},
    ContainerMode, LengthOverflow, MultiSigPayload,
};
use crate::{
    rmp_signable,
    variants::{ActionVariantInfo, ACTION_VARIANTS},
    ActionContext, Address,
};

pub mod global;
pub mod outcome;
pub mod perp;
use outcome::{OutcomeOperation, ValidatorL1Vote};
use perp::PerpDeploy;
mod reference;
mod spot;
pub use reference::{
    CValidator, GlobalPxs, LiquidationRequest, LiquidatorAssets, PricePair, ScalarUpdates,
    ValidatorRegistration,
};
pub use spot::{SpotDeploy, TokenAnnotation, TokenSpec};

/// Native little-endian r and s followed by v, as in the outer envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature(pub [u8; 65]);

impl WriteValue for Signature {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.signature(&self.0)
    }
}
impl Decode<'_> for Signature {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self(r.signature()?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorSignature {
    pub validator: [u8; 32],
    pub signature: Signature,
}

impl WriteValue for ValidatorSignature {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.array(2)?;
        self.validator.write(w)?;
        self.signature.write(w)
    }
}
impl Decode<'_> for ValidatorSignature {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.expect(0x92)?;
        Some(Self {
            validator: <[u8; 32]>::read(r)?,
            signature: Signature::read(r)?,
        })
    }
}

/// Two arrays of unsigned integers. Neither array is a prefixed hex scalar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationSignature {
    pub r_bytes: [u8; 32],
    pub s_bytes: [u8; 32],
}
impl WriteValue for RegistrationSignature {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(2);
        for (k, data) in [("R_bytes", self.r_bytes), ("s_bytes", self.s_bytes)] {
            w.key(k)?;
            w.array(32)?;
            for b in data {
                u32::from(b).write(w)?;
            }
        }
        Ok(())
    }
}
impl Decode<'_> for RegistrationSignature {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.structure()? != 2 {
            return None;
        }
        let mut read_bytes = |k: &str| {
            r.key(k)?;
            if r.array_len()? != 32 {
                return None;
            }
            let mut bytes = [0u8; 32];
            for b in &mut bytes {
                *b = u8::try_from(u32::read(r)?).ok()?;
            }
            Some(bytes)
        };
        Some(Self {
            r_bytes: read_bytes("R_bytes")?,
            s_bytes: read_bytes("s_bytes")?,
        })
    }
}

/// Component order from 0x2699aa0. Keep the two addresses in wire order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ValidatorProfile {
    pub value: u64,
    pub first: Address,
    pub second: Address,
}

impl WriteValue for ValidatorProfile {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        format!(
            "{}-{}-{}",
            self.value,
            prefixed_hex(&self.first)?,
            prefixed_hex(&self.second)?
        )
        .as_str()
        .write(w)
    }
}
impl Decode<'_> for ValidatorProfile {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        fn address(s: &str) -> Option<Address> {
            let digits = s.strip_prefix("0x")?;
            if digits.len() != 40 {
                return None;
            }
            hex(digits.as_bytes())
        }
        let mut parts = <&str>::read(r)?.split('-');
        let profile = Self {
            value: parts.next()?.parse().ok()?,
            first: address(parts.next()?)?,
            second: address(parts.next()?)?,
        };
        parts.next().is_none().then_some(profile)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatorSet {
    pub profiles: Vec<ValidatorProfile>,
    pub epoch: u64,
}
impl WriteValue for &ValidatorSet {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(2);
        w.entry("profiles", self.profiles.as_slice())?;
        w.entry("epoch", self.epoch)
    }
}
impl Decode<'_> for ValidatorSet {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.structure()? != 2 {
            return None;
        }
        Some(Self {
            profiles: r.field("profiles")?,
            epoch: r.field("epoch")?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EthEvent {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

impl EthEvent {
    fn label(self) -> &'static str {
        match self {
            Self::Deposit => "Deposit",
            Self::InvalidatedWithdrawal => "InvalidatedWithdrawal",
            Self::RequestedWithdrawal => "RequestedWithdrawal",
            Self::FinalizedWithdrawal => "FinalizedWithdrawal",
            Self::FinalizedValidatorSetUpdate => "FinalizedValidatorSetUpdate",
            Self::RequestedValidatorSetUpdateEvent => "RequestedValidatorSetUpdateEvent",
        }
    }
}

impl Decode<'_> for EthEvent {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let label = <&str>::read(r)?;
        [
            Self::Deposit,
            Self::InvalidatedWithdrawal,
            Self::RequestedWithdrawal,
            Self::FinalizedWithdrawal,
            Self::FinalizedValidatorSetUpdate,
            Self::RequestedValidatorSetUpdateEvent,
        ]
        .into_iter()
        .find(|e| e.label() == label)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthId {
    pub b: u64,
    pub t: u64,
    pub event: EthEvent,
    pub i: u64,
    pub hash: [u8; 32],
}

impl WriteValue for EthId {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(5);
        w.entry("b", self.b)?;
        w.entry("t", self.t)?;
        w.entry("e", self.event.label())?;
        w.entry("i", self.i)?;
        w.entry("h", self.hash)
    }
}
impl Decode<'_> for EthId {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.structure()? != 5 {
            return None;
        }
        Some(Self {
            b: r.field("b")?,
            t: r.field("t")?,
            event: r.field("e")?,
            i: r.field("i")?,
            hash: r.field("h")?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DepositVote {
    pub user: Address,
    pub usd: u64,
    pub eth_id: EthId,
}
impl WriteValue for DepositVote {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(3);
        w.entry("user", self.user)?;
        w.entry("usd", self.usd)?;
        w.entry("ethId", self.eth_id)
    }
}
impl Decode<'_> for DepositVote {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.structure()? != 3 {
            return None;
        }
        Self::fields(r)
    }
}
impl DepositVote {
    fn fields(r: &mut Reader<'_>) -> Option<Self> {
        Some(Self {
            user: r.field("user")?,
            usd: r.field("usd")?,
            eth_id: r.field("ethId")?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContractInput {
    Create { nonce: u64 },
    FirstStorageSlot,
    CustomStorageSlot,
}
impl WriteValue for ContractInput {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        match self {
            Self::Create { nonce } => {
                w.bytes.push(0x81);
                "create".write(w)?;
                w.structure(1);
                w.entry("nonce", nonce)
            }
            Self::FirstStorageSlot => "firstStorageSlot".write(w),
            Self::CustomStorageSlot => "customStorageSlot".write(w),
        }
    }
}
impl Decode<'_> for ContractInput {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.peek()? == 0x81 {
            r.expect(0x81)?;
            if <&str>::read(r)? != "create" || r.structure()? != 1 {
                return None;
            }
            return Some(Self::Create {
                nonce: r.field("nonce")?,
            });
        }
        match <&str>::read(r)? {
            "firstStorageSlot" => Some(Self::FirstStorageSlot),
            "customStorageSlot" => Some(Self::CustomStorageSlot),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CSigner<'a> {
    UnjailSelf,
    JailSelf,
    /// Borrow the serialized timestamp without interpreting local time.
    VoteJail {
        signer: Address,
        jail_until: &'a str,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserOutcome<'a> {
    SplitOutcome {
        outcome: u64,
        amount: &'a str,
    },
    MergeOutcome {
        outcome: u64,
        /// None still occupies the amount field as MessagePack nil.
        amount: Option<&'a str>,
    },
    MergeQuestion {
        question: u64,
        /// None still occupies the amount field as MessagePack nil.
        amount: Option<&'a str>,
    },
    NegateOutcome {
        question: u64,
        outcome: u64,
        amount: &'a str,
    },
}

/// Additional L1 schemas containing nested records, collections or enums.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NestedAction<'a> {
    Liquidate {
        user: Address,
        default_liquidator: Address,
        request: LiquidationRequest,
    },
    CValidator(CValidator<'a>),
    ValidatorL1Vote(ValidatorL1Vote<'a>),
    OutcomeDeploy {
        venue: &'a str,
        operation: OutcomeOperation<'a>,
    },
    PerpDeploy(PerpDeploy<'a>),
    SpotDeploy(SpotDeploy<'a>),
    ValidatorL1UpdateReferenceOracle {
        oracle_pxs: Vec<PricePair<'a>>,
        external_perp_pxs: Vec<PricePair<'a>>,
        scalar_updates: ScalarUpdates<'a>,
    },
    SetGlobal {
        pxs: Vec<GlobalPxs<'a>>,
        external_perp_pxs: Vec<PricePair<'a>>,
        scalar_updates: ScalarUpdates<'a>,
    },
    ForceIncreaseEpoch {
        validators_and_signatures: Vec<ValidatorSignature>,
        new_active_epoch: u64,
        nonce: u64,
    },
    NetChildVaultPositions {
        child_vault_addresses: Vec<Address>,
        assets: Vec<u32>,
    },
    RegisterValidator {
        validator: [u8; 32],
        signature: RegistrationSignature,
        cold_user: Address,
        cold_user_signature: Signature,
        nonce: u64,
    },
    SpotUserToggleDusting {
        opt_out: bool,
    },
    SignValidatorSetUpdate {
        validator_set: ValidatorSet,
        signature: Signature,
    },
    ValidatorSignWithdrawal {
        user: Address,
        destination: Address,
        usd: u64,
        nonce: u64,
        signature: Signature,
    },
    VoteEthDeposit(DepositVote),
    VoteEthFinalizedValidatorSetUpdate(ValidatorSet),
    CSigner(CSigner<'a>),
    FinalizeEvmContract {
        token: u64,
        input: ContractInput,
    },
    UserOutcome(UserOutcome<'a>),
    L1ValidatorVoteBridgeDeposit(DepositVote),
    VoteL1Hash {
        height: u64,
        l1_hash: [u8; 32],
        signature: Signature,
    },
    VoteAbciDigest {
        height: u64,
        abci_digest: [u8; 32],
        signature: Signature,
    },
    ActivateOutcomeDeployer {
        venue_name: Option<&'a str>,
    },
}

impl Writer {
    // Externally tagged actions keep their second key even
    // when ordinary structs are arrays. Only the child uses the mode.
    fn tagged_child(
        &mut self,
        key: &str,
        mode: ContainerMode,
        fields: u8,
    ) -> Result<(), LengthOverflow> {
        self.bytes[0] += 1;
        key.write(self)?;
        self.mode = mode;
        if fields == 0 {
            self.bytes.push(0xc0);
        } else {
            self.structure(fields);
        }
        Ok(())
    }
}

impl<'a> NestedAction<'a> {
    pub(super) const fn supports(index: usize) -> bool {
        matches!(
            index,
            9 | 10
                | 13
                | 16
                | 17
                | 21
                | 24
                | 25
                | 27
                | 28
                | 30
                | 41
                | 45
                | 46
                | 60
                | 67
                | 68
                | 79
                | 83
                | 86
                | 87
                | 88
                | 90
        )
    }

    pub fn variant(&self) -> &'static ActionVariantInfo {
        &ACTION_VARIANTS[match self {
            Self::ForceIncreaseEpoch { .. } => 9,
            Self::Liquidate { .. } => 10,
            Self::CValidator(_) => 17,
            Self::ValidatorL1Vote(_) => 21,
            Self::OutcomeDeploy { .. } => 90,
            Self::PerpDeploy(_) => 68,
            Self::SpotDeploy(_) => 27,
            Self::ValidatorL1UpdateReferenceOracle { .. } => 24,
            Self::SetGlobal { .. } => 25,
            Self::NetChildVaultPositions { .. } => 13,
            Self::RegisterValidator { .. } => 16,
            Self::SpotUserToggleDusting { .. } => 28,
            Self::SignValidatorSetUpdate { .. } => 30,
            Self::ValidatorSignWithdrawal { .. } => 41,
            Self::VoteEthDeposit(_) => 45,
            Self::VoteEthFinalizedValidatorSetUpdate(_) => 46,
            Self::CSigner(_) => 60,
            Self::FinalizeEvmContract { .. } => 67,
            Self::UserOutcome(_) => 79,
            Self::L1ValidatorVoteBridgeDeposit(_) => 83,
            Self::VoteL1Hash { .. } => 86,
            Self::VoteAbciDigest { .. } => 87,
            Self::ActivateOutcomeDeployer { .. } => 88,
        }]
    }

    pub fn encode(&self, mode: ContainerMode) -> Result<Vec<u8>, LengthOverflow> {
        let variant = self.variant();
        let outer = if matches!(variant.index, 17 | 21 | 27 | 28 | 60 | 68 | 79 | 88) {
            ContainerMode::Map
        } else {
            mode
        };
        let mut w = Writer::action(outer, variant)?;
        match self {
            Self::Liquidate {
                user,
                default_liquidator,
                request,
            } => {
                w.column("user", *user)?;
                w.column("defaultLiquidator", *default_liquidator)?;
                w.column("request", request)?;
            }
            Self::ValidatorL1Vote(value) => value.write_child(&mut w, mode)?,
            Self::OutcomeDeploy { venue, operation } => {
                w.column("venue", *venue)?;
                w.column("operation", operation)?;
            }
            Self::PerpDeploy(value) => value.write_child(&mut w, mode)?,
            Self::SpotDeploy(value) => value.write_child(&mut w, mode)?,
            Self::CValidator(value) => value.write_child(&mut w, mode)?,
            Self::ValidatorL1UpdateReferenceOracle {
                oracle_pxs,
                external_perp_pxs,
                scalar_updates,
            } => {
                w.column("oraclePxs", oracle_pxs.as_slice())?;
                w.column("externalPerpPxs", external_perp_pxs.as_slice())?;
                w.column("scalarUpdates", *scalar_updates)?;
            }
            Self::SetGlobal {
                pxs,
                external_perp_pxs,
                scalar_updates,
            } => {
                w.column("pxs", pxs.as_slice())?;
                w.column("externalPerpPxs", external_perp_pxs.as_slice())?;
                w.column("usdtUsdcPx", scalar_updates.usdt_usdc_px)?;
                w.column("nativePx", scalar_updates.native_px)?;
            }
            Self::ForceIncreaseEpoch {
                validators_and_signatures,
                new_active_epoch,
                nonce,
            } => {
                w.column(
                    "validatorsAndSignatures",
                    validators_and_signatures.as_slice(),
                )?;
                w.column("newActiveEpoch", *new_active_epoch)?;
                w.column("nonce", *nonce)?;
            }
            Self::NetChildVaultPositions {
                child_vault_addresses,
                assets,
            } => {
                w.column("childVaultAddresses", child_vault_addresses.as_slice())?;
                w.column("assets", assets.as_slice())?;
            }
            Self::RegisterValidator {
                validator,
                signature,
                cold_user,
                cold_user_signature,
                nonce,
            } => {
                w.column("validator", *validator)?;
                w.column("signature", *signature)?;
                w.column("coldUser", *cold_user)?;
                w.column("coldUserSignature", *cold_user_signature)?;
                w.column("nonce", *nonce)?;
            }
            Self::SpotUserToggleDusting { opt_out } => {
                w.tagged_child("toggleSpotDusting", mode, 1)?;
                w.entry("optOut", *opt_out)?;
            }
            Self::SignValidatorSetUpdate {
                validator_set,
                signature,
            } => {
                w.column("validatorSet", validator_set)?;
                w.column("signature", *signature)?;
            }
            Self::ValidatorSignWithdrawal {
                user,
                destination,
                usd,
                nonce,
                signature,
            } => {
                w.column("user", *user)?;
                w.column("destination", *destination)?;
                w.column("usd", *usd)?;
                w.column("nonce", *nonce)?;
                w.column("signature", *signature)?;
            }
            Self::VoteEthDeposit(v) => {
                w.column("user", v.user)?;
                w.column("usd", v.usd)?;
                w.column("ethId", v.eth_id)?;
            }
            Self::VoteEthFinalizedValidatorSetUpdate(set) => w.column("validatorSet", set)?,
            Self::CSigner(action) => match action {
                CSigner::JailSelf => w.tagged_child("jailSelf", mode, 0)?,
                CSigner::UnjailSelf => w.tagged_child("unjailSelf", mode, 0)?,
                CSigner::VoteJail { signer, jail_until } => {
                    w.tagged_child("voteJail", mode, 2)?;
                    w.entry("signer", *signer)?;
                    w.entry("jail_until", *jail_until)?;
                }
            },
            Self::FinalizeEvmContract { token, input } => {
                w.column("token", *token)?;
                w.column("input", *input)?;
            }
            Self::UserOutcome(action) => match action {
                UserOutcome::SplitOutcome { outcome, amount } => {
                    w.tagged_child("splitOutcome", mode, 2)?;
                    w.entry("outcome", *outcome)?;
                    w.entry("amount", *amount)?;
                }
                UserOutcome::MergeOutcome { outcome, amount } => {
                    w.tagged_child("mergeOutcome", mode, 2)?;
                    w.entry("outcome", *outcome)?;
                    w.entry("amount", *amount)?;
                }
                UserOutcome::MergeQuestion { question, amount } => {
                    w.tagged_child("mergeQuestion", mode, 2)?;
                    w.entry("question", *question)?;
                    w.entry("amount", *amount)?;
                }
                UserOutcome::NegateOutcome {
                    question,
                    outcome,
                    amount,
                } => {
                    w.tagged_child("negateOutcome", mode, 3)?;
                    w.entry("question", *question)?;
                    w.entry("outcome", *outcome)?;
                    w.entry("amount", *amount)?;
                }
            },
            Self::L1ValidatorVoteBridgeDeposit(action) => w.column("action", *action)?,
            Self::VoteL1Hash {
                height,
                l1_hash,
                signature,
            } => {
                w.column("height", *height)?;
                w.column("l1Hash", *l1_hash)?;
                w.column("signature", *signature)?;
            }
            Self::VoteAbciDigest {
                height,
                abci_digest,
                signature,
            } => {
                w.column("height", *height)?;
                w.column("abciDigest", *abci_digest)?;
                w.column("signature", *signature)?;
            }
            Self::ActivateOutcomeDeployer { venue_name } => match venue_name {
                Some(venue) => {
                    w.tagged_child("activate", mode, 1)?;
                    w.entry("venueName", *venue)?;
                }
                None => w.tagged_child("deactivate", mode, 0)?,
            },
        }
        Ok(w.bytes)
    }

    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::body(bytes, None);
        let index = r.header()?.0.index;
        Self::read(index, &mut r, bytes, true)
    }

    fn tagged(index: usize, r: &mut Reader<'a>, compact: bool) -> Option<Self> {
        if r.mode != ContainerMode::Map {
            return None;
        }
        let key = <&str>::read(r)?;
        let fields = match r.peek()? {
            0xc0 => {
                r.expect(0xc0)?;
                0
            }
            marker => {
                if compact && (0x91..=0x9f).contains(&marker) {
                    r.mode = ContainerMode::Array;
                }
                r.structure()?
            }
        };
        match (index, key, fields) {
            (27, _, _) => Some(Self::SpotDeploy(SpotDeploy::read_child(r, key, fields)?)),
            (17, _, _) => Some(Self::CValidator(CValidator::read_child(r, key, fields)?)),
            (28, "toggleSpotDusting", 1) => Some(Self::SpotUserToggleDusting {
                opt_out: r.field("optOut")?,
            }),
            (60, "unjailSelf", 0) => Some(Self::CSigner(CSigner::UnjailSelf)),
            (60, "jailSelf", 0) => Some(Self::CSigner(CSigner::JailSelf)),
            (60, "voteJail", 2) => Some(Self::CSigner(CSigner::VoteJail {
                signer: r.field("signer")?,
                jail_until: r.field("jail_until")?,
            })),
            (79, "splitOutcome", 2) => Some(Self::UserOutcome(UserOutcome::SplitOutcome {
                outcome: r.field("outcome")?,
                amount: r.field("amount")?,
            })),
            (79, "mergeOutcome", 2) => Some(Self::UserOutcome(UserOutcome::MergeOutcome {
                outcome: r.field("outcome")?,
                amount: r.field("amount")?,
            })),
            (79, "mergeQuestion", 2) => Some(Self::UserOutcome(UserOutcome::MergeQuestion {
                question: r.field("question")?,
                amount: r.field("amount")?,
            })),
            (79, "negateOutcome", 3) => Some(Self::UserOutcome(UserOutcome::NegateOutcome {
                question: r.field("question")?,
                outcome: r.field("outcome")?,
                amount: r.field("amount")?,
            })),
            (88, "activate", 1) => Some(Self::ActivateOutcomeDeployer {
                venue_name: Some(r.field("venueName")?),
            }),
            (88, "deactivate", 0) => Some(Self::ActivateOutcomeDeployer { venue_name: None }),
            _ => None,
        }
    }

    pub(super) fn read(
        index: usize,
        r: &mut Reader<'a>,
        bytes: &[u8],
        compact: bool,
    ) -> Option<Self> {
        let value = match index {
            9 => Self::ForceIncreaseEpoch {
                validators_and_signatures: r.field("validatorsAndSignatures")?,
                new_active_epoch: r.field("newActiveEpoch")?,
                nonce: r.field("nonce")?,
            },
            10 => Self::Liquidate {
                user: r.field("user")?,
                default_liquidator: r.field("defaultLiquidator")?,
                request: r.field("request")?,
            },
            68 => Self::PerpDeploy(PerpDeploy::read_child(r, compact)?),
            21 => Self::ValidatorL1Vote(ValidatorL1Vote::read_child(r, compact)?),
            90 => Self::OutcomeDeploy {
                venue: r.field("venue")?,
                operation: r.field("operation")?,
            },
            24 => Self::ValidatorL1UpdateReferenceOracle {
                oracle_pxs: r.field("oraclePxs")?,
                external_perp_pxs: r.field("externalPerpPxs")?,
                scalar_updates: r.field("scalarUpdates")?,
            },
            25 => Self::SetGlobal {
                pxs: r.field("pxs")?,
                external_perp_pxs: r.field("externalPerpPxs")?,
                scalar_updates: ScalarUpdates::fields(r)?,
            },
            13 => Self::NetChildVaultPositions {
                child_vault_addresses: r.field("childVaultAddresses")?,
                assets: r.field("assets")?,
            },
            16 => Self::RegisterValidator {
                validator: r.field("validator")?,
                signature: r.field("signature")?,
                cold_user: r.field("coldUser")?,
                cold_user_signature: r.field("coldUserSignature")?,
                nonce: r.field("nonce")?,
            },
            17 | 27 | 28 | 60 | 79 | 88 => Self::tagged(index, r, compact)?,
            30 => Self::SignValidatorSetUpdate {
                validator_set: r.field("validatorSet")?,
                signature: r.field("signature")?,
            },
            41 => Self::ValidatorSignWithdrawal {
                user: r.field("user")?,
                destination: r.field("destination")?,
                usd: r.field("usd")?,
                nonce: r.field("nonce")?,
                signature: r.field("signature")?,
            },
            45 => Self::VoteEthDeposit(DepositVote::fields(r)?),
            46 => Self::VoteEthFinalizedValidatorSetUpdate(r.field("validatorSet")?),
            67 => Self::FinalizeEvmContract {
                token: r.field("token")?,
                input: r.field("input")?,
            },
            83 => Self::L1ValidatorVoteBridgeDeposit(r.field("action")?),
            86 => Self::VoteL1Hash {
                height: r.field("height")?,
                l1_hash: r.field("l1Hash")?,
                signature: r.field("signature")?,
            },
            87 => Self::VoteAbciDigest {
                height: r.field("height")?,
                abci_digest: r.field("abciDigest")?,
                signature: r.field("signature")?,
            },
            _ => return None,
        };
        (r.done() && value.encode(r.mode).ok()? == bytes).then_some(value)
    }

    pub fn signing_digest(
        &self,
        context: &ActionContext,
        payload: Option<MultiSigPayload>,
    ) -> Result<[u8; 32], LengthOverflow> {
        let map = self.encode(ContainerMode::Map)?;
        let wrapped = payload.map(|v| v.encode_l1(&map));
        Ok(rmp_signable::signing_digest(
            context.chain,
            wrapped.as_deref().unwrap_or(&map),
            context.nonce,
            context.vault_address,
            context.expires_after,
        ))
    }
}
