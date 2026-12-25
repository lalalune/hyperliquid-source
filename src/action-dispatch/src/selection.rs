//! Safe views of decoded #115 actions. All offsets are relative to the tag
//! word, including in the selector at 0x2bdb5b0. The caller supplies borrowed
//! referents for pointer fields. No integer from an action is dereferenced.

mod preflight;
use crate::{
    admission::{MULTISIG_ARM_INDEX, PRIOR_KEY_REJECT_CODE},
    aliases::{AliasError, AliasTable, Overrides},
    batches::{CancelKind, Cancellation, Change},
    checks::{AdmissionKey, Market, Selection, TradingState},
    router::{arm_for_tag, ArgShape, RouterArm},
};
use action_wire::Address;
use node115_staking::StakeRequirementCategory;
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchError {
    InvalidTag(u64),
    Truncated,
    InvalidRows,
    MissingInner,
    Alias(AliasError),
    /// Native tag 7 carries the key absent from exchange +0xa18.
    UnknownVault(Address),
    /// Tag 0 carries the colliding address printed at +2.
    DuplicateVault(Address),
    VaultArithmetic,
    /// Tag 0x65 and the normalized perpetual index at +8.
    NamedDexPerp(usize),
    InvalidAccountPeriod,
    /// 0xf1 followed by the cause byte at +2.
    BorrowLend(u8),
    /// The native checked calendar addition failed at 0x1506a0d or 0x3c186e1.
    TrialDateOverflow,
    /// Error 0xe7, including the colliding address at +2.
    DuplicateSubAccount(Address),
    /// Schedule cancel error 0x11d carries the binary64 volume at +8.
    ScheduleCancelVolume {
        reported_bits: u64,
    },
    /// Error 0xec, binary64 volume divided by 100 at +8.
    SubAccountVolume {
        reported_bits: u64,
    },
    /// 0xeb stores the original caller at +2 and the requested account at +22.
    SubAccountNotRegistered {
        caller: Address,
        account: Address,
    },
    /// 0xe9 stores the endpoints in transfer order at +2 and +22.
    InvalidSubAccountTransfer {
        from: Address,
        to: Address,
    },
    InvalidReference(usize),
    InvalidDeployment(u8),
    InvalidOutcomeOp(u64),
    /// Outcome errors 0x191 (static message) and 0x193 (one-byte reason).
    OutcomeMessage(&'static str),
    OutcomeStatus(u8),
    /// The missing ID at output +8 for 0xfc and 0xfd.
    UnknownOutcome(u64),
    UnknownQuestion(u64),
    InvalidChain(u8),
    /// 0x5a carries the maximum number of named agents at error +8.
    AgentLimit(u64),
    MissingBridgeContract,
    MissingEpochStore,
    InvalidDexIndex(usize),
    InvalidText(usize),
    InvalidSignerAction(u8),
    InvalidAqav2Role(u8),
    InvalidJailTime,
    /// 0xa0 carries the existing deadline at output +4.
    JailedUntil(node115_staking::JailingTime),
    MissingTime,
    MissingProposalSupply,
    InvalidProposalWindow(u8),
    MissingDexRoot,
    MissingSizeDecimals(Market),
    MissingOrderDelay,
    InvalidGrouping(u32),
    MissingSummary(Address),
    RewardState(crate::claim_rewards::Fault),
    Quantity(node115_quantity_source::Stop),
    Delegation(node115_staking::DelegationError),
    Withdrawal(node115_staking::WithdrawalQueueError),
    /// Native tag 0x16f with the reason selected by the link operation.
    LinkStaking(node115_staking::link_staking_state::Error),
    /// 0x16f, "Trading user is not linked to this user."
    TradingUserNotLinked,
    /// 0x18e, when the computed auction price exceeds the cap.
    GasAboveMaximum {
        price: u64,
        token: usize,
    },
    /// 0x18f from the available balance check at 0x2c32907.
    InsufficientGas {
        price: u64,
        token: usize,
    },
    /// The bucket timestamp cannot be represented by the native calendar.
    InvalidAuctionTime,
    MissingStakeCounts(Address),
    /// 0x154 with the qword stored at output +0x18.
    Overflow(u64),
    /// 0x174 carries the resolved pair index, including for outcome assets.
    SpotNotSupported(usize),
    /// 0x104 with the static operation name at +8.
    PerpOnly(&'static str),
    /// The native error word. Some arms also carry a payload.
    Rejected(u16),
    AssetOutOfRange(usize),
}

#[derive(Clone, Copy, Debug)]
pub struct ActionView<'a> {
    pub bytes: &'a [u8],
    /// Detached string contents, keyed by vector header offset from the tag.
    /// Order uses +0x20 for the builder's raw 32-byte share records.
    /// Outcome and oracle row headers use bytes.len() + the offset in rows.
    pub strings: &'a [(usize, &'a [u8])],
    /// Referent of +0x10 for batch modify, cancels and order.
    /// Outcome operations use the active operation's vector of rows.
    /// Arm 24 concatenates both ordered price maps, 48 bytes per pair.
    /// Arm 9 uses logical 104-byte validator/signature records.
    /// Arm 13 concatenates ordered u32 assets then ordered child addresses.
    pub rows: &'a [u8],
    /// Referent of +0x20 for MultiSig.
    pub inner: Option<&'a Self>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HandlerArgs<'a> {
    /// Original-key account preparation at 0x2a88af0, after both windows.
    PrepareVault(crate::vault::Prepared),
    /// Withdraw3 after the original user's keyed windows, before 0x2c3edb0.
    PrepareWithdraw3 {
        class: u8,
        payload: &'a [u8],
    },
    /// 0x2c6bcf0 prepares the same token on both sides, before amount checks.
    PrepareStakeDeposit {
        class: u8,
        token: usize,
        amount: u64,
    },
    /// The admitted withdrawal before its close/settlement work.
    VaultWithdrawal(crate::vault::Withdrawal),
    /// The two ordered sets passed to the DEX 0 operation at 0x447adf0.
    NetChildVaultPositions(crate::vault::netting::Request),
    /// Normalized price maps passed to 0x2c509b0 in arm 24.
    ReferenceOracle(crate::reference_oracle::Update),
    /// Best-effort follow-up at 0x3688f90, after a successful publication.
    /// Its return value is discarded at 0x23991c6.
    EpochPublished {
        latest: u64,
    },
    /// The decided vote passed to 0x2913750 in arm 21. Success replies
    /// tag 0x0a, 1 (`HandlerResult::DigestVote { selected: true }`).
    ApplyL1Vote(crate::l1_vote::VoteKey),
    UserOutcome(crate::outcome::UserOutcome<'a>),
    /// Deployer selected by 0x3c09c90 and the operation at action +0x20.
    OutcomeDeploy {
        deployer: Address,
        operation: u8,
        body: &'a [u8],
    },
    /// Converted inputs in the call order of 0x2c5bac0.
    SettleOutcomes(crate::outcome::Settlements<'a>),
    None,
    Borrowed(&'a [u8]),
    Values(u64, Option<u64>),
    /// Inputs to the per-item loop at 0x2702b60.
    BatchModify {
        rows: Vec<Change>,
        mode: u8,
    },
    /// Single change at 0x2c26ca0, after the market and spot checks.
    Modify {
        change: Change,
        mode: u8,
        market: Market,
    },
    /// Inputs to the removal path at 0x2c2f020, after the spot guard.
    TwapCancel {
        market: Market,
        id: u64,
    },
    /// Through the initial market guards in 0x2753840 and 0x22e7f80.
    TwapOrder(crate::twap_order::Order),
    TrailingStop(crate::trailing_stop::Order),
    /// The owned rows and optional builder before individual preparation.
    Order(crate::order_batch::Batch),
    /// 0x2c2d6f0 receives the signed amount. The isBuy field is unused here.
    UpdateIsolatedMargin {
        perp: usize,
        ntli: i64,
    },
    /// The binary64 argument in xmm0 at 0x2c2f930, preserved bit for bit.
    TopUpStrictIsolatedMargin {
        perp: usize,
        leverage_bits: u64,
    },
    /// 0x2c2cf50 receives isCross before the full u32 leverage.
    UpdateUserLeverage {
        perp: usize,
        is_cross: bool,
        leverage: u32,
    },
    /// Captured fields and mode passed to 0x2c3adf0 at 0x2c6772b.
    Hip3LiquidatorTransfer {
        dex: usize,
        name: String,
        ntl: u64,
        is_deposit: bool,
        mode: u64,
    },
    /// Converted rows consumed by 0x2704e50 in input order.
    Cancel {
        rows: Vec<Cancellation>,
        kind: CancelKind,
        mode: u8,
    },
    /// 0x2bed270 is called with the fixed three-word value at 0x5ff7b8.
    ReassessFees([u32; 3]),
    /// Inputs at validator-key decoding (slot 0x64e2068), after membership.
    RegisterValidator {
        mode: u8,
        key: &'a [u8; 32],
        payload: &'a [u8; 196],
    },
    /// After the payer debit, 0x4479590 is called with (DEX 0, 0, fee,
    /// referral state). The beneficiary counter changes on return.
    DistributeWeightFee {
        fee: u64,
    },
    /// 0x2c767d0 receives the original key twice for both agent forms.
    AgentAbstraction {
        mode: u8,
        flag: bool,
    },
    /// User forms pass this account, the original caller and flag 1.
    /// The callee at 0x2c767d0 tests the low byte of the mode register.
    UserAbstraction {
        account: Address,
        mode: u32,
        flag: bool,
    },
    /// Inputs at the transfer-specific exchange call, after local guards.
    Transfer(crate::transfers::Transfer<'a>),
    /// DEX 0 call at 0x2c037e7. The direction is the inverted toPerp byte.
    UsdClassTransfer {
        account: Address,
        amount: u64,
        direction: u8,
    },
    /// Arm 53 passes an optional decoded signer set to 0x2c77bb0.
    ConvertToMultiSigUser(Option<crate::multisig_signers::MultiSigSigners>),
    /// The shared argument at 0x2c74e40 for arms 56 and 74. An absent amount leaves
    /// the second qword unspecified. Only the low byte of kind is copied.
    SystemBole {
        amount: Option<u64>,
        token: usize,
        kind: u8,
    },
    /// The original caller, this user and the bounded token go to 0x2c58320.
    DeployerSendToEvmForFrozenUser {
        user: &'a Address,
        token: usize,
    },
    /// The last argument to 0x2c544f0 points to two words before the token.
    FinalizeEvmContract {
        token: usize,
        prefix: &'a [u8; 16],
    },
}

pub(crate) fn load(bytes: &[u8], offset: usize, width: usize) -> Result<u64, DispatchError> {
    let mut result = [0; 8];
    let src = bytes
        .get(offset..offset + width)
        .ok_or(DispatchError::Truncated)?;
    result[..width].copy_from_slice(src);
    Ok(u64::from_le_bytes(result))
}

impl<'a> ActionView<'a> {
    pub fn inline(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            rows: &[],
            strings: &[],
            inner: None,
        }
    }

    pub fn arm(&self) -> Result<&'static RouterArm, DispatchError> {
        let tag = load(self.bytes, 0, 8)?;
        arm_for_tag(tag).ok_or(DispatchError::InvalidTag(tag))
    }

    /// Actual third input to a handler (after exchange and user).
    pub fn arguments(&self) -> Result<HandlerArgs<'a>, DispatchError> {
        Ok(match self.arm()?.arg_shape {
            ArgShape::None => HandlerArgs::None,
            ArgShape::TagPointer => HandlerArgs::Borrowed(self.bytes),
            ArgShape::TagPointerPlus8 => HandlerArgs::Borrowed(&self.bytes[8..]),
            ArgShape::PayloadLoads {
                rcx_offset,
                rcx_bytes,
                r8,
            } => {
                let value =
                    |(offset, width): (u8, u8)| load(self.bytes, offset.into(), width.into());
                HandlerArgs::Values(value((rcx_offset, rcx_bytes))?, r8.map(value).transpose()?)
            }
        })
    }

    pub(crate) fn nested(&self) -> Result<&'a Self, DispatchError> {
        load(self.bytes, 0x20, 8)?;
        self.inner.ok_or(DispatchError::MissingInner)
    }

    fn string(&self, offset: usize) -> Result<&'a [u8], DispatchError> {
        self.bounded_string(offset, 100)
    }

    pub(crate) fn bounded_string(
        &self,
        offset: usize,
        limit: u64,
    ) -> Result<&'a [u8], DispatchError> {
        self.detached_string(offset, load(self.bytes, offset + 16, 8)?, limit)
    }

    pub(crate) fn detached_string(
        &self,
        offset: usize,
        length: u64,
        limit: u64,
    ) -> Result<&'a [u8], DispatchError> {
        if length > limit {
            return Err(DispatchError::Rejected(0x158));
        }
        if length == 0 {
            return Ok(&[]);
        }
        self.strings
            .iter()
            .find(|(at, _)| *at == offset)
            .map(|(_, value)| *value)
            .filter(|value| value.len() as u64 == length)
            .ok_or(DispatchError::InvalidReference(offset))
    }

    pub(crate) fn text(&self, offset: usize) -> Result<&'a str, DispatchError> {
        std::str::from_utf8(self.string(offset)?).map_err(|_| DispatchError::InvalidText(offset))
    }

    fn leaf(&self) -> Result<(usize, &Self), DispatchError> {
        let mut current = self;
        loop {
            let index = current.arm()?.index;
            if index != MULTISIG_ARM_INDEX {
                return Ok((index, current));
            }
            current = current.nested()?;
        }
    }

    fn records(&self, stride: usize) -> Result<std::slice::ChunksExact<'a, u8>, DispatchError> {
        let n = load(self.bytes, 0x18, 8)? as usize;
        if n.checked_mul(stride) != Some(self.rows.len()) {
            return Err(DispatchError::InvalidRows);
        }
        Ok(self.rows.chunks_exact(stride))
    }

    /// Only used after selection has verified the length and stride.
    fn converted<const N: usize, T: From<&'a [u8; N]>>(&self) -> Vec<T> {
        let (rows, tail) = self.rows.as_chunks::<N>();
        debug_assert!(tail.is_empty());
        rows.iter().map(T::from).collect()
    }

    /// 0x36c30f0 and its batch predicate 0x41d5cb0. Oversized batches
    /// classify as reducing but fail selection with 0x158.
    pub fn reducing(&self) -> Result<bool, DispatchError> {
        let (index, action) = self.leaf()?;
        Ok(match index {
            3 | 4 | 18 | 35 => true,
            2 if load(action.bytes, 0x18, 8)? > 10_000 => true,
            2 => action.records(0x50)?.all(|row| row[0x4e] != 0),
            12 => load(action.bytes, 0x56, 1)? != 0,
            14 => action.records(0x38)?.all(|row| row[0x36] != 0),
            36 => load(action.bytes, 0x55, 1)? != 0,
            _ => false,
        })
    }
}

#[derive(Default, Debug)]
pub struct SelectorState {
    /// Effective reverse mapping for 0x46aa570. The stored market must
    /// also round-trip via its first token in 0x46aac00.
    pub outcomes: std::collections::BTreeMap<(usize, u8), usize>,
    pub token_outcomes: std::collections::BTreeMap<usize, (usize, u8)>,
    pub deposit_token: Option<usize>,
    pub sends_disabled: bool,
    /// Successful token-name resolutions by 0x46dbba0, including aliases.
    pub token_names: std::collections::BTreeMap<Vec<u8>, usize>,
}

impl SelectorState {
    /// Translate the u32 asset used by the vector and scalar collectors.
    pub fn market(&self, state: &TradingState, asset: u32) -> Result<Market, DispatchError> {
        let raw = asset as usize;
        let invalid = DispatchError::Rejected(0x195);
        let perp = match raw {
            0..10_000 => raw,
            10_000..110_000 => {
                let index = raw - 10_000;
                let [first, _] = *state.spot.pairs.get(index).ok_or(invalid)?;
                if state.spot.classified.contains(&first)
                    || self.token_outcomes.contains_key(&first)
                {
                    return Err(invalid);
                }
                return Ok(Market::Spot(index));
            }
            110_000..100_000_000 => raw - 100_000,
            _ => {
                let n = raw - 100_000_000;
                let side = (n % 10) as u8;
                if side > 1 {
                    return Err(invalid);
                }
                let id = (n / 10, side);
                let index = *self.outcomes.get(&id).ok_or(invalid)?;
                let [first, _] = *state.spot.pairs.get(index).ok_or(invalid)?;
                if self.token_outcomes.get(&first) != Some(&id) {
                    return Err(invalid);
                }
                return Ok(Market::Spot(index));
            }
        };
        if state
            .dexes
            .get(perp / 10_000)
            .is_none_or(|dex| perp % 10_000 >= dex.market_count)
        {
            return Err(DispatchError::AssetOutOfRange(perp));
        }
        Ok(Market::Perp(perp))
    }

    // 0x446af70 takes the first row for an empty name. Only 0x446ad60
    // reserves "spot", which contributes no DEX key.
    pub(crate) fn dex(state: &TradingState, name: &[u8]) -> Result<usize, DispatchError> {
        if name.is_empty() {
            return if state.dexes.is_empty() {
                Err(DispatchError::MissingDexRoot)
            } else {
                Ok(0)
            };
        }
        state
            .dexes
            .iter()
            .position(|row| row.name.as_deref() == Some(name))
            .ok_or(DispatchError::Rejected(0x156))
    }

    // Table 0x5fe5ac. Some subactions validate a list or a market before
    // yielding its owning DEX. The resolver returns that DEX index. For
    // 0x2c4faf0 the native return is instead a perp index.
    fn deployment(
        action: &ActionView<'_>,
        state: &TradingState,
        resolve: impl FnOnce(u64, &[u8]) -> Result<usize, DispatchError>,
    ) -> Result<Selection, DispatchError> {
        use AdmissionKey::Explicit;
        let kind = load(action.bytes, 8, 1)? as u8;
        let dex_by_name = |offset| Self::dex(state, action.string(offset)?);
        let index = match kind {
            // registerAsset/registerAsset2 (arm 0x2948061). A name with no
            // row is accepted when the schema word at +0x10 is Some: the 0x156
            // is dropped (0x294861a) and the payload byte +0x45 is the flag.
            0 | 1 => match dex_by_name(0x80) {
                Err(DispatchError::Rejected(0x156)) if load(action.bytes, 0x10, 8)? != 1 << 63 => {
                    return Ok(Selection::from([Explicit(
                        load(action.bytes, 0x45, 1)? != 0,
                    )]));
                }
                found => found?,
            },
            17 => dex_by_name(0x80)?,
            2 => dex_by_name(0x50)?,
            4 | 11 | 14 | 16 => dex_by_name(0x10)?,
            5 => dex_by_name(0x20)?,
            3 | 15 => {
                let offset = if kind == 3 { 0x10 } else { 0x28 };
                // 0x2c4fb01 checks the coin header before parsing its referent.
                if load(action.bytes, offset + 0x10, 8)? > 100 {
                    return Err(DispatchError::Rejected(0x158));
                }
                resolve(0x2c4faf0, &action.bytes[offset..])? / 10_000
            }
            6..=10 | 12 | 13 => {
                // All five map helpers read the count at header +0x18.
                let count = load(action.bytes, 0x28, 8)?;
                if count > 10_000 {
                    return Err(DispatchError::Rejected(0x158));
                }
                // With no keys the collector has no DEX (e.g. 0x2c66b7e).
                if count == 0 {
                    return Err(DispatchError::Rejected(0xf8));
                }
                let target = match kind {
                    6 => 0x2c66a20,
                    7 => 0x2c66fe0,
                    8..=10 => 0x2c66730,
                    12 => 0x2c672c0,
                    _ => 0x2c66d00,
                };
                resolve(target, &action.bytes[0x10..])?
            }
            _ => return Err(DispatchError::InvalidDeployment(kind)),
        };
        let dex = state
            .dexes
            .get(index)
            .ok_or(DispatchError::InvalidDexIndex(index))?;
        // The Main row gives false whatever its +0x408 (0x29482ef, 0x294834b).
        let mut keys = Selection::from([Explicit(dex.name.is_some() && dex.approvals.is_some())]);
        if kind == 16 {
            keys.insert(Explicit(load(action.bytes, 0x75, 1)? != 0));
        }
        Ok(keys)
    }

    /// 0x2bdb5b0. Lookup errors precede both shared checks. Only HIP-3
    /// deployment list and market validation use the external resolver.
    pub fn select(
        &self,
        action: &ActionView<'_>,
        state: &TradingState,
        lookup: impl FnOnce(u64, &[u8]) -> Result<usize, DispatchError>,
    ) -> Result<Selection, DispatchError> {
        use AdmissionKey::{Dex, Market, Outcome, Token};
        let (i, a) = action.leaf()?;
        let data = a.bytes;
        let mut keys = Selection::new();
        let mut add_market = |bytes: &[u8], offset| {
            let asset = load(bytes, offset, 4)? as u32;
            keys.insert(Market(self.market(state, asset)?));
            Ok::<(), DispatchError>(())
        };
        match i {
            2 | 3 | 4 | 14 => {
                if i != 14 && load(data, 0x18, 8)? > 10_000 {
                    return Err(DispatchError::Rejected(0x158));
                }
                let (stride, offset) = match i {
                    2 => (0x50, 0x38),
                    3 => (0x10, 8),
                    4 => (0x14, 0x10),
                    _ => (0x38, 0x20),
                };
                for row in a.records(stride)? {
                    add_market(row, offset)?;
                }
            }
            12 => add_market(data, 0x40)?,
            35 | 37 => add_market(data, 0x10)?,
            36 => add_market(data, 0x50)?,
            38 => add_market(data, 0x20)?,
            39 => add_market(data, 0xc)?,
            89 => add_market(data, 0x58)?,
            7 | 10 | 13 | 32 | 42..=44 | 48 | 51 | 59 => {
                keys.insert(Dex(0));
            }
            40 => return Ok(crate::transfers::keys(0, Some(0), Some(0))),
            57 | 71 => {
                let mut endpoints = [None; 2];
                if i == 71 {
                    let tags = [load(data, 8, 4)? == 1, load(data, 24, 8)? != 0];
                    for (slot, present) in tags.into_iter().enumerate() {
                        if present {
                            let index = load(data, 16 + slot * 16, 8)? as usize;
                            if index >= state.dexes.len() {
                                return Err(DispatchError::Rejected(0x156));
                            }
                            endpoints[slot] = Some(index);
                        }
                    }
                }
                let token = load(data, if i == 57 { 8 } else { 40 }, 8)? as usize;
                if token >= state.spot.frozen.len() {
                    return Err(DispatchError::Rejected(0xfa));
                }
                return Ok(crate::transfers::keys(token, endpoints[0], endpoints[1]));
            }
            62 | 91 => {
                keys.insert(Token(
                    self.deposit_token.ok_or(DispatchError::Rejected(0x10a))?,
                ));
            }
            79 | 88 | 90 => {
                keys.insert(Outcome);
            }
            68 => return Self::deployment(a, state, lookup),
            82 => {
                keys.insert(Dex(Self::dex(state, a.string(8)?)?));
            }
            29 | 69 | 75 | 81 => {
                let endpoint = |name: &[u8]| {
                    if name == b"spot" {
                        Ok(None)
                    } else {
                        Self::dex(state, name).map(Some)
                    }
                };
                let (token, from, to) = if matches!(i, 69 | 81) {
                    // 0x2c36940 runs after all three length checks.
                    let from = a.string(0x20)?;
                    let to = a.string(0x38)?;
                    let token = a.string(0x50)?;
                    (token, endpoint(from)?, endpoint(to)?)
                } else {
                    (a.string(if i == 29 { 0x20 } else { 8 })?, None, None)
                };
                if self.sends_disabled {
                    return Err(DispatchError::Rejected(0x108));
                }
                let index = *self
                    .token_names
                    .get(token)
                    .ok_or(DispatchError::Rejected(0x107))?;
                if i == 75 {
                    keys.insert(Token(index));
                    if let Some(dex) = endpoint(a.string(0x38)?)? {
                        keys.insert(Dex(dex));
                    }
                } else {
                    return Ok(crate::transfers::keys(index, from, to));
                }
            }
            _ => {}
        }
        Ok(keys)
    }
}

/// 0x2c2c470 and 0x2c2f7d0 call exactly the first two groups of eight.
/// Three further addresses used in nonce admission do not participate.
pub fn tracks_cancel_time(user: &[u8; 20]) -> bool {
    l1_shared::nonce_set::EXPANDED_WINDOW_ADDRESSES[..16].contains(user)
}

/// Arm 85 (0x2cfe960, 0x58c3680, 0x58c3830) checks only the submitted
/// trader's link. The signing account must be its staking peer.
pub fn check_trading_link(
    link: Option<&node115_staking::link_staking_state::Link>,
    original: Address,
) -> Result<(), DispatchError> {
    match link {
        Some(row) if row.tag == 1 && row.peer == original => Ok(()),
        _ => Err(DispatchError::TradingUserNotLinked),
    }
}

pub struct Admission<'a> {
    pub overrides: Overrides<'a>,
    pub aliases: AliasTable<'a>,
    /// Initial +0xb78 keys. Use `is_restricted` to include handler writes.
    pub restricted: &'a BTreeSet<Address>,
    pub selector: &'a SelectorState,
    pub state: &'a mut TradingState,
    pub accounts: &'a mut crate::accounts::AccountState,
}

impl Admission<'_> {
    pub fn is_restricted(&self, key: &Address) -> bool {
        self.restricted.contains(key) || self.accounts.added_restrictions.contains(key)
    }

    /// 0x2cfe960 and 0x58c3680 check only the trading side of the link.
    /// An existing restriction succeeds without modifying either link.
    pub fn disable_trading_user(
        &mut self,
        original: Address,
        trading: Address,
    ) -> Result<(), DispatchError> {
        check_trading_link(self.accounts.staking_links.get(&trading), original)?;
        if !self.restricted.contains(&trading) {
            self.accounts.added_restrictions.insert(trading);
        }
        Ok(())
    }

    /// The wrapper passes the effective user to both checks and the original
    /// user to the delegated action. Selection errors precede state writes.
    pub fn admit(
        &mut self,
        action: &ActionView<'_>,
        original: Address,
        lookup: impl FnOnce(u64, &[u8]) -> Result<usize, DispatchError>,
    ) -> Result<Address, DispatchError> {
        action.arguments()?;
        let effective = match self.overrides.resolve(&original) {
            Some(key) => key,
            None => self.registered_owner(&original)?.unwrap_or(original),
        };
        let reducing = action.reducing()?;
        if !reducing && (self.is_restricted(&original) || self.is_restricted(&effective)) {
            return Err(DispatchError::Rejected(PRIOR_KEY_REJECT_CODE));
        }
        let keys = self.selector.select(action, self.state, lookup)?;
        self.state
            .check(effective, keys, reducing)
            .map_err(DispatchError::Rejected)?;
        Ok(effective)
    }
}

/// Fields consumed after the two shared checks, in the central handlers.
/// The timed and nested routers have separate inline branches.
#[derive(Default)]
pub struct HandlerContext {
    pub borrow_lend: Option<crate::account_preparation::borrow_lend::Settings>,
    /// Exchange +0x728..+0x747 on paths through 0x239e390.
    pub account_limits: Option<crate::account_windows::Limits>,
    /// Exchange +0x3858. Required for a positive group priority bid.
    pub order_delay: Option<action_wire::delay::DelayConfig>,
    pub twap: crate::twap_order::Settings,
    /// Exchange +0xa71. Arm 89 uses the same perp size metadata as arm 36.
    pub trailing_stop_enabled: bool,
    /// Native token supply inputs for the proposal gate at 0x2484923.
    pub proposal_supply: Option<crate::governance::ProposalSupply>,
    /// Kind-zero report at 0x3c48404 when the final staking deduction
    /// exceeds the remaining proposal supply. Earlier floors are silent.
    pub report_proposal_supply_underflow: Option<fn()>,
    /// Exchange +0x28 and +8 when the event tag is 1, absent for other tags.
    pub event_words: Option<[u64; 2]>,
    /// Per-user category counts from 0x2c58c70 with its fourth argument zero.
    pub stake_counts: std::collections::BTreeMap<Address, [u64; 4]>,
    /// Kind-zero quantity diagnostic at 0x2c698f0 and 0x2c59780. Runs once
    /// per carrying addition, only after all four products succeed.
    pub report_stake_sum_overflow: Option<fn()>,
    pub mode_b9a: u8,
    /// Exchange +0xd98. The stream uses the keys of this address map.
    pub stream_members: BTreeSet<Address>,
    pub reference_oracle: crate::reference_oracle::ReferenceContext,
    /// The B-tree at +0xdb8 is searched with the original user.
    pub validators: BTreeSet<Address>,
    /// Staking +0xd0, ordered by the 20-byte key. The signer is at value +0x3c.
    pub validator_signers: std::collections::BTreeMap<Address, Address>,
    /// Exchange +0x10, compared to the incoming digest height.
    pub current_height: u64,
    /// Keys in the 32-byte validator tree at (exchange +0x3f08) +0x68.
    pub registration_keys: BTreeSet<[u8; 32]>,
    /// Active-epoch snapshot store at exchange +0x3f08.
    pub snapshots: node115_staking::SnapshotStore,
    /// Resolved Bridge2 address for Local or Sandbox, supplied offline.
    pub local_bridge_contract: Option<Address>,
    /// Effective membership returned by 0x3c3b2b0 for a mode and user.
    pub signers: BTreeSet<(u8, Address)>,
    /// Weights from the selected snapshot (0x3c3c585). A missing snapshot
    /// exits without recording a peer vote at 0x3c3c565 or 0x3c3c56e.
    pub jail_weights: Option<std::collections::BTreeMap<Address, u64>>,
    /// Exempt signers denied by the additional 0x3c377b0 self-jail guard.
    pub self_jail_blocked: BTreeSet<Address>,
    /// Arm 21: the l1 vote tracker, staking state and time. Without it the
    /// vote is forwarded unrecorded after the entry checks.
    pub l1_vote: Option<crate::l1_vote::VoteContext>,
    /// Per-DEX and spot volume snapshots consumed by 0x2a8ae60.
    pub cancel_volumes: crate::schedule_cancel::Volumes,
    /// Exchange clock at +0x60 for scheduled cancellation and other account writes.
    pub now: Option<crate::set_referrer::Moment>,
    pub flag_37d9: bool,
    pub evm_enabled: bool,
    pub flag_7b8: bool,
    pub flag_7b9: bool,
    /// Effective byte +0x3c returned by 0x2a8a770 for both transfer users.
    pub transfer_classes: std::collections::BTreeMap<Address, u8>,
    /// Unit decimals at token row +0x49 for the two text amount paths.
    pub token_decimals: std::collections::BTreeMap<usize, u8>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum HandlerResult<R> {
    /// 0x285d161 writes the derived address at +1 and result tag 7.
    SubAccountCreated(Address),
    /// 0x283b3db returns tag 2 and the newly registered key.
    VaultCreated(Address),
    /// Handler produced the success byte 0x0e locally.
    Success,
    /// 0x2c0a8c8 wraps the core's error in tag 5. Classifier and ID
    /// errors instead leave the wrapper as ordinary tag 15 failures.
    TwapCancelRejected(u16),
    /// 0x2941690 always wraps the result of 0x2c2e230 in tag 4.
    TwapOrderRejected(crate::twap_order::Rejection),
    /// Success tag 0 with a single failed item at 0x2c29365 or 0x2c29869.
    OrderRejected(u16),
    /// Success tag 0 with one 0x70-byte item per order: a status (word 0x1a2
    /// at +0, status at +8) or a failed item whose error has a static text.
    /// See RE-010-node115-order-status-writers for the tag 0 and 1 writers.
    Orders(Vec<Result<crate::reply::OrderStatus, u16>>),
    /// Tag 0x0a and the new-selection byte at +1 (0x283aeaa, 0x294ff6a).
    /// Arm 21 uses the same tag with byte 0 when the vote did not fire.
    DigestVote {
        selected: bool,
    },
    /// Tag 0x0b followed by the ID at +1 (0x2484bdb).
    ProposalCreated([u8; 32]),
    Forwarded(R),
}

pub struct HandlerCall<'a> {
    pub arm: &'static RouterArm,
    pub original: Address,
    pub effective: Address,
    /// Arguments after local checks and any recovered argument conversion.
    /// `action.arguments()` always gives the original entry arguments.
    pub arguments: HandlerArgs<'a>,
    pub action: ActionView<'a>,
}

impl Admission<'_> {
    /// Shared 0x2c59480 gate for categories 2 and 3.
    pub(crate) fn check_deployment_stake(
        &self,
        user: Address,
        context: &HandlerContext,
        category: StakeRequirementCategory,
    ) -> Result<(), DispatchError> {
        if self
            .accounts
            .staking_links
            .get(&user)
            .is_some_and(|link| link.tag != 0)
        {
            return Err(DispatchError::Rejected(0x118));
        }
        let volume = |key| context.cancel_volumes.aggregate(key).scaled;
        let total = self
            .accounts
            .sub_accounts
            .children
            .get(&user)
            .into_iter()
            .flatten()
            .fold(volume(user), |sum, child| {
                sum.saturating_add(volume(child.address))
            });
        if total > 2_000_000_000 {
            return Err(DispatchError::Rejected(0x119));
        }
        let (_, required) = self
            .accounts
            .required_stake(user, context, Some(category))?;
        if self
            .accounts
            .stake_balances(user)
            .is_none_or(|(_, _, available)| available < required)
        {
            return Err(DispatchError::Rejected(0x11a));
        }
        Ok(())
    }

    /// Run the shared checks and the recovered local branches. The continuation
    /// owns the rest of the selected handler, including downstream effects.
    pub fn handle<'a, R>(
        &mut self,
        action: ActionView<'a>,
        original: Address,
        context: &HandlerContext,
        lookup: impl FnOnce(u64, &[u8]) -> Result<usize, DispatchError>,
        continuation: impl FnOnce(HandlerCall<'a>) -> R,
    ) -> Result<HandlerResult<R>, DispatchError> {
        use crate::admission::TIMED_ROUTER_MAX_CWITHDRAW_WORD as LIMIT;
        use DispatchError::{Overflow, Rejected};
        let effective = self.admit(&action, original, lookup)?;
        let arm = action.arm()?;
        let word = |offset| load(action.bytes, offset, 8);
        let check_limit = |value| {
            if value >= LIMIT {
                Err(Overflow(value))
            } else {
                Ok(())
            }
        };
        let checked_token = |offset| {
            let token = word(offset)? as usize;
            if token >= self.state.spot.frozen.len() {
                return Err(Rejected(0xfa));
            }
            Ok(token)
        };
        match arm.index {
            0 => return Ok(HandlerResult::Success),
            1 => {
                self.accounts.approve_agent(&action, original, context)?;
                return Ok(HandlerResult::Success);
            }
            9 => {
                let store = self
                    .accounts
                    .epochs
                    .as_mut()
                    .ok_or(DispatchError::MissingEpochStore)?;
                let latest = crate::force_epoch::apply(store, &action, context.mode_b9a)?;
                let _ = continuation(HandlerCall {
                    arm,
                    original,
                    effective,
                    arguments: HandlerArgs::EpochPublished { latest },
                    action,
                });
                return Ok(HandlerResult::Success);
            }
            88 => return self.activate_outcome_deployer(&action, original, context),
            6 => return self.create_sub_account(&action, original, context),
            55 => return self.start_fee_trial(&action, original, context),
            42 => return self.distribute_vault(&action, original),
            43 => return self.accounts.vaults.modify(&action, original),
            31 => return self.accounts.sub_accounts.modify(&action, original),
            32 => return self.sub_account_transfer(&action, original, context),
            15 | 19 | 26 | 54 if word(0x18)? > 100 => return Err(Rejected(0x158)),
            5 => {
                self.accounts.rewards.claim(original, self.state)?;
                return Ok(HandlerResult::Success);
            }
            15 => return self.accounts.register(original, action.text(8)?),
            80 => return self.accounts.gossip_bid(original, &action, context),
            11 => {
                let mode = *action.bytes.get(0x45).ok_or(DispatchError::Truncated)?;
                let peer = action.bytes[0x30..0x44].try_into().unwrap();
                return self.accounts.link_staking(original, peer, mode);
            }
            84 => {
                use action_wire::user::Aqav2Role;
                // 0x2c0564f copies the original user, not the admission alias.
                if checked_token(8)? != 0 {
                    return Err(Rejected(0x101));
                }
                if self.accounts.aqav2_roles.contains_key(&original)
                    || context
                        .stake_counts
                        .get(&original)
                        .is_some_and(|c| c[2] != 0)
                {
                    return Err(Rejected(0x102));
                }
                let role = match load(action.bytes, 16, 1)? {
                    0 => Aqav2Role::Technical,
                    1 => Aqav2Role::Treasury,
                    other => return Err(DispatchError::InvalidAqav2Role(other as u8)),
                };
                self.check_deployment_stake(
                    original,
                    context,
                    StakeRequirementCategory::Category2,
                )?;
                self.accounts.aqav2_roles.insert(original, role);
                return Ok(HandlerResult::Success);
            }
            85 => {
                let trading = action
                    .bytes
                    .get(0x30..0x44)
                    .ok_or(DispatchError::Truncated)?;
                self.disable_trading_user(original, trading.try_into().unwrap())?;
                return Ok(HandlerResult::Success);
            }
            19 => return self.accounts.set_name(original, action.text(8)?),
            22 => {
                // 0x2befe20 tests +0xd98 before reading the amount length.
                if !context.stream_members.contains(&original) {
                    return Err(Rejected(0x95));
                }
                let now = context.now.ok_or(DispatchError::MissingTime)?;
                let rate = crate::accounts::decimal_f64(action.text(8)?)?;
                // 0x3c122f0 rejects negative, nonfinite and above-one rates.
                if !(0.0..=1.0).contains(&rate) {
                    return Err(Rejected(0x155));
                }
                self.accounts.validator_rates.insert(original, (rate, now));
                return Ok(HandlerResult::Success);
            }
            23 => {
                if !context.validators.contains(&original) {
                    return Err(Rejected(0x2c));
                }
                let time = context.now.ok_or(DispatchError::MissingTime)?;
                // The two overlapping loads at 0x2c14901 and 0x2c1490c
                // copy precisely 21 bytes after the three clock words.
                let payload = action
                    .bytes
                    .get(8..29)
                    .ok_or(DispatchError::Truncated)?
                    .try_into()
                    .unwrap();
                self.accounts
                    .validator_status
                    .insert(original, (time, payload));
                return Ok(HandlerResult::Success);
            }
            26 => {
                return self.accounts.refer(
                    original,
                    action.text(8)?,
                    context.now.ok_or(DispatchError::MissingTime)?,
                )
            }
            28 => {
                // 0x2ceb570 checks the original key in the override map,
                // including self mappings. An indexed alias is permitted.
                if self.overrides.resolve(&original).is_some() {
                    return Err(Rejected(0x1c));
                }
                if self.selector.sends_disabled {
                    return Err(Rejected(0x108));
                }
                let ledger = &mut self.accounts.rewards;
                let users = &mut ledger.spot.spot_dusting_opted_out_users;
                let flag = action.bytes[8];
                if users.contains(&original) {
                    if flag & 1 != 0 {
                        return Err(Rejected(0x147));
                    }
                    users.remove(&original);
                    ledger.spot_dusting_empty_root = users.is_empty();
                } else {
                    // Only a null root takes the byte comparison at 0x2ceb7c5.
                    // A miss in a retained leaf takes the bit test at 0x2ceb81f.
                    let enabled = if users.is_empty() && !ledger.spot_dusting_empty_root {
                        flag == 1
                    } else {
                        flag & 1 != 0
                    };
                    if !enabled {
                        return Err(Rejected(0x148));
                    }
                    users.insert(original);
                    ledger.spot_dusting_empty_root = false;
                }
                return Ok(HandlerResult::Success);
            }
            54 | 70 => {
                if arm.index == 70 {
                    check_limit(word(8)?)?;
                }
                return self.accounts.approve(
                    original,
                    action,
                    arm.index == 70,
                    !self.state.dexes.is_empty(),
                );
            }
            18 => {
                let present = word(8)? & 1 != 0;
                let millis = word(16)?;
                if present && millis >= LIMIT {
                    return Err(Overflow(1));
                }
                return self
                    .accounts
                    .schedule_cancel(original, present.then_some(millis), context);
            }
            34 => {
                let amount = word(0x28)?;
                check_limit(amount)?;
                let validator = action
                    .bytes
                    .get(0x38..0x4c)
                    .ok_or(DispatchError::Truncated)?
                    .try_into()
                    .unwrap();
                let mode = *action.bytes.get(0x4d).ok_or(DispatchError::Truncated)?;
                return self
                    .accounts
                    .delegate(original, validator, amount, mode, context);
            }
            61 => {
                let amount = word(0x28)?;
                check_limit(amount)?;
                return self.accounts.withdraw(original, amount, context);
            }
            41 => {
                check_limit(word(8)?)?;
                return self
                    .accounts
                    .sign_withdrawal(original, &action.bytes[8..], context);
            }
            47 => {
                check_limit(word(48)?)?;
                let payload = action.bytes.get(8..96).ok_or(DispatchError::Truncated)?;
                return self.accounts.finalize_withdrawal(
                    original,
                    payload.try_into().unwrap(),
                    context,
                    !self.state.dexes.is_empty(),
                );
            }
            49 | 50 | 63 | 64 if context.mode_b9a == 3 => return Err(Rejected(0x91)),
            63 => {
                let flag = *action.bytes.get(0x31).ok_or(DispatchError::Truncated)?;
                return self.accounts.modify_staking_user(original, flag, context);
            }
            49 => return self.accounts.governance_propose(original, action, context),
            50 => {
                let key = action
                    .bytes
                    .get(0x28..0x48)
                    .ok_or(DispatchError::Truncated)?;
                let choice = *action.bytes.get(0x51).ok_or(DispatchError::Truncated)?;
                return self.accounts.governance_vote(
                    original,
                    key.try_into().unwrap(),
                    choice,
                    context,
                );
            }
            60 => return self.accounts.signer(original, &action.bytes[8..], context),
            65 => {
                if !context.evm_enabled {
                    return Err(Rejected(0x92));
                }
                let byte = action.bytes[8];
                if byte != 2 {
                    self.state.evm_users.insert(original, byte);
                }
                return Ok(HandlerResult::Success);
            }
            66 => {
                let weight = word(8)?;
                check_limit(weight)?;
                let beneficiary = match action.bytes.get(16).ok_or(DispatchError::Truncated)? {
                    0 => original,
                    _ => action
                        .bytes
                        .get(17..37)
                        .ok_or(DispatchError::Truncated)?
                        .try_into()
                        .unwrap(),
                };
                let fee = self
                    .accounts
                    .debit_weight(original, beneficiary, weight, self.state)?;
                let result = continuation(HandlerCall {
                    arm,
                    original,
                    effective,
                    arguments: HandlerArgs::DistributeWeightFee { fee },
                    action,
                });
                let counter = self
                    .accounts
                    .request_weights
                    .entry(beneficiary)
                    .or_default();
                *counter = counter.saturating_add(weight);
                return Ok(HandlerResult::Forwarded(result));
            }
            67 if !context.flag_37d9 && context.mode_b9a == 3 => return Err(Rejected(0x91)),
            // 0x2399250 checks +0x42ad after both admission calls and before
            // delegating SendToEvmWithData to 0x2c33880.
            75 if !context.evm_enabled => return Err(Rejected(0x92)),
            _ => {}
        }
        let arguments = match arm.index {
            7 | 44 => match self.vault_request(&action, original, context)? {
                crate::vault::Step::Created(key) => return Ok(HandlerResult::VaultCreated(key)),
                crate::vault::Step::Applied => return Ok(HandlerResult::Success),
                crate::vault::Step::Prepare(request) => HandlerArgs::PrepareVault(request),
                crate::vault::Step::Withdrawal(request) => HandlerArgs::VaultWithdrawal(request),
            },
            13 => {
                let Some(args) = self.net_child_vault_positions(&action, original)? else {
                    return Ok(HandlerResult::Success);
                };
                args
            }
            24 => HandlerArgs::ReferenceOracle(self.reference_update(&action, original, context)?),
            // 0x285c300 checks the vote text or token name before 0x2bef7b0.
            // With a tracker context the handler records the vote under the
            // original user; a vote that does not fire replies tag 0x0a, 0.
            // One that fires goes to 0x2913750, whose error is the reply.
            21 => {
                crate::l1_vote::check_entry(&action)?;
                let recorded = match &context.l1_vote {
                    Some(votes) => crate::l1_vote::record_action(&action, original, votes)?,
                    None => None,
                };
                match recorded {
                    Some(crate::l1_vote::Recorded::Pending) => {
                        return Ok(HandlerResult::DigestVote { selected: false });
                    }
                    Some(crate::l1_vote::Recorded::Fired(vote)) => HandlerArgs::ApplyL1Vote(vote),
                    None => action.arguments()?,
                }
            }
            // Selection already checked the row count, stride and limit.
            // All three delegated actions read one more byte after the Vec.
            2 => HandlerArgs::BatchModify {
                mode: load(action.bytes, 0x20, 1)? as u8,
                rows: action.converted::<80, _>(),
            },
            3 | 4 => {
                let mode = load(action.bytes, 0x20, 1)? as u8;
                let (kind, rows) = if arm.index == 3 {
                    (CancelKind::ById, action.converted::<16, _>())
                } else {
                    (CancelKind::ByClient, action.converted::<20, _>())
                };
                let time = if tracks_cancel_time(&original) {
                    Some(context.now.ok_or(DispatchError::MissingTime)?)
                } else {
                    None
                };
                let count = &mut self.accounts.cancellation_count;
                *count = count.saturating_add(rows.len() as u64);
                if let Some(time) = time {
                    self.accounts.last_tracked_cancel = Some(time);
                }
                HandlerArgs::Cancel { rows, kind, mode }
            }
            12 => {
                // 0x2c0a36a reads a separate mode after the 80-byte row.
                let mode = load(action.bytes, 0x58, 1)? as u8;
                let row: &[u8; 80] = action.bytes[8..0x58].try_into().unwrap();
                let asset = load(row, 0x38, 4)? as u32;
                let market = self.selector.market(self.state, asset)?;
                if matches!(market, Market::Spot(_)) && self.selector.sends_disabled {
                    return Err(Rejected(0x108));
                }
                HandlerArgs::Modify {
                    change: Change::from(row),
                    mode,
                    market,
                }
            }
            35 => {
                // Slot 0x64e5b38 is called again after both admission checks.
                let asset = load(action.bytes, 0x10, 4)? as u32;
                let market = self.selector.market(self.state, asset)?;
                let id = word(8)?;
                check_limit(id)?;
                if matches!(market, Market::Spot(_)) && self.selector.sends_disabled {
                    return Ok(HandlerResult::TwapCancelRejected(0x108));
                }
                HandlerArgs::TwapCancel { market, id }
            }
            89 => HandlerArgs::TrailingStop(self.trailing_stop(&action, context)?),
            14 => match self.order_batch(&action, context)? {
                Ok(batch) => HandlerArgs::Order(batch),
                Err(code) => return Ok(HandlerResult::OrderRejected(code)),
            },
            36 => match self.twap_order(&action, &context.twap, original)? {
                Ok(order) => HandlerArgs::TwapOrder(order),
                Err(reason) => return Ok(HandlerResult::TwapOrderRejected(reason)),
            },
            37..=39 => {
                // The inner wrappers resolve the market again and reject
                // spot before inspecting the magnitude or parsing leverage.
                let offset = match arm.index {
                    37 => 0x10,
                    38 => 0x20,
                    _ => 0xc,
                };
                let asset = load(action.bytes, offset, 4)? as u32;
                let perp = match self.selector.market(self.state, asset)? {
                    Market::Perp(index) => index,
                    Market::Spot(index) => return Err(DispatchError::SpotNotSupported(index)),
                };
                match arm.index {
                    37 => {
                        let ntli = word(8)? as i64;
                        check_limit(ntli.unsigned_abs())?;
                        HandlerArgs::UpdateIsolatedMargin { perp, ntli }
                    }
                    38 => HandlerArgs::TopUpStrictIsolatedMargin {
                        perp,
                        leverage_bits: crate::accounts::decimal_f64(action.text(8)?)?.to_bits(),
                    },
                    _ => HandlerArgs::UpdateUserLeverage {
                        perp,
                        is_cross: load(action.bytes, 0x10, 1)? != 0,
                        leverage: load(action.bytes, 8, 4)? as u32,
                    },
                }
            }
            16 => {
                let payload: &[u8; 196] = action
                    .bytes
                    .get(8..0xcc)
                    .ok_or(DispatchError::Truncated)?
                    .try_into()
                    .unwrap();
                let key: &[u8; 32] = payload[0x40..0x60].try_into().unwrap();
                if !context.registration_keys.contains(key) {
                    return Err(Rejected(0x98));
                }
                HandlerArgs::RegisterValidator {
                    mode: context.mode_b9a,
                    key,
                    payload,
                }
            }
            51 | 59 => self.class_transfer(arm.index, &action, original, context)?,
            53 => HandlerArgs::ConvertToMultiSigUser(crate::multisig_signers::decode(&action)?),
            82 => {
                // 0x285e370 clones the DEX name. The amount guards run at
                // 0x2c675ef..0x2c67666 before a second lookup rejects DEX 0.
                let name = action.text(8)?.to_owned();
                let ntl = word(0x20)?;
                let is_deposit = load(action.bytes, 0x28, 1)? != 0;
                check_limit(ntl)?;
                if ntl == 0 {
                    return Err(Rejected(if is_deposit { 0x30 } else { 0x31 }));
                }
                if !ntl.is_multiple_of(1_000_000_000) {
                    return Err(Rejected(0x19b));
                }
                let dex = SelectorState::dex(self.state, name.as_bytes())?;
                if dex == 0 {
                    return Err(Rejected(0x156));
                }
                HandlerArgs::Hip3LiquidatorTransfer {
                    dex,
                    name,
                    ntl,
                    is_deposit,
                    mode: 2,
                }
            }
            56 => {
                use crate::system_bole::{BoleInput, Guard};
                // The native payload is complete. For short views preserve
                // the token rejection before requiring the kind byte.
                let Some(&kind) = action.bytes.get(0x20) else {
                    checked_token(0x18)?;
                    return Err(DispatchError::Truncated);
                };
                let input = BoleInput {
                    amount: [word(8)?, word(16)?],
                    token: word(0x18)? as usize,
                    kind,
                };
                let (amount, token, kind) = input
                    .convert::<LIMIT>(self.state.spot.frozen.len())
                    .map_err(|error| match error {
                        Guard::Token => Rejected(0xfa),
                        Guard::Zero => Rejected(0x172),
                        Guard::Overflow(value) => Overflow(value),
                    })?;
                HandlerArgs::SystemBole {
                    amount,
                    token,
                    kind,
                }
            }
            74 => {
                let token = checked_token(0x20)?;
                let kind = *action.bytes.get(0x28).ok_or(DispatchError::Truncated)?;
                // 0x2c74a96 tests the optional string's capacity before its
                // length. None skips parsing, including the decimal lookup.
                let amount = if word(8)? == 1 << 63 {
                    None
                } else {
                    Some(context.units(
                        action.text(8)?,
                        token,
                        l1_shared::decimal_scaler::ScalerMode::Exact,
                    )?)
                };
                HandlerArgs::SystemBole {
                    amount,
                    token,
                    kind,
                }
            }
            58 => HandlerArgs::DeployerSendToEvmForFrozenUser {
                token: checked_token(8)?,
                user: action
                    .bytes
                    .get(0x10..0x24)
                    .ok_or(DispatchError::Truncated)?
                    .try_into()
                    .unwrap(),
            },
            67 => HandlerArgs::FinalizeEvmContract {
                token: checked_token(0x18)?,
                // The successful token read also covers this prefix.
                prefix: action.bytes[8..0x18].try_into().unwrap(),
            },
            // 0x246cd10 supplies descriptor zero to 0x2c3bd50. In particular,
            // class two bypasses preparation at 0x2c3bf35 on this route.
            48 => match self.accounts.windows.check(original, context)? {
                Some(class) => HandlerArgs::PrepareWithdraw3 {
                    class,
                    payload: &action.bytes[8..],
                },
                None => action.arguments()?,
            },
            // Both deposit forms call 0x2c6bbf0 with the original user and
            // one qword. These are offsets from the tag, including +8.
            62 | 91 => {
                let amount = word(if arm.index == 62 { 0x28 } else { 8 })?;
                let token = self.selector.deposit_token.ok_or(Rejected(0x10a))?;
                if let Some(class) = self.accounts.windows.check(original, context)? {
                    HandlerArgs::PrepareStakeDeposit {
                        class,
                        token,
                        amount,
                    }
                } else {
                    self.after_stake_preparation(original, amount, context)?;
                    return Ok(HandlerResult::Success);
                }
            }
            79 => {
                let Some(args) = self.user_outcome(original, &action, context)? else {
                    return Ok(HandlerResult::Success);
                };
                HandlerArgs::UserOutcome(args)
            }
            90 => {
                if self.selector.sends_disabled {
                    return Err(Rejected(0x108));
                }
                let Some(args) = self.accounts.outcomes.deploy(original, &action, context)? else {
                    return Ok(HandlerResult::Success);
                };
                args
            }
            86 | 87 => {
                let tracker = if arm.index == 86 {
                    &mut self.accounts.l1_hash_votes
                } else {
                    &mut self.accounts.abci_digest_votes
                };
                let selected = tracker.vote(
                    &action.bytes[8..],
                    original,
                    context,
                    self.accounts.epochs.as_ref(),
                )?;
                return Ok(HandlerResult::DigestVote { selected });
            }
            29 | 33 | 40 | 57 | 69 | 71 | 81 => {
                HandlerArgs::Transfer(self.transfer(arm.index, &action, original, context)?)
            }
            64 => HandlerArgs::ReassessFees([0xf6401a, 0, 0]),
            72 | 78 => HandlerArgs::AgentAbstraction {
                mode: if arm.index == 72 { 2 } else { action.bytes[8] },
                flag: false,
            },
            73 | 76 | 77 => {
                let account = action
                    .bytes
                    .get(0x30..0x44)
                    .ok_or(DispatchError::Truncated)?
                    .try_into()
                    .unwrap();
                if account != original && self.registered_owner(&account)? != Some(original) {
                    return Err(DispatchError::SubAccountNotRegistered {
                        caller: original,
                        account,
                    });
                }
                let mode = match arm.index {
                    73 => u32::from((load(action.bytes, 0x45, 1)? as u8).wrapping_add(1)),
                    76 => 3 * load(action.bytes, 0x45, 1)? as u32 + 1,
                    _ => load(action.bytes, 0x44, 4)? as u32,
                };
                HandlerArgs::UserAbstraction {
                    account,
                    mode,
                    flag: true,
                }
            }
            _ => action.arguments()?,
        };
        Ok(HandlerResult::Forwarded(continuation(HandlerCall {
            arm,
            original,
            effective,
            arguments,
            action,
        })))
    }
}
