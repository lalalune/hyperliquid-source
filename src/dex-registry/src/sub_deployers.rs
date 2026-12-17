//! HIP-3 `sub_deployers` deploy-action enum, MessagePack element writer, and
//! deployment-authorization lookup.
//!
//! Anchored to node #115 evidence packet `research/work-items/dex-registry-sub-deployers-115`
//! (`0x22927f0`, `0x2bc7610`, `0x2bc6150`, `0x2299050`, `0x2eabb50` — 12,036 cases, 0 mismatches).

use std::collections::{BTreeMap, BTreeSet};

use crate::{format_address_hex, msgpack, Address};

/// All 23 HIP-3 sub-deployer action variants observed in node #115 jump tables
/// `0x2bc7610` (outer tags 0..=22) and `0x2bc6150` (`hip3Star` sub-tags 0..=7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Hip3DeployAction {
    Hip3StarModifyApproval = 0,
    Hip3StarModifyBackstopLiquidatorApproval = 1,
    Hip3StarSetReduceOnly = 2,
    Hip3StarCancel = 3,
    Hip3StarCancelAll = 4,
    Hip3StarOrder = 5,
    Hip3StarSendAsset = 6,
    Hip3StarSetOracle = 7,
    RegisterAsset = 8,
    SetOracle = 9,
    InsertMarginTable = 10,
    SetFeeRecipient = 11,
    HaltTrading = 12,
    SetMarginTableIds = 13,
    SetOpenInterestCaps = 14,
    SetFundingMultipliers = 15,
    SetMarginModes = 16,
    SetDeployerFees = 17,
    SetFundingInterestRates = 18,
    DisableDex = 19,
    SetPerpAnnotation = 20,
    MigrateDexQuoteToken = 21,
    SetFundingClamps = 22,
}

// The map compares the outer variant first (0x35bf6cd, 0x4552da8).
// The eight Star actions share outer rank 15 and compare by their inner
// discriminant at 0x35bf750. The serialized jump-table tags stay unchanged.
impl Ord for Hip3DeployAction {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.is_hip3_star(), *self as u8).cmp(&(other.is_hip3_star(), *other as u8))
    }
}

impl PartialOrd for Hip3DeployAction {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Hip3DeployAction {
    /// Complete ordered list matching jump-table indices `0..=22`.
    pub const ALL: [Self; 23] = [
        Self::Hip3StarModifyApproval,
        Self::Hip3StarModifyBackstopLiquidatorApproval,
        Self::Hip3StarSetReduceOnly,
        Self::Hip3StarCancel,
        Self::Hip3StarCancelAll,
        Self::Hip3StarOrder,
        Self::Hip3StarSendAsset,
        Self::Hip3StarSetOracle,
        Self::RegisterAsset,
        Self::SetOracle,
        Self::InsertMarginTable,
        Self::SetFeeRecipient,
        Self::HaltTrading,
        Self::SetMarginTableIds,
        Self::SetOpenInterestCaps,
        Self::SetFundingMultipliers,
        Self::SetMarginModes,
        Self::SetDeployerFees,
        Self::SetFundingInterestRates,
        Self::DisableDex,
        Self::SetPerpAnnotation,
        Self::MigrateDexQuoteToken,
        Self::SetFundingClamps,
    ];

    /// Decode from the observed 1-byte enum discriminant `0..=22`.
    pub const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::Hip3StarModifyApproval),
            1 => Some(Self::Hip3StarModifyBackstopLiquidatorApproval),
            2 => Some(Self::Hip3StarSetReduceOnly),
            3 => Some(Self::Hip3StarCancel),
            4 => Some(Self::Hip3StarCancelAll),
            5 => Some(Self::Hip3StarOrder),
            6 => Some(Self::Hip3StarSendAsset),
            7 => Some(Self::Hip3StarSetOracle),
            8 => Some(Self::RegisterAsset),
            9 => Some(Self::SetOracle),
            10 => Some(Self::InsertMarginTable),
            11 => Some(Self::SetFeeRecipient),
            12 => Some(Self::HaltTrading),
            13 => Some(Self::SetMarginTableIds),
            14 => Some(Self::SetOpenInterestCaps),
            15 => Some(Self::SetFundingMultipliers),
            16 => Some(Self::SetMarginModes),
            17 => Some(Self::SetDeployerFees),
            18 => Some(Self::SetFundingInterestRates),
            19 => Some(Self::DisableDex),
            20 => Some(Self::SetPerpAnnotation),
            21 => Some(Self::MigrateDexQuoteToken),
            22 => Some(Self::SetFundingClamps),
            _ => None,
        }
    }

    /// True for tags `0..=7`, encoded as the 1-entry map `{"hip3Star": name}`.
    pub const fn is_hip3_star(self) -> bool {
        (self as u8) <= 7
    }

    /// Decode one of the eight `Hip3Star` sub-variant names (`0..=7`),
    /// matching node #115 `0x2ba41c0` (RMP) and `0x2ba4030` (JSON).
    pub fn from_hip3_star_name(name: &str) -> Option<Self> {
        match name {
            "modifyApproval" => Some(Self::Hip3StarModifyApproval),
            "modifyBackstopLiquidatorApproval" => {
                Some(Self::Hip3StarModifyBackstopLiquidatorApproval)
            }
            "setReduceOnly" => Some(Self::Hip3StarSetReduceOnly),
            "cancel" => Some(Self::Hip3StarCancel),
            "cancelAll" => Some(Self::Hip3StarCancelAll),
            "order" => Some(Self::Hip3StarOrder),
            "sendAsset" => Some(Self::Hip3StarSendAsset),
            "setOracle" => Some(Self::Hip3StarSetOracle),
            _ => None,
        }
    }

    /// Exact variant wire string observed in `dex-registry-sub-deployers-115/name-table.tsv`.
    pub const fn wire_name(self) -> &'static str {
        match self {
            Self::Hip3StarModifyApproval => "modifyApproval",
            Self::Hip3StarModifyBackstopLiquidatorApproval => "modifyBackstopLiquidatorApproval",
            Self::Hip3StarSetReduceOnly => "setReduceOnly",
            Self::Hip3StarCancel => "cancel",
            Self::Hip3StarCancelAll => "cancelAll",
            Self::Hip3StarOrder => "order",
            Self::Hip3StarSendAsset => "sendAsset",
            Self::Hip3StarSetOracle => "setOracle",
            Self::RegisterAsset => "registerAsset",
            Self::SetOracle => "setOracle",
            Self::InsertMarginTable => "insertMarginTable",
            Self::SetFeeRecipient => "setFeeRecipient",
            Self::HaltTrading => "haltTrading",
            Self::SetMarginTableIds => "setMarginTableIds",
            Self::SetOpenInterestCaps => "setOpenInterestCaps",
            Self::SetFundingMultipliers => "setFundingMultipliers",
            Self::SetMarginModes => "setMarginModes",
            Self::SetDeployerFees => "setDeployerFees",
            Self::SetFundingInterestRates => "setFundingInterestRates",
            Self::DisableDex => "disableDex",
            Self::SetPerpAnnotation => "setPerpAnnotation",
            Self::MigrateDexQuoteToken => "migrateDexQuoteToken",
            Self::SetFundingClamps => "setFundingClamps",
        }
    }

    /// Encodes the action key in exact node #115 MessagePack bytes (`0x2bc7610` / `0x2bc6150`).
    pub fn encode_msgpack(self, out: &mut Vec<u8>) {
        if self.is_hip3_star() {
            out.push(0x81); // fixmap(1)
            msgpack::write_str(out, b"hip3Star");
        }
        msgpack::write_str(out, self.wire_name().as_bytes());
    }
}

/// Encodes one `[action, [address_hex, ...]]` element of `sub_deployers` (`0x22927f0`).
pub fn encode_sub_deployer_element(
    out: &mut Vec<u8>,
    action: Hip3DeployAction,
    addresses: &BTreeSet<Address>,
) {
    out.push(0x92); // fixarray(2)
    action.encode_msgpack(out);
    encode_address_field(out, &mut None, 2, addresses);
}

/// Emit the second tuple field at #115 0x2299050. A pending buffer
/// represents unsigned elements of an array whose declared length is
/// independent of the number already buffered. Streaming skips the header.
pub fn encode_address_field(
    out: &mut Vec<u8>,
    pending: &mut Option<Vec<u8>>,
    hint: u32,
    addresses: &BTreeSet<Address>,
) {
    if let Some(bytes) = pending {
        msgpack::write_array_len(out, hint as usize);
        for &byte in bytes.iter() {
            msgpack::write_u64(out, u64::from(byte));
        }
        *pending = None;
    }
    msgpack::write_array_len(out, addresses.len());
    for addr in addresses {
        let hex = format_address_hex(addr);
        msgpack::write_str(out, hex.as_bytes());
    }
}

/// Ordered sub-deployer permission table keyed by [`Hip3DeployAction`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubDeployers {
    pub permissions: BTreeMap<Hip3DeployAction, BTreeSet<Address>>,
}

/// Rejection of a decoded `sub_deployers` table by #115 `0x2da2f60`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubDeployerTableError {
    /// Two entries name the same action. The sequence (`0x281b430`) and map
    /// (`0x279a260`) visitors report it with the text at `0x5f7454`.
    DuplicateKey,
}

impl SubDeployerTableError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::DuplicateKey => "duplicate key",
        }
    }
}

/// Most users one action may hold once a `setSubDeployers` list is applied
/// (#115 `cmp qword [rcx+0x18], 3; ja` at `0x469e9a2`, ring form).
pub const MAX_SUB_DEPLOYERS_PER_ACTION: usize = 3;

/// One `setSubDeployers` item: #115 holds it in 22 bytes (`allowed` byte,
/// action byte, 20-byte user; `SetSubDeployerInput` at `0x7db346`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubDeployerChange {
    pub action: Hip3DeployAction,
    pub user: Address,
    pub allowed: bool,
}

/// Rejections of the `setSubDeployers` apply step (#115 `0x448cad0` and
/// `0x469e2e0`, RE-010-node115-sub-deployer-table-insert).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetSubDeployersError {
    /// The row is the Main DEX (0xf3 at `0x448caf1`).
    MainDex,
    /// An item names the DEX deployer, whether allowed or refused (0xf0).
    DeployerAsSubDeployer,
    /// Two items name the same action and user (0xf0).
    DuplicateSubDeployer,
    /// After the whole list, an action holds more than
    /// [`MAX_SUB_DEPLOYERS_PER_ACTION`] users (0xf0).
    TooManySubDeployers,
}

impl SetSubDeployersError {
    /// Status word of the result.
    pub const fn tag(self) -> u16 {
        match self {
            Self::MainDex => 0xf3,
            _ => 0xf0,
        }
    }

    /// Owned message of the 0xf0 rejections (`0x7db323`, `0x7db37d`, `0x7db367`).
    pub const fn message(self) -> Option<&'static str> {
        match self {
            Self::MainDex => None,
            Self::DeployerAsSubDeployer => Some("cannot set deployer as sub-deployer"),
            Self::DuplicateSubDeployer => Some("duplicate sub-deployer"),
            Self::TooManySubDeployers => Some("too many sub-deployers"),
        }
    }
}

impl SubDeployers {
    /// Builds the table from decoded `(action, addresses)` entries as #115
    /// `0x2da2f60` does for both visitors (RE-010-node115-sub-deployer-table-decode).
    /// The entries are kept in the [`Hip3DeployAction`] order whatever order
    /// they arrive in (#115 sorts by the same rank), entries with empty
    /// address sets are kept, and two entries for one action reject the whole
    /// table.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (Hip3DeployAction, BTreeSet<Address>)>,
    ) -> Result<Self, SubDeployerTableError> {
        let mut permissions = BTreeMap::new();
        for (action, addresses) in entries {
            if permissions.insert(action, addresses).is_some() {
                return Err(SubDeployerTableError::DuplicateKey);
            }
        }
        Ok(Self { permissions })
    }

    /// Applies a `setSubDeployers` list as #115 `0x469e2e0` does and returns
    /// the new table; `self` is left as it was, also on a rejection.
    /// Items are taken in order. Each one fails if its user is the deployer
    /// or if an earlier item named the same action and user (whatever
    /// `allowed` says). Otherwise the action gets an empty set if it has none,
    /// in rank order, and the user is inserted (`allowed`) or removed. After
    /// the list every action with an empty set is dropped, also those no item
    /// named, and any set with more than [`MAX_SUB_DEPLOYERS_PER_ACTION`] users
    /// fails the whole list.
    pub fn apply_changes(
        &self,
        deployer: &Address,
        changes: &[SubDeployerChange],
    ) -> Result<Self, SetSubDeployersError> {
        let mut next = self.clone();
        let mut seen = BTreeSet::new();
        for change in changes {
            if change.user == *deployer {
                return Err(SetSubDeployersError::DeployerAsSubDeployer);
            }
            if !seen.insert((change.action, change.user)) {
                return Err(SetSubDeployersError::DuplicateSubDeployer);
            }
            let users = next.permissions.entry(change.action).or_default();
            if change.allowed {
                users.insert(change.user);
            } else {
                users.remove(&change.user);
            }
        }
        next.permissions.retain(|_, users| !users.is_empty());
        if next
            .permissions
            .values()
            .any(|users| users.len() > MAX_SUB_DEPLOYERS_PER_ACTION)
        {
            return Err(SetSubDeployersError::TooManySubDeployers);
        }
        Ok(next)
    }

    /// Adds one user without the checks of [`Self::apply_changes`]. The
    /// other direct caller of the #115 map entry `0x3cc80a0`, the DEX creation
    /// body `0x4469de0`, inserts one `SetOracle` user this way
    /// (`0x446a471..0x446a48e`).
    pub fn grant(&mut self, action: Hip3DeployAction, addr: Address) {
        self.permissions.entry(action).or_default().insert(addr);
    }

    /// Removes one user and drops the action once its set is empty. #115
    /// drops empty sets only after a whole [`Self::apply_changes`] list, and
    /// then also those of actions no item named.
    pub fn revoke(&mut self, action: Hip3DeployAction, addr: &Address) -> bool {
        let mut remove_key = false;
        let removed = if let Some(set) = self.permissions.get_mut(&action) {
            let r = set.remove(addr);
            remove_key = set.is_empty();
            r
        } else {
            false
        };
        if remove_key {
            self.permissions.remove(&action);
        }
        removed
    }

    /// Returns `true` if `caller` is the main `deployer` or holds explicit
    /// sub-deployer authorization for `action`.
    pub fn is_authorized(
        &self,
        deployer: &Address,
        action: Hip3DeployAction,
        caller: &Address,
    ) -> bool {
        if caller == deployer {
            return true;
        }
        self.permissions
            .get(&action)
            .is_some_and(|set| set.contains(caller))
    }

    /// Encodes the full `sub_deployers` sequence matching `0x2ce6f90` + `0x2205280` + `0x22927f0`.
    pub fn encode_msgpack(&self, out: &mut Vec<u8>) {
        msgpack::write_array_len(out, self.permissions.len());
        for (&action, addrs) in &self.permissions {
            encode_sub_deployer_element(out, action, addrs);
        }
    }
}
