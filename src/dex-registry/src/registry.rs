//! Checked Perp DEX index (`Pdi`) lookup, registry storage, and cross-DEX queries.
//!
//! Anchored to node #115:
//! - `l1/src/dex_registry/perp_dex.rs:29,34` (`0x4201750`, `0x42017d0` — `Vec<PerpDex>` bounds check, stride `0x200`)
//! - `l1/src/dex_registry/clearinghouses.rs:11,17` (`0x2753a70` — `Vec<Clearinghouse>` bounds check, stride `0x510`)
//! - `l1/src/dex_registry/dex_registry.rs:37` (`0x2c774c0` — zipped `(perp_dexes, clearinghouses)` scan)

pub mod admission;
pub mod asset;
pub mod decimal;
pub mod deployer_fees;
pub mod funding;
pub mod margin_table_ids;
pub mod oracle;
pub mod tables;

use std::collections::BTreeMap;

use crate::{
    disabled_state_codec::DisabledState,
    metadata_reader::{MetadataRead, Stamp, StateRead, EPOCH},
    schema::{DexKind, DexMetadata, Hip3Limits, Hip3Schema, Hip3StarState, Hip3State},
    sub_deployers::{Hip3DeployAction, SetSubDeployersError, SubDeployerChange, SubDeployers},
    Address,
};
use asset::AssetMetadata;

/// Native struct stride observed in `0x420175e` (`shlq $0x9, %rbx` = 512 bytes) for `PerpDex`.
pub const OBSERVED_PERP_DEX_STRIDE: usize = 0x200;

/// Native struct stride observed in `0x2c775a3` (`addq $0x510, %r15` = 1,296 bytes) for `Clearinghouse`.
pub const OBSERVED_CLEARINGHOUSE_STRIDE: usize = 0x510;

/// #115 0x446aef0 passes the prefix before the first colon to 0x446af70.
/// A bare symbol uses the empty name for the main DEX.
#[inline]
pub fn dex_name_from_symbol(symbol: &str) -> &str {
    symbol.split_once(':').map_or("", |(name, _)| name)
}

/// Perp DEX Index (`0` = Main DEX, `1..` = registered HIP-3 DEXes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pdi(pub usize);

impl Pdi {
    pub const MAIN: Self = Self(0);

    pub const fn is_main(self) -> bool {
        self.0 == 0
    }
}

/// First dispatch decision for RegisterAsset (raw tags 0 and 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetRegistrationRoute {
    /// An existing HIP-3 row passed the RegisterAsset permission check.
    Existing(Pdi),
    /// Continue at 0x2c46270. Further checks can still reject creation.
    PrepareNew,
}

/// The asset record's flag byte (the handler's asset argument `+0x34`, the
/// record's second number) that the deploy dispatcher `0x2c47660` builds
/// from byte `+0x74` of a RegisterAsset action image. Raw tag 0 doubles it
/// (`add cl, cl` at `0x2c4882f`: 0 and 1 become 0 and 2); raw tag 1 copies
/// it with the rest of the 0x38-byte argument (`0x2c49143`). Other tags are
/// not RegisterAsset. Run on image bytes 0 and 1 only
/// (RE-007-i3920-register-asset-dispatch).
pub const fn register_asset_record_flag(raw_tag: u8, image_byte: u8) -> Option<u8> {
    match raw_tag {
        0 => Some(image_byte.wrapping_add(image_byte)),
        1 => Some(image_byte),
        _ => None,
    }
}

/// Address inputs to 0x2c46270. A delegate remains the caller in RDX,
/// while RCX points to the registered owner's address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AssetRegistration {
    pub route: AssetRegistrationRoute,
    pub caller: Address,
    pub deployer: Address,
}

impl AssetRegistration {
    /// Check the shared unsigned bound and the new-row branch of 0x2c46270.
    /// Inputs are raw action words and the discriminant at exchange +0x3a40.
    /// Success stops before existing-row relookup or new-row owner validation.
    pub fn check_helper_prefix(
        &self,
        word_90: u64,
        word_98: u64,
        exchange_tag: u32,
    ) -> Result<(), RegistryError> {
        if word_90 & 1 != 0 && word_98 > 0x0ccc_cccc_cccc_cccb {
            return Err(RegistryError::RegistrationValueTooLarge);
        }
        // Existing rows enter a second name lookup at 0x2c46338 and reach
        // the same 0x190 check later: `existing_registration_fee`.
        // New rows reach 0x2c4e2c0 with the byte at +0x2d set.
        if self.route == AssetRegistrationRoute::PrepareNew
            && self.caller != [0; 20]
            && exchange_tag == 2
        {
            return Err(RegistryError::RegistrationContextAbsent);
        }
        Ok(())
    }

    /// After route-specific prerequisites, call the exchange stake gate
    /// (0x2c59480) for the owner. Selector 0 adds a HIP-3 unit, 4 adds none.
    /// The callback supplies an initialized representation of the result.
    /// Preserve rejected records opaquely, including their variant payload.
    pub fn check_registration_stake(
        &self,
        check: impl FnOnce(&Address, u8) -> [u8; 112],
    ) -> Result<(), [u8; 112]> {
        if self.deployer == [0; 20] {
            return Ok(());
        }
        let selector = match self.route {
            AssetRegistrationRoute::PrepareNew => 0,
            AssetRegistrationRoute::Existing(_) => 4,
        };
        let record = check(&self.deployer, selector);
        if u16::from_le_bytes([record[0], record[1]]) == 0x1a2 {
            Ok(())
        } else {
            Err(record)
        }
    }

    /// Registration-only class gate after the helper prefix. The lookup
    /// supplies the effective byte at +0x3c of the result of 0x2a8a770.
    /// Existing rows and the zero deployer never consult it.
    pub fn check_creation_class(
        &self,
        flag_7b8: u8,
        flag_7b9: u8,
        lookup: impl FnOnce(&Address) -> u8,
    ) -> Result<(), RegistryError> {
        if self.route == AssetRegistrationRoute::PrepareNew && self.deployer != [0; 20] {
            check_account_class(lookup(&self.deployer), flag_7b8, flag_7b9)?;
        }
        Ok(())
    }

    /// Existing route of 0x2c46270 after the first name lookup and before
    /// the stake gate: the reserve check 0x45294a0, then the fee decision
    /// of 0x2c4e2c0. `metadata` and `assets` (record count, row +0x10) are
    /// the found row's. `check_helper_prefix` has already applied the
    /// `word_98` bound.
    ///
    /// - `word_90 & 1 != 0 && word_98 == 0` asks for a reserve deployment
    ///   (0x2c46319..0x2c46320). With at least [`FREE_ASSET_COUNT`] records
    ///   the reserve check runs first, even for the zero caller
    ///   (0x2c463ae..0x2c463d3).
    /// - The zero caller is exempt; otherwise an absent context
    ///   (`exchange_tag == 2`) is 0x190 on this route too (0x2c4e307,
    ///   0x2c4e310). Fewer than [`FREE_ASSET_COUNT`] records is exempt
    ///   (byte +0x2d at 0x2c4e312).
    /// - Otherwise the request takes the charge path:
    ///   [`RegistrationFee::Charge`].
    pub fn existing_registration_fee(
        &self,
        metadata: &DexMetadata,
        assets: u64,
        word_90: u64,
        word_98: u64,
        exchange_tag: u32,
    ) -> Result<RegistrationFee, RegistryError> {
        let reserve = word_90 & 1 != 0 && word_98 == 0;
        let free = assets < FREE_ASSET_COUNT;
        if reserve && !free {
            check_reserve_deployment(metadata, assets)?;
        }
        if self.caller == [0; 20] {
            return Ok(RegistrationFee::Exempt);
        }
        if exchange_tag == 2 {
            return Err(RegistryError::RegistrationContextAbsent);
        }
        if free {
            return Ok(RegistrationFee::Exempt);
        }
        Ok(RegistrationFee::Charge {
            reserve,
            // 0x2c4e334..0x2c4e347: only a reserve request whose context
            // tag byte is nonzero skips the price call 0x3be5790.
            priced: !(reserve && exchange_tag as u8 != 0),
        })
    }
}

/// Existing rows with fewer records than this pass 0x2c4e2c0 without a
/// charge (`cmpq $3, 0x10(%rsi)` / `setb` at 0x2c463ae).
pub const FREE_ASSET_COUNT: u64 = 3;

/// Byte +0x18 of the 0x2c4e2c0 result: how 0x2c46270 ends after the commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationFee {
    /// Byte 2: plain success after the commit (0x2c46e33).
    Exempt,
    /// The charge path through the gas price 0x3be5790 (`priced`) and the
    /// charge check 0x3bf4fa0 ([`RegistrationFee::fixed_charge`],
    /// [`registration_charge_affordable`]). `reserve` is byte +0x2c, which
    /// the tail 0x2c47160 uses to add one to `n_reserve_deployments_used`
    /// ([`note_reserve_deployment`]).
    Charge { reserve: bool, priced: bool },
}

/// The fee context at exchange +0x3a40 when present (tag dword != 2):
/// the tag (0x2c4e341 tests its first byte), the fixed price at +0x08 and
/// the token at +0x30.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegistrationContext {
    pub tag: u32,
    pub price: u64,
    pub token: u64,
}

impl RegistrationFee {
    /// Price and token of a [`RegistrationFee::Charge`] before the charge
    /// check, from 0x2c4e2c0. A reserve request on a context whose first
    /// byte is nonzero uses the context's fixed price and token
    /// (0x2c4e341, 0x2c4e38b, 0x2c4e38f). Every other charge calls the gas
    /// price 0x3be5790, which returns 0x18c for a nonzero first byte
    /// (0x3be57a5) and otherwise reaches its time/price helpers, which are
    /// not modelled: `Ok(None)`. `Exempt` has no charge: `Ok(None)`.
    pub fn fixed_charge(
        self,
        context: RegistrationContext,
    ) -> Result<Option<(u64, u64)>, RegistryError> {
        match self {
            RegistrationFee::Exempt => Ok(None),
            RegistrationFee::Charge { priced: false, .. } => {
                Ok(Some((context.price, context.token)))
            }
            RegistrationFee::Charge { priced: true, .. } if context.tag as u8 != 0 => {
                Err(RegistryError::RegistrationPriceClosed)
            }
            RegistrationFee::Charge { priced: true, .. } => Ok(None),
        }
    }
}

/// The charge check 0x3bf4fa0 on the payer's spot entry for the token:
/// `(total, hold)` (entry words +0x08 / +0x10), or `None` when the payer
/// has no spot row or no entry for the token (the lazy default row
/// 0x64fd958 is empty). The payer can be charged when `hold + price` does
/// not wrap and is at most `total` (0x3bf50b6..0x3bf50c2); a missing entry
/// therefore passes only a zero price. The check writes nothing.
pub const fn registration_charge_affordable(entry: Option<(u64, u64)>, price: u64) -> bool {
    let (total, hold) = match entry {
        Some(entry) => entry,
        None => (0, 0),
    };
    match hold.checked_add(price) {
        Some(needed) => needed <= total,
        None => false,
    }
}

/// The handler's tail after the commit of a charged registration and a
/// successful transfer 0x2a80930 (0x2c4714d..0x2c4719f): a reserve request
/// adds one to `n_reserve_deployments_used`, saturating at `u64::MAX`; a
/// Main row (+0x378 niche) is skipped. A plain charge changes nothing here.
/// The handler does not undo the commit when the transfer fails.
pub fn note_reserve_deployment(metadata: &mut DexMetadata, reserve: bool) {
    if let (true, DexMetadata::Hip3 { state, .. }) = (reserve, metadata) {
        state.n_reserve_deployments_used = state.n_reserve_deployments_used.saturating_add(1);
    }
}

/// Reserve deployments a HIP-3 DEX with `assets` records may have used
/// before the next is refused (0x4529501..0x4529535):
/// `7 + ((assets - used) - 3) / 5`, both subtractions saturating at zero.
pub const fn reserve_deployment_allowance(assets: u64, used: u64) -> u64 {
    7 + assets.saturating_sub(used).saturating_sub(3) / 5
}

/// The reserve-deployment check 0x45294a0 on one row.
pub fn check_reserve_deployment(metadata: &DexMetadata, assets: u64) -> Result<(), RegistryError> {
    match metadata {
        // Row +0x378 is the Main niche (0x45294a6).
        DexMetadata::Main { .. } => Err(RegistryError::ReserveUnavailableForMain),
        DexMetadata::Hip3 { state, .. } => {
            let used = state.n_reserve_deployments_used;
            if used >= reserve_deployment_allowance(assets, used) {
                Err(RegistryError::NoReserveDeploymentsRemaining)
            } else {
                Ok(())
            }
        }
    }
}

/// Inputs to the new-row arm of RegisterAsset after stake validation.
/// The perp vector and clearinghouse vector are separate in the caller.
#[derive(Clone, Copy, Debug)]
pub struct CreationInputs<'a> {
    pub perp_count: usize,
    pub full_name: &'a str,
    pub collateral: u64,
    pub asset_count: u64,
    pub flag_4d: u8,
    pub exchange_b9a: u8,
    /// Output of the collection helper at 0x3d71740.
    pub supported_collateral: &'a [u64],
}

/// Collect the supported indices passed to the new-pair search at 0x446a1f0.
/// For the two-span variant the caller supplies the resolved allocation
/// referenced by exchange +0x380. Never dereference a captured pointer.
/// The alternate iterator (capacity sentinel), malformed headers and
/// incomplete backing storage are outside this projection.
pub fn collect_ring_collateral(exchange: &[u8], storage: &[[u8; 16]]) -> Option<Vec<u64>> {
    let word = |offset| {
        let bytes = exchange.get(offset..offset + 8)?.try_into().ok()?;
        usize::try_from(u64::from_le_bytes(bytes)).ok()
    };
    let capacity = word(0x378)?;
    let len = word(0x390)?;
    if capacity == 1 << 63 || len > capacity {
        return None;
    }
    if len == 0 {
        return Some(Vec::new());
    }
    let head = word(0x388)?;
    let rows = storage.get(..capacity)?;
    if head >= capacity {
        return None;
    }
    let (front, back) = rows.split_at(head);
    let mut supported = Vec::new();
    for row in back.iter().chain(front).take(len) {
        if row[8] == 0 {
            supported.push(u64::from_le_bytes(row[..8].try_into().unwrap()));
        }
    }
    Some(supported)
}

impl<'a> CreationInputs<'a> {
    /// Snapshot both vector lengths and the same kind used by asset admission.
    /// #115 0x4469de0 receives exchange+0x3ac0 through the vector pair and
    /// exchange+0x90 through the creation argument. Short views return None.
    pub fn from_exchange(
        exchange: &[u8],
        full_name: &'a str,
        collateral: u64,
        flag_4d: u8,
        supported_collateral: &'a [u64],
    ) -> Option<Self> {
        Some(Self {
            perp_count: usize::from_le_bytes(exchange.get(0x3ad0..0x3ad8)?.try_into().ok()?),
            full_name,
            collateral,
            asset_count: u64::from_le_bytes(exchange.get(0xb8..0xc0)?.try_into().ok()?),
            flag_4d,
            exchange_b9a: *exchange.get(0xb9a)?,
            supported_collateral,
        })
    }
}

/// Return byte of the name validator shared with venue registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum DexNameStatus {
    InvalidLength = 0,
    Canonical = 1,
    InvalidCharacters = 2,
    Accepted = 3,
}

// Keep substring search out of the validator as at 0x43cd5b0.
#[inline(never)]
fn contains_fragment(fragment: &str, name: &str) -> bool {
    name.contains(fragment)
}

/// Name checks at 0x446ab10 in target return order. Reserved fragments
/// take precedence over invalid characters even inside mixed-case names.
pub fn check_dex_short_name(name: &str) -> DexNameStatus {
    if name.len() < 2 || name.len() > 4 {
        return DexNameStatus::InvalidLength;
    }
    for fragment in [
        "nyse", "cme", "hl", "hyp", "hkex", "lse", "krx", "sgx", "cboe", "ice", "usd", "eth",
        "btc", "sol",
    ] {
        if contains_fragment(fragment, name) {
            return DexNameStatus::Canonical;
        }
    }
    if !name.chars().all(|ch| ch.is_ascii_lowercase()) {
        return DexNameStatus::InvalidCharacters;
    }
    DexNameStatus::Accepted
}

/// Logical name slices for the two additional collections at offsets
/// +0x188 and +0x228 from the exchange +0x90 argument.
pub struct CreationNames<'a> {
    pub rows_68: &'a [&'a str],
    pub rows_38: &'a [&'a str],
}

/// Logical input to the asset step at 0x38b3f90. A new pair is staged,
/// and its index must still be checked when committing the result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreparedRegistration {
    Existing(Pdi),
    New {
        pdi: Pdi,
        collateral: u64,
        schema: Box<Hip3Schema>,
    },
}

/// Constructor outputs outside the recovered schema. The clearinghouse
/// index (+0x50) is represented by PerpDexSlot::pdi.
pub struct NewPair<C> {
    pub clearinghouse: C,
    pub limits: Hip3Limits,
    pub state: Hip3State,
    pub backstop_liquidator_state: Option<Vec<u8>>,
    pub ss: Option<Vec<u8>>,
    pub df: Option<Vec<u8>>,
}

/// Metadata of a new HIP-3 row as the #115 creation constructor `0x4469de0`
/// returns it. Row construction `0x447edf0` writes it at row `+0x378..+0x510`,
/// the `MainOrHip3` layout that the reloader `0x17b9270` fills, and the
/// constructor boxes the row with `0x38b4bf0`. Established on 22 creations in
/// `research/work-items/RE-007-i3920-dex-creation-success`:
/// - `schema` is the prepared schema, boxed at row `+0x4a0`;
/// - `limits` is copied from the record the creation argument points to at
///   `+0x50`;
/// - `state`: `last_settlement_time` 1970-01-01T00:00:00 (`0xf6401a`, 0, 0),
///   `deploy_time` the 12 bytes at creation `+0x60`, no reserve
///   deployments, `Na`, `m` false;
/// - no backstop deposits and no `df` entries;
/// - `ss` is present and empty when bit 0 of the creation byte `+0x4d` is set
///   (the `cmove` at `0x446a555`); otherwise row `+0x408` holds the absent
///   value `0x8000000000000001`.
pub fn created_hip3_metadata(
    schema: Box<Hip3Schema>,
    limits: Hip3Limits,
    deploy_time: Stamp,
    flag_4d: u8,
) -> MetadataRead {
    MetadataRead::Hip3 {
        limits,
        schema,
        state: StateRead {
            last_settlement_time: EPOCH,
            deploy_time,
            n_reserve_deployments_used: 0,
            disabled_state: 0,
            m: false,
        },
        backstop: Vec::new(),
        ss: (flag_4d & 1 != 0).then(Hip3StarState::default),
        df: Vec::new(),
    }
}

/// External operations on the normal RegisterAsset path through 0x38b3f90.
/// Keep the two fallible calls separate. Only the second result is
/// forwarded to the perp row. Errors can carry the complete rejection record.
pub trait RegistrationAssetStep<C> {
    type Error;

    /// 0x447d760 receives the selected clearinghouse and Main.
    fn check(&mut self, selected: &C, main: &C) -> Result<[u64; 2], Self::Error>;
    /// The live or staged slot owns the schema referenced by selected +0x4a0.
    fn check_slot(&mut self, slot: &PerpDexSlot<C>, main: &C) -> Result<[u64; 2], Self::Error> {
        self.check(&slot.clearinghouse, main)
    }

    /// 0x446bf60 receives the two success words from check.
    fn apply(&mut self, selected: &mut C, checked: [u64; 2]) -> Result<[u64; 2], Self::Error>;
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegistrationError<E> {
    Registry(RegistryError),
    Asset(E),
    /// 0x194 at 0x38b465e, before either push.
    StalePdi,
}

/// Errors returned by checked DEX registry lookups and registration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// Out-of-range PDI (matches `cmpq 0x10(%rdi), %rsi; jae` in `0x4201755` / `0x42017d5`).
    UnknownPdi { pdi: Pdi, len: usize },
    /// Duplicate HIP-3 DEX short name on registration.
    DuplicateDexName(String),
    /// Main DEX already registered at PDI 0, or attempted to register HIP-3 before Main.
    InvalidMainDexOrder,
    /// RegisterAsset name exceeds 100 bytes (0x158).
    DexNameTooLong,
    /// Perp vector already contains at least 2000 entries (0xf0).
    TooManyPerpDexes,
    /// Collateral index is outside the asset vector (0xfa).
    UnknownCollateral,
    /// Flag +0x4d conflicts with exchange byte +0xb9a (0x91).
    RegistrationModeDenied,
    /// Flag +0x4d requires collateral zero (0x101).
    NonzeroCollateralDenied,
    /// Valid index absent from the collected collateral list (0xf0).
    UnsupportedCollateral,
    /// Rejection byte from the short-name validator.
    InvalidDexName(DexNameStatus),
    /// Full name outside one through fifty bytes after collateral admission.
    InvalidDexFullNameLength,
    /// Unequal PerpDex and clearinghouse lengths (0xf0, "unexpected").
    RegistryLengthMismatch,
    /// RegisterAsset lookup and the payload word at +8 disagree (0x156).
    DexRegistrationMismatch,
    /// RegisterAsset +0x98 exceeds its conditional bound (0x154).
    RegistrationValueTooLarge,
    /// A nonzero caller needs a context pointer at 0x2c4e310 (0x190).
    RegistrationContextAbsent,
    /// 0xf0 "reserve deployments not available for main dex" (0x45294e3).
    ReserveUnavailableForMain,
    /// 0xf0 "no reserve deployments remaining" (0x4529566).
    NoReserveDeploymentsRemaining,
    /// `setFeeRecipient` names an address without a user state, or a vault
    /// (0x179 at 0x2c49b1d and 0x2c49b5e, "Invalid perp DEX fee recipient").
    InvalidFeeRecipient,
    /// The class of the new deployer or fee recipient is refused (0x180).
    RegistrationClassDenied,
    /// RegisterAsset found another non-migrated DEX for this address (0xf0).
    DeployerAlreadyRegistered,
    /// Post-stake lookup found Main or a different owner (0xf4).
    RegistrationOwnerMismatch,
    /// Caller lacks deployer or sub-deployer authority for the action.
    UnauthorizedDeployer,
    /// DEX is disabled by the user, validators or quote-token migration.
    DexDisabled(DisabledState),
    /// Raw 16 rejects Main before examining the disabled byte (0x156).
    MainDexMigration,
    /// Quote-token migration requires a user-disabled DEX.
    DexNotDisabled,
    /// The quote token has already been migrated.
    DexAlreadyMigrated,
    /// The gas price 0x3be5790 refuses a context whose first byte is
    /// nonzero (0x18c at 0x3be57aa).
    RegistrationPriceClosed,
    /// The charge check 0x3bf4fa0 failed: the payer cannot hold the price
    /// (0x18f at 0x2c4e3c4).
    RegistrationChargeUnaffordable,
}

/// `setOpenInterestCaps` rejects `Some(cap)` at or above this bound with
/// 0x154 (`movabs rax, 0x0ccccccccccccccc` at 0x2c4f267, `cmp rbp, rax; jae`).
pub const OI_CAP_LIMIT: u64 = 0x0ccc_cccc_cccc_cccc;

/// Smallest accepted `Some(cap)` (`cmp rbp, 0xf4240; jb` at 0x2c4f27a).
pub const OI_CAP_MIN: u64 = 1_000_000;

/// Most DEX-name bytes and most items raw 11 (`setSubDeployers`) accepts:
/// `cmp rcx, 0x64; jbe` at 0x2c4799d (payload arm) and `cmp r14, 0x65; jb`
/// at 0x2c489db (raw 11 body).
pub const SET_SUB_DEPLOYERS_MAX_LEN: usize = 100;

/// Class gate of a creation's deployer and of a new fee recipient
/// (0x2c4a755..0x2c4af9e): 0x180 unless the record byte +0x3c is 0 or 1, or
/// the flag +0x7b8 (class 4) or +0x7b9 (any other) is set.
fn check_account_class(class: u8, flag_7b8: u8, flag_7b9: u8) -> Result<(), RegistryError> {
    let allowed = match class {
        0 | 1 => true,
        4 => flag_7b8 != 0,
        _ => flag_7b9 != 0,
    };
    if allowed {
        Ok(())
    } else {
        Err(RegistryError::RegistrationClassDenied)
    }
}

/// What the exchange holds for the address that `setFeeRecipient` names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeRecipientAccount {
    /// The address has a user state in the clearinghouse of any DEX, Main
    /// included (0x2c493e2..0x2c494f3), or in the spot one (`0x3bfcf60`).
    pub has_state: bool,
    /// The address is a key of the vault map at +0xa18 (`0x2d9a810`).
    pub is_vault: bool,
    /// Byte +0x3c of its record from `0x2a8a770`.
    pub class: u8,
    /// State bytes +0x7b8 and +0x7b9.
    pub flag_7b8: u8,
    pub flag_7b9: u8,
}

/// Status the #115 deploy adapter `0x29467e0` returns when its account gate
/// refuses the caller: out +0 = 0xf and this word at out +0x10
/// (`0x294682b`). It is action-error tag 389, whose Display arm `0x46f1c40`
/// writes `Action disabled when unified account is active`.
pub const DEPLOY_ACCOUNT_GATE_STATUS: u16 = 0x185;

/// Account gate of the #115 deploy adapter `0x29467e0`
/// (RE-010-node115-set-sub-deployers-adapter). The adapter applies it to the
/// `Hip3DeployAction` value it receives from `0x2c1c680`, before it reads the
/// value or calls the deploy dispatcher; a refusal is
/// [`DEPLOY_ACCOUNT_GATE_STATUS`].
///
/// `record_byte` is byte +0x3c of the caller's record from `0x2a8a770`;
/// `flag_7b8` and `flag_7b9` are the state bytes +0x7b8 and +0x7b9, set when
/// nonzero. Record byte 4 needs +0x7b8 (`0x2946821`). Any other byte passes
/// below 3 (`cmp al, 3; setb al` at `0x294683c`) or with +0x7b9
/// (`0x2946841`). The registration gate that
/// [`AssetRegistration::check_creation_class`] models uses the bound 2.
pub const fn deploy_account_gate_allows(record_byte: u8, flag_7b8: u8, flag_7b9: u8) -> bool {
    match record_byte {
        4 => flag_7b8 != 0,
        byte => byte < 3 || flag_7b9 != 0,
    }
}

/// Record byte the deploy adapter `0x29467e0` reads for a signer with no
/// entry in the account map: the lookup `0x2a8a770` returns the static record
/// `0x64fd9b0` (GOT `0x64e71a8`), whose byte +0x3c is 0 in the file
/// (RE-007-i3920-register-asset-adapter).
pub const DEPLOY_ACCOUNT_FALLBACK_RECORD_BYTE: u8 = 0;

/// The two RegisterAsset variants of the deploy action value. The serializer
/// `0x28c25c0` names variant 0 `registerAsset` and variant 1 `registerAsset2`
/// (table `0x5fbdf4`), both with the fields `maxGas` (+0x90), `assetRequest`
/// (+0x40), `dex` (+0x78) and `schema` (+8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterAssetVariant {
    RegisterAsset,
    RegisterAsset2,
}

impl RegisterAssetVariant {
    pub const fn from_value_tag(tag: u8) -> Option<Self> {
        match tag {
            0 => Some(Self::RegisterAsset),
            1 => Some(Self::RegisterAsset2),
            _ => None,
        }
    }

    /// Tag byte of the raw image the adapter passes to the dispatcher
    /// `0x2c47660`: an immediate per arm (`movb $0` at `0x294794d`,
    /// `movb $1` at `0x2947a54`), equal to the variant index.
    pub const fn image_tag(self) -> u8 {
        match self {
            Self::RegisterAsset => 0,
            Self::RegisterAsset2 => 1,
        }
    }

    /// Flag the committed record holds for assetRequest byte +0x34.
    pub const fn record_flag(self, asset_byte: u8) -> u8 {
        match self {
            Self::RegisterAsset => asset_byte.wrapping_add(asset_byte),
            Self::RegisterAsset2 => asset_byte,
        }
    }
}

/// The deploy adapter `0x29467e0` on a RegisterAsset value: the account gate
/// first (a refusal returns [`DEPLOY_ACCOUNT_GATE_STATUS`] before the value is
/// read), then arm 0 / 1 of table `0x5fe548`, which clones the value into the
/// raw image and calls the dispatcher with the image tag returned here. The
/// clone gives every String a fresh buffer with capacity = length and copies
/// the other fields; the dispatcher's result is returned unchanged
/// (RE-007-i3920-register-asset-adapter: 35 dispatcher vectors run under two
/// stack fills and 18 gate rows, each equal to the dispatcher run on the
/// same image).
pub const fn adapt_register_asset(
    variant: RegisterAssetVariant,
    record_byte: u8,
    flag_7b8: u8,
    flag_7b9: u8,
) -> Result<u8, u16> {
    if deploy_account_gate_allows(record_byte, flag_7b8, flag_7b9) {
        Ok(variant.image_tag())
    } else {
        Err(DEPLOY_ACCOUNT_GATE_STATUS)
    }
}

/// Rejections of the raw 11 (`setSubDeployers`) action, in the order the
/// #115 deploy dispatcher `0x2c47660` reaches them
/// (RE-010-node115-set-sub-deployers-action).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetSubDeployersActionError {
    /// The name is longer than [`SET_SUB_DEPLOYERS_MAX_LEN`] bytes (0x158 from
    /// the payload arm `0x2c47994`, before the row lookup).
    DexNameTooLong,
    /// No HIP-3 row has the name (0x156 from `0x446af70`).
    UnknownDex,
    /// The name selects Main; only the empty name does (0xf3).
    MainDex,
    /// The HIP-3 row is disabled (0x178).
    DexDisabled(DisabledState),
    /// The caller is not the deployer (0xf3). Raw 11 is owner-only
    /// (selector 0x17), so sub-deployer grants do not count.
    NotDeployer,
    /// More than [`SET_SUB_DEPLOYERS_MAX_LEN`] items (0x158; the raw 11 body
    /// leaves the count at result +0x28, which neither the message wrapper
    /// nor the drop of the error reads).
    TooManyItems(usize),
    /// The apply step `0x448cad0` refused the list.
    Apply(SetSubDeployersError),
}

impl SetSubDeployersActionError {
    /// Status word of the dispatcher's error result (+0x10).
    pub const fn tag(self) -> u16 {
        match self {
            Self::DexNameTooLong | Self::TooManyItems(_) => 0x158,
            Self::UnknownDex => 0x156,
            Self::MainDex | Self::NotDeployer => 0xf3,
            Self::DexDisabled(_) => 0x178,
            Self::Apply(err) => err.tag(),
        }
    }

    /// Text #115 shows for this error: the arm of [`Self::tag`] in the
    /// action-error Display `0x46ef710`, as the message wrapper `0x25f77a0`
    /// renders it (RE-010-node115-set-sub-deployers-status-text). 0x158,
    /// 0x156, 0xf3 and 0x178 are static texts that read no payload, so the
    /// item count of [`Self::TooManyItems`] is not shown; 0xf0 renders
    /// `Error deploying perp: {}` with the apply step's message.
    pub fn message(self) -> String {
        match self {
            Self::DexNameTooLong | Self::TooManyItems(_) => "Invalid input length".to_owned(),
            Self::UnknownDex => "Invalid perp DEX".to_owned(),
            Self::MainDex | Self::NotDeployer => "Invalid perp deployer".to_owned(),
            Self::DexDisabled(_) => "Perp DEX disabled".to_owned(),
            Self::Apply(err) => match err.message() {
                Some(text) => format!("Error deploying perp: {text}"),
                // `SetSubDeployersError::MainDex` is tag 0xf3.
                None => "Invalid perp deployer".to_owned(),
            },
        }
    }
}

/// Rejections of the `setOpenInterestCaps` map guard and coin conversion.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OiCapError {
    /// More than 10,000 entries in the action map (0x158).
    TooManyEntries,
    /// Coin longer than 100 bytes (0x158).
    CoinTooLong,
    /// No row has the name before the first `:` (0x156 from `0x446af70`).
    UnknownDex,
    /// The row has no asset of exactly this name (0x68 from `0x421a8b0`,
    /// which owns a copy of the coin).
    UnknownCoin(String),
    /// Checked form of the overflow panics of `0x421a8b0`.
    AssetIndexOverflow,
    /// `Some(cap)` at or above [`OI_CAP_LIMIT`] (0x154).
    CapTooLarge,
    /// `Some(cap)` below [`OI_CAP_MIN`] (0xf0).
    CapTooLow,
    /// No current open interest, or a cap below half of it (0xf0).
    CapBelowHalfOpenInterest,
}

impl OiCapError {
    /// Status word stored at output +0.
    pub fn tag(&self) -> Option<u16> {
        Some(match self {
            Self::TooManyEntries | Self::CoinTooLong => 0x158,
            Self::UnknownDex => 0x156,
            Self::UnknownCoin(_) => 0x68,
            Self::AssetIndexOverflow => return None,
            Self::CapTooLarge => 0x154,
            Self::CapTooLow | Self::CapBelowHalfOpenInterest => 0xf0,
        })
    }

    /// Owned message of the two 0xf0 rejections (0x60e435 and 0x60e3f1).
    pub fn message(&self) -> Option<&'static str> {
        match self {
            Self::CapTooLow => Some("Open interest cap too low"),
            Self::CapBelowHalfOpenInterest => {
                Some("Open interest cap must be at least half of the current open interest")
            }
            _ => None,
        }
    }
}

/// Rejections of [`DexRegistry::coins_of_one_dex`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CoinListError {
    /// More than 10,000 entries (0x158 at 0x2c672e4).
    TooManyEntries,
    /// Coin longer than 100 bytes (0x158 at 0x2c6664c).
    CoinTooLong,
    /// No row has the name before the first `:` (0x156).
    UnknownDex,
    /// The row has no asset of exactly this name (0x68).
    UnknownCoin(String),
    /// No entry, or entries of two DEXes (0xf8 at 0x2c67410 and 0x2c674ea).
    NotOneDex,
}

impl CoinListError {
    pub const fn tag(&self) -> u16 {
        match self {
            Self::TooManyEntries | Self::CoinTooLong => 0x158,
            Self::UnknownDex => 0x156,
            Self::UnknownCoin(_) => 0x68,
            Self::NotOneDex => 0xf8,
        }
    }
}

/// Rejections of raw 12 (`setMarginModes`), see [`DexRegistry::set_margin_modes`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MarginModeError {
    Coins(CoinListError),
    /// Main, a disabled row or a caller without the permission.
    Registry(RegistryError),
    /// Mode 0 while `hip3_no_cross` (+0x42ae) is set (0xf0 at 0x2c4edbe).
    CrossNotSupported,
    /// Another mode for an asset that has mode 0 (0xf0 at 0x2c4ea2e).
    NormalModeFixed,
}

impl MarginModeError {
    /// Owned message of the two 0xf0 rejections (0x60e345 and 0x60e35f).
    pub fn message(&self) -> Option<&'static str> {
        match self {
            Self::CrossNotSupported => Some("cross margin not supported"),
            Self::NormalModeFixed => Some(
                "Cannot change normal margin mode to strict isolated or no cross margin mode",
            ),
            _ => None,
        }
    }
}

/// Recovered tail of a 0x120-byte element in the leading PerpDex vector.
/// The first two fields are in storage order, opposite the success tuple.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerpAssetEntry {
    pub word_108: u64,
    pub word_110: u64,
    pub word_118: u64,
}

/// One registered perpetual DEX pairing its metadata with its clearinghouse state `C`.
#[derive(Clone, Debug)]
pub struct PerpDexSlot<C> {
    pub pdi: Pdi,
    pub metadata: DexMetadata,
    /// Entries projected by registration. Imported metadata alone carries
    /// no initial vector, so callers must supply any preexisting entries.
    pub asset_entries: Vec<PerpAssetEntry>,
    pub clearinghouse: C,
}

/// Registry holding the Main DEX (`Pdi(0)`) and all HIP-3 DEXes (`Pdi(1..)`),
/// mirroring the parallel `Vec<PerpDex>` + `Vec<Clearinghouse>` layout observed
/// at `0x4201750` and `0x2c774c0`.
#[derive(Clone, Debug)]
pub struct DexRegistry<C> {
    slots: Vec<PerpDexSlot<C>>,
}

impl<C> Default for DexRegistry<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> DexRegistry<C> {
    pub fn new() -> Self {
        Self { slots: Vec::new() }
    }

    pub fn len(&self) -> usize {
        self.slots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Registers the Main DEX at `Pdi(0)`. Must be registered first.
    pub fn register_main(
        &mut self,
        metadata: DexMetadata,
        clearinghouse: C,
    ) -> Result<Pdi, RegistryError> {
        if !self.slots.is_empty() || metadata.kind() != DexKind::Main {
            return Err(RegistryError::InvalidMainDexOrder);
        }
        let pdi = Pdi::MAIN;
        self.slots.push(PerpDexSlot {
            pdi,
            metadata,
            asset_entries: Vec::new(),
            clearinghouse,
        });
        Ok(pdi)
    }

    /// Registers a HIP-3 DEX at the next sequential `Pdi`.
    pub fn register_hip3(
        &mut self,
        metadata: DexMetadata,
        clearinghouse: C,
    ) -> Result<Pdi, RegistryError> {
        if self.slots.is_empty() {
            return Err(RegistryError::InvalidMainDexOrder);
        }
        let name = match &metadata {
            DexMetadata::Hip3 { schema, .. } => &schema.name,
            DexMetadata::Main { .. } => return Err(RegistryError::InvalidMainDexOrder),
        };
        // The empty name is the Main DEX's wire name (`pdi_by_name("")`
        // resolves to `Pdi::MAIN`), so a HIP-3 DEX registered under it
        // would be silently shadowed by Main on every name lookup.
        if name.is_empty() || self.pdi_by_name(name).is_some() {
            return Err(RegistryError::DuplicateDexName(name.clone()));
        }
        let pdi = Pdi(self.slots.len());
        self.slots.push(PerpDexSlot {
            pdi,
            metadata,
            asset_entries: Vec::new(),
            clearinghouse,
        });
        Ok(pdi)
    }

    /// Checked lookup by `Pdi` (`perp_dex.rs:29` / `clearinghouses.rs:11`).
    pub fn get(&self, pdi: Pdi) -> Result<&PerpDexSlot<C>, RegistryError> {
        self.slots.get(pdi.0).ok_or(RegistryError::UnknownPdi {
            pdi,
            len: self.slots.len(),
        })
    }

    /// Checked mutable lookup by `Pdi` (`perp_dex.rs:34` / `clearinghouses.rs:17`).
    pub fn get_mut(&mut self, pdi: Pdi) -> Result<&mut PerpDexSlot<C>, RegistryError> {
        let len = self.slots.len();
        self.slots
            .get_mut(pdi.0)
            .ok_or(RegistryError::UnknownPdi { pdi, len })
    }

    /// Resolve the DEX portion only, without checking that the asset exists.
    pub fn pdi_by_symbol(&self, symbol: &str) -> Option<Pdi> {
        self.pdi_by_name(dex_name_from_symbol(symbol))
    }

    /// Lookup a HIP-3 DEX index by its short wire name (`schema.name`).
    pub fn pdi_by_name(&self, name: &str) -> Option<Pdi> {
        if name.is_empty() {
            return (!self.slots.is_empty()).then_some(Pdi::MAIN);
        }
        // 0x446af70 and 0x446b070 scan live rows. get_mut can change
        // the name or variant, so a registration-time index can go stale.
        self.slots
            .iter()
            .position(|slot| {
                matches!(&slot.metadata, DexMetadata::Hip3 { schema, .. } if schema.name == name)
            })
            .map(Pdi)
    }

    /// Existing RegisterAsset continuation at 0x2c46531 after stake
    /// success or bypass. Re-read by name and compare the captured owner,
    /// even for delegated requests. Success uses the row's stored PDI.
    pub fn resolve_registration_owner(
        &self,
        name: &str,
        deployer: &Address,
    ) -> Result<Pdi, RegistryError> {
        if name.is_empty() && self.is_empty() {
            return Err(RegistryError::InvalidMainDexOrder);
        }
        let index = self
            .pdi_by_name(name)
            .ok_or(RegistryError::DexRegistrationMismatch)?;
        let slot = self.get(index)?;
        match &slot.metadata {
            DexMetadata::Hip3 { schema, .. } if schema.deployer == *deployer => Ok(slot.pdi),
            _ => Err(RegistryError::RegistrationOwnerMismatch),
        }
    }

    /// Resolve a RegisterAsset request before any registration side effects.
    /// The first payload word (+8) is kept raw pending full schema recovery.
    /// Models the normal zero-global mismatch path at 0x2c47f5b.
    pub fn route_asset_registration(
        &self,
        name: &str,
        payload_word: u64,
        caller: &Address,
    ) -> Result<AssetRegistration, RegistryError> {
        if name.len() > 100 {
            return Err(RegistryError::DexNameTooLong);
        }
        // Empty name on an uninitialized registry traps at 0x446b02a.
        if name.is_empty() && self.slots.is_empty() {
            return Err(RegistryError::InvalidMainDexOrder);
        }
        let (route, deployer) = match (self.pdi_by_name(name), payload_word == 1 << 63) {
            (Some(pdi), true) => {
                let schema =
                    self.authorize_hip3_action(pdi, Hip3DeployAction::RegisterAsset, caller)?;
                (AssetRegistrationRoute::Existing(pdi), schema.deployer)
            }
            (None, false) => (AssetRegistrationRoute::PrepareNew, *caller),
            _ => return Err(RegistryError::DexRegistrationMismatch),
        };
        Ok(AssetRegistration {
            route,
            caller: *caller,
            deployer,
        })
    }

    /// After check_helper_prefix, apply the class and single-DEX checks
    /// for creation. Further validation still follows at 0x2c4697b.
    pub fn check_creation_deployer(
        &self,
        registration: &AssetRegistration,
        flag_7b8: u8,
        flag_7b9: u8,
        lookup: impl FnOnce(&Address) -> u8,
    ) -> Result<(), RegistryError> {
        if registration.route != AssetRegistrationRoute::PrepareNew {
            return Ok(());
        }
        registration.check_creation_class(flag_7b8, flag_7b9, lookup)?;
        self.check_single_dex(&registration.deployer)
    }

    /// Continue after a successful stake check. Existing rows bypass all
    /// creation inputs and use the live PDI. New rows stop at 0x446a21c,
    /// before short-name validation and any insertion.
    pub fn after_registration_stake<'a>(
        &self,
        registration: &AssetRegistration,
        name: &str,
        creation: impl FnOnce() -> CreationInputs<'a>,
    ) -> Result<AssetRegistrationRoute, RegistryError> {
        if let AssetRegistrationRoute::Existing(_) = registration.route {
            return self
                .resolve_registration_owner(name, &registration.deployer)
                .map(AssetRegistrationRoute::Existing);
        }
        let input = creation();
        if input.perp_count >= 2000 {
            return Err(RegistryError::TooManyPerpDexes);
        }
        // The target repeats the scan even after the pre-stake check.
        self.check_single_dex(&registration.deployer)?;
        if input.full_name.len() > 100 {
            return Err(RegistryError::DexNameTooLong);
        }
        if input.collateral >= input.asset_count {
            return Err(RegistryError::UnknownCollateral);
        }
        if input.flag_4d & 1 != 0 {
            if input.exchange_b9a == 3 {
                return Err(RegistryError::RegistrationModeDenied);
            }
            if input.collateral != 0 {
                return Err(RegistryError::NonzeroCollateralDenied);
            }
        }
        if !input.supported_collateral.contains(&input.collateral) {
            return Err(RegistryError::UnsupportedCollateral);
        }
        Ok(AssetRegistrationRoute::PrepareNew)
    }

    /// Join the post-stake checks up to 0x446a3fc. Existing rows never
    /// require creation metadata. Success still precedes row construction.
    pub fn check_registration_metadata<'a>(
        &self,
        registration: &AssetRegistration,
        name: &str,
        creation: impl FnOnce() -> (CreationInputs<'a>, CreationNames<'a>),
    ) -> Result<AssetRegistrationRoute, RegistryError> {
        if let AssetRegistrationRoute::Existing(_) = registration.route {
            return self
                .resolve_registration_owner(name, &registration.deployer)
                .map(AssetRegistrationRoute::Existing);
        }
        let (input, names) = creation();
        let route = self.after_registration_stake(registration, name, || input)?;
        let status = check_dex_short_name(name);
        if status != DexNameStatus::Accepted {
            return Err(RegistryError::InvalidDexName(status));
        }
        if !(1..=50).contains(&input.full_name.len()) {
            return Err(RegistryError::InvalidDexFullNameLength);
        }
        if name == "spot"
            || self.pdi_by_name(name).is_some()
            || names.rows_68.contains(&name)
            || names.rows_38.contains(&name)
        {
            return Err(RegistryError::DuplicateDexName(name.to_owned()));
        }
        Ok(route)
    }

    /// Continue from successful stake validation to schema construction.
    /// The optional address represents a valid Option at +0x38 of the
    /// creation argument. The registry models the live clearinghouse count.
    pub fn prepare_registration<'a>(
        &self,
        registration: &AssetRegistration,
        name: &str,
        creation: impl FnOnce() -> (CreationInputs<'a>, CreationNames<'a>, Option<Address>),
    ) -> Result<PreparedRegistration, RegistryError> {
        if let AssetRegistrationRoute::Existing(_) = registration.route {
            return self
                .resolve_registration_owner(name, &registration.deployer)
                .map(PreparedRegistration::Existing);
        }
        let (input, names, oracle_updater) = creation();
        self.check_registration_metadata(registration, name, || (input, names))?;
        if input.perp_count != self.len() {
            return Err(RegistryError::RegistryLengthMismatch);
        }

        let mut sub_deployers = SubDeployers::default();
        if let Some(updater) = oracle_updater {
            sub_deployers.grant(Hip3DeployAction::SetOracle, updater);
        }
        Ok(PreparedRegistration::New {
            pdi: Pdi(input.perp_count),
            collateral: input.collateral,
            schema: Box::new(Hip3Schema {
                name: name.to_owned(),
                full_name: input.full_name.to_owned(),
                deployer: registration.deployer,
                oracle_updater,
                fee_recipient: None,
                asset_to_oi_cap: Default::default(),
                sub_deployers,
            }),
        })
    }

    /// From the successful stake branch through 0x2c46e20. An existing
    /// pair is accessed in place by stored PDI. New pairs stay private
    /// until the asset step succeeds and the embedded PDI is rechecked.
    /// The constructor supplies fields whose initialization is still open.
    pub fn register_after_stake<'a, A: RegistrationAssetStep<C>>(
        &mut self,
        registration: &AssetRegistration,
        name: &str,
        creation: impl FnOnce() -> (CreationInputs<'a>, CreationNames<'a>, Option<Address>),
        construct: impl FnOnce(Pdi, u64, &Hip3Schema) -> (Pdi, NewPair<C>),
        asset: &mut A,
    ) -> Result<Pdi, RegistrationError<A::Error>> {
        self.register_with_assets(
            registration,
            name,
            creation,
            construct,
            std::slice::from_mut(asset),
        )
    }

    /// The same with several assets for one new pair, as `0x2c44c50` does for
    /// raw 16 (`migrateDexQuoteToken`): the pair is private until the last
    /// asset step has succeeded. An existing pair takes one asset.
    pub fn register_with_assets<'a, A: RegistrationAssetStep<C>>(
        &mut self,
        registration: &AssetRegistration,
        name: &str,
        creation: impl FnOnce() -> (CreationInputs<'a>, CreationNames<'a>, Option<Address>),
        construct: impl FnOnce(Pdi, u64, &Hip3Schema) -> (Pdi, NewPair<C>),
        assets: &mut [A],
    ) -> Result<Pdi, RegistrationError<A::Error>> {
        use RegistrationError::{Asset, Registry, StalePdi};

        let prepared = self
            .prepare_registration(registration, name, creation)
            .map_err(Registry)?;
        let main = &self.get(Pdi::MAIN).map_err(Registry)?.clearinghouse;
        let apply = |asset: &mut A, slot: &mut PerpDexSlot<C>, checked| {
            let applied = asset
                .apply(&mut slot.clearinghouse, checked)
                .map_err(Asset)?;
            // 0x3f10940 forwards RSI and RDX to 0x38cca40.
            slot.asset_entries.push(PerpAssetEntry {
                word_108: applied[1],
                word_110: applied[0],
                word_118: 0,
            });
            Ok(())
        };
        let mut staged = match prepared {
            PreparedRegistration::Existing(pdi) => {
                debug_assert_eq!(assets.len(), 1);
                for asset in assets {
                    let main = &self.get(Pdi::MAIN).map_err(Registry)?.clearinghouse;
                    let selected = self.get(pdi).map_err(Registry)?;
                    let checked = asset.check_slot(selected, main).map_err(Asset)?;
                    apply(asset, self.get_mut(pdi).map_err(Registry)?, checked)?;
                }
                return Ok(pdi);
            }
            PreparedRegistration::New {
                pdi,
                collateral,
                schema,
            } => {
                let (embedded, pair) = construct(pdi, collateral, &schema);
                PerpDexSlot {
                    pdi: embedded,
                    asset_entries: Vec::new(),
                    clearinghouse: pair.clearinghouse,
                    metadata: DexMetadata::Hip3 {
                        limits: pair.limits,
                        schema,
                        state: pair.state,
                        backstop_liquidator_state: pair.backstop_liquidator_state,
                        ss: pair.ss,
                        df: pair.df,
                    },
                }
            }
        };
        for asset in assets {
            let checked = asset.check_slot(&staged, main).map_err(Asset)?;
            apply(asset, &mut staged, checked)?;
        }
        let pdi = staged.pdi;
        if pdi.0 != self.len() {
            return Err(StalePdi);
        }
        self.slots.push(staged);
        Ok(pdi)
    }

    fn check_single_dex(&self, deployer: &Address) -> Result<(), RegistryError> {
        // 0x446b170 skips Main and tag 3 only. A zero address bypasses
        // the preceding class lookup but participates in this scan.
        if self.any_slot(|slot| match &slot.metadata {
            DexMetadata::Main { .. } => false,
            DexMetadata::Hip3 { schema, state, .. } => {
                state.disabled_state != DisabledState::M && schema.deployer == *deployer
            }
        }) {
            return Err(RegistryError::DeployerAlreadyRegistered);
        }
        Ok(())
    }

    fn require_enabled(disabled: DisabledState) -> Result<(), RegistryError> {
        match disabled {
            DisabledState::Na => Ok(()),
            state => Err(RegistryError::DexDisabled(state)),
        }
    }

    /// Checks the `setOpenInterestCaps` map length before converting coins
    /// to asset words (0x2c4efa0). Raw 7 checks the count before grouping
    /// (0x2c66ff8) and repeats it after authorization (0x24a4e75). Supply
    /// one entry per key. Grouping and authorization remain caller steps.
    /// Entries are taken in the order given (#115 walks the action map in
    /// coin byte order), and the first failure is returned. For each coin:
    /// - more than 100 bytes is rejected;
    /// - the bytes before the first `:` select the DEX by name (`0x446af70`);
    ///   a coin without `:`, or with nothing before it, selects Main;
    /// - the asset word is `10000 * pdi + index` of the first record with the
    ///   whole coin as its name (`0x421a8b0`). `assets` gives the selected
    ///   clearinghouse's [`AssetMetadata`], whose `pdi` stands for the stored
    ///   clearinghouse word (+0x50), not the row position;
    /// - only `Some(cap)` is checked: below [`OI_CAP_LIMIT`], at least
    ///   [`OI_CAP_MIN`], and at least half of the current open interest that
    ///   `open_interest` returns for the clearinghouse and asset (the result
    ///   of `0x4485840`; `None` fails).
    ///
    /// The result is keyed and ordered by asset, like the container that
    /// `0x2dbefa0` fills. With no DEX registered #115 panics on the Main
    /// lookup; this returns `UnknownDex`.
    pub fn resolve_open_interest_caps<'a>(
        &self,
        caps: impl IntoIterator<Item = (&'a str, Option<u64>), IntoIter: ExactSizeIterator>,
        assets: impl Fn(&C) -> &AssetMetadata,
        mut open_interest: impl FnMut(&C, u64) -> Option<i64>,
    ) -> Result<BTreeMap<u64, Option<u64>>, OiCapError> {
        let caps = caps.into_iter();
        if caps.len() > 10_000 {
            return Err(OiCapError::TooManyEntries);
        }
        let mut resolved = BTreeMap::new();
        for (coin, cap) in caps {
            if coin.len() > 100 {
                return Err(OiCapError::CoinTooLong);
            }
            let pdi = self.pdi_by_symbol(coin).ok_or(OiCapError::UnknownDex)?;
            let clearinghouse = &self.slots[pdi.0].clearinghouse;
            let metadata = assets(clearinghouse);
            let mut asset = None;
            for (index, record) in metadata.records.iter().enumerate() {
                let word = (metadata.pdi.0 as u64)
                    .checked_mul(10_000)
                    .and_then(|base| base.checked_add(index as u64))
                    .ok_or(OiCapError::AssetIndexOverflow)?;
                if record.name == coin.as_bytes() {
                    asset = Some(word);
                    break;
                }
            }
            let asset = asset.ok_or_else(|| OiCapError::UnknownCoin(coin.to_owned()))?;
            if let Some(cap) = cap {
                if cap >= OI_CAP_LIMIT {
                    return Err(OiCapError::CapTooLarge);
                }
                if cap < OI_CAP_MIN {
                    return Err(OiCapError::CapTooLow);
                }
                let current = open_interest(clearinghouse, asset)
                    .ok_or(OiCapError::CapBelowHalfOpenInterest)?;
                // cvtsi2sd, mulsd by 0.5 (0x459490), then a truncating
                // conversion clamped to the i64 range (0x2c4f2b2..0x2c4f30b)
                // and a signed compare. Half an i64 is always in range.
                if (cap as i64) < (current as f64 * 0.5) as i64 {
                    return Err(OiCapError::CapBelowHalfOpenInterest);
                }
            }
            resolved.insert(asset, cap);
        }
        Ok(resolved)
    }

    /// Applies resolved `setOpenInterestCaps` entries as step `0x2c44900` of the
    /// raw 7 body does (RE-010-node115-set-oi-caps-apply). Entries apply in
    /// order. The asset word selects row `asset / 10000`, and Main rows are
    /// skipped. `Some(cap)` inserts or replaces `asset_to_oi_cap[asset]`;
    /// `None` removes it. For a row index past the vector, #115 panics
    /// (`unwrap` of status 0x156). Here that returns `UnknownPdi`, and the
    /// earlier entries stay applied.
    pub fn apply_open_interest_caps(
        &mut self,
        caps: &[(u64, Option<u64>)],
    ) -> Result<(), RegistryError> {
        for &(asset, cap) in caps {
            let pdi = Pdi(usize::try_from(asset / 10_000).unwrap_or(usize::MAX));
            if let DexMetadata::Hip3 { schema, .. } = &mut self.get_mut(pdi)?.metadata {
                match cap {
                    Some(cap) => {
                        schema.asset_to_oi_cap.insert(asset, cap);
                    }
                    None => {
                        schema.asset_to_oi_cap.remove(&asset);
                    }
                }
            }
        }
        Ok(())
    }

    /// Runs raw 11 (`setSubDeployers`) as the #115 deploy dispatcher does
    /// from its entry (RE-010-node115-set-sub-deployers-action). The payload
    /// arm refuses a name over 100 bytes and finds the row by name
    /// (`0x446af70`). Main, a disabled row and any caller but the deployer are
    /// refused. The raw 11 body `0x2c489c7` then refuses more than 100 items,
    /// finds the row again (`0x446b070`) and applies the items with
    /// `0x448cad0` ([`DexMetadata::set_sub_deployers`]). The body's own name
    /// bound (0x2c49cf0) repeats the arm's and is not reached.
    pub fn set_sub_deployers(
        &mut self,
        caller: &Address,
        dex: &str,
        changes: &[SubDeployerChange],
    ) -> Result<(), SetSubDeployersActionError> {
        use SetSubDeployersActionError as E;
        if dex.len() > SET_SUB_DEPLOYERS_MAX_LEN {
            return Err(E::DexNameTooLong);
        }
        let pdi = self.pdi_by_name(dex).ok_or(E::UnknownDex)?;
        let slot = &mut self.slots[pdi.0];
        match &slot.metadata {
            DexMetadata::Main { .. } => return Err(E::MainDex),
            DexMetadata::Hip3 { schema, state, .. } => {
                if state.disabled_state != DisabledState::Na {
                    return Err(E::DexDisabled(state.disabled_state));
                }
                if schema.deployer != *caller {
                    return Err(E::NotDeployer);
                }
            }
        }
        if changes.len() > SET_SUB_DEPLOYERS_MAX_LEN {
            return Err(E::TooManyItems(changes.len()));
        }
        slot.metadata.set_sub_deployers(changes).map_err(E::Apply)
    }

    /// Raw 5 (`setFeeRecipient`) of the #115 deploy dispatcher `0x2c47660`
    /// from its entry (RE-007-i3920-set-fee-recipient). The name bound, the
    /// row lookup and the authorization (selector 11) come before any check of
    /// the recipient. The recipient needs a user state and must not be a
    /// vault. Its class counts only if it is not the zero address. Success
    /// writes `Some(recipient)` to the schema (+0x99) and nothing else.
    pub fn set_fee_recipient(
        &mut self,
        caller: &Address,
        dex: &str,
        recipient: Address,
        account: FeeRecipientAccount,
    ) -> Result<(), RegistryError> {
        if dex.len() > 100 {
            return Err(RegistryError::DexNameTooLong);
        }
        let pdi = self
            .pdi_by_name(dex)
            .ok_or(RegistryError::DexRegistrationMismatch)?;
        self.authorize_hip3_action(pdi, Hip3DeployAction::SetFeeRecipient, caller)?;
        if !account.has_state || account.is_vault {
            return Err(RegistryError::InvalidFeeRecipient);
        }
        if recipient != [0; 20] {
            check_account_class(account.class, account.flag_7b8, account.flag_7b9)?;
        }
        if let DexMetadata::Hip3 { schema, .. } = &mut self.slots[pdi.0].metadata {
            schema.fee_recipient = Some(recipient);
        }
        Ok(())
    }

    /// The group step of the actions that take a map from coins: `0x2c672c0`
    /// for one-byte values, `0x2c66730` for texts and `0x2c66a20` for IDs. `coins` is in byte
    /// order. Every coin must exist, all in one DEX. Returns that DEX and the
    /// place of each asset. It runs before the authorization.
    fn coins_of_one_dex<'a>(
        &mut self,
        coins: impl ExactSizeIterator<Item = &'a str>,
        assets: impl Fn(&mut C) -> &mut AssetMetadata,
    ) -> Result<(Pdi, Vec<usize>), CoinListError> {
        use CoinListError as E;
        if coins.len() > 10_000 {
            return Err(E::TooManyEntries);
        }
        let mut selected = None;
        let mut found = Vec::with_capacity(coins.len());
        for coin in coins {
            if coin.len() > 100 {
                return Err(E::CoinTooLong);
            }
            let pdi = self.pdi_by_symbol(coin).ok_or(E::UnknownDex)?;
            let index = assets(&mut self.slots[pdi.0].clearinghouse)
                .records
                .iter()
                .position(|record| record.name == coin.as_bytes())
                .ok_or_else(|| E::UnknownCoin(coin.to_owned()))?;
            if *selected.get_or_insert(pdi) != pdi {
                return Err(E::NotOneDex);
            }
            found.push(index);
        }
        Ok((selected.ok_or(E::NotOneDex)?, found))
    }

    /// Raw 12 (`setMarginModes`) of the #115 deploy dispatcher `0x2c47660`
    /// from its entry (RE-007-i3920-set-margin-modes). `modes` holds each coin
    /// once, in byte order, with the mode byte 0 (normal), 1 (no cross) or 2
    /// (strict isolated). Every coin must exist, all in one DEX (`0x2c672c0`),
    /// before the authorization (selector 16). `0x2c4e550` then tests the
    /// entries in order, and `0x2c42360` writes the bytes only if all pass: an
    /// asset can leave mode 0 for no other mode, and mode 0 is refused while
    /// `hip3_no_cross` is set.
    pub fn set_margin_modes(
        &mut self,
        caller: &Address,
        modes: &[(&str, u8)],
        hip3_no_cross: bool,
        assets: impl Fn(&mut C) -> &mut AssetMetadata,
    ) -> Result<(), MarginModeError> {
        use MarginModeError as E;
        let coins = modes.iter().map(|&(coin, _)| coin);
        let (pdi, found) = self.coins_of_one_dex(coins, &assets).map_err(E::Coins)?;
        self.authorize_hip3_action(pdi, Hip3DeployAction::SetMarginModes, caller)
            .map_err(E::Registry)?;
        let records = &mut assets(&mut self.slots[pdi.0].clearinghouse).records;
        for (&index, &(_, mode)) in found.iter().zip(modes) {
            if mode == 0 && hip3_no_cross {
                return Err(E::CrossNotSupported);
            }
            if mode != 0 && records[index].flag == 0 {
                return Err(E::NormalModeFixed);
            }
        }
        for (index, &(_, mode)) in found.into_iter().zip(modes) {
            records[index].flag = mode;
        }
        Ok(())
    }

    /// Checks the caller's permission and the HIP-3 DEX state.
    /// Assumes successful payload checks and row lookup. Migration has
    /// its own admission table at 0x60a7f0. Ordinary selectors reached with
    /// AL=1 reject a disabled HIP-3 row before testing permissions.
    pub fn authorize_hip3_action(
        &self,
        pdi: Pdi,
        action: Hip3DeployAction,
        caller: &Address,
    ) -> Result<&Hip3Schema, RegistryError> {
        let slot = self.get(pdi)?;
        let migration = action == Hip3DeployAction::MigrateDexQuoteToken;
        match &slot.metadata {
            DexMetadata::Main { .. } if migration => Err(RegistryError::MainDexMigration),
            DexMetadata::Main { .. } => Err(RegistryError::UnauthorizedDeployer),
            DexMetadata::Hip3 { schema, state, .. } => {
                if migration {
                    // Only state 1 jumps straight to the owner check (0x2c481aa).
                    match state.disabled_state {
                        DisabledState::Na => return Err(RegistryError::DexNotDisabled),
                        DisabledState::UserDisabled => {}
                        DisabledState::ValidatorDisabled => {
                            return Err(RegistryError::DexDisabled(state.disabled_state))
                        }
                        DisabledState::M => return Err(RegistryError::DexAlreadyMigrated),
                    }
                } else {
                    // Existing-row registration (raw 0/1) also sets AL=1
                    // at 0x2c47b01 before selector 8 joins 0x2c48356.
                    Self::require_enabled(state.disabled_state)?;
                }
                if !schema
                    .sub_deployers
                    .is_authorized(&schema.deployer, action, caller)
                {
                    return Err(RegistryError::UnauthorizedDeployer);
                }
                Ok(schema)
            }
        }
    }

    /// For a non-override request to set `UserDisabled`, apply the registry
    /// checks for `disableDex` and the 0-to-1 write at 0x2c4b080. The exchange
    /// checks the halted markets separately. See RE-010-node115-dex-disable-precedence.
    ///
    /// Other requested states and the override flag are separate registry
    /// operations outside the recovered `disableDex` arm.
    pub fn set_disabled_state(
        &mut self,
        pdi: Pdi,
        caller: &Address,
        new_state: DisabledState,
        is_validator_override: bool,
    ) -> Result<DisabledState, RegistryError> {
        let slot = self.get_mut(pdi)?;
        match &mut slot.metadata {
            DexMetadata::Main { .. } => Err(RegistryError::UnauthorizedDeployer),
            DexMetadata::Hip3 { schema, state, .. } => {
                if !is_validator_override && new_state == DisabledState::UserDisabled {
                    Self::require_enabled(state.disabled_state)?;
                }
                if !is_validator_override
                    && !schema.sub_deployers.is_authorized(
                        &schema.deployer,
                        Hip3DeployAction::DisableDex,
                        caller,
                    )
                {
                    return Err(RegistryError::UnauthorizedDeployer);
                }
                // The validator-disabled and quote-token-migrated states cannot be
                // forged or undone through a non-override disable transition:
                // ValidatorDisabled belongs to validators, and DisabledState::M is
                // entered only through quote-token migration and is terminal for
                // deployer/sub-deployer transitions.
                if !is_validator_override
                    && (matches!(
                        new_state,
                        DisabledState::ValidatorDisabled | DisabledState::M
                    ) || matches!(
                        state.disabled_state,
                        DisabledState::ValidatorDisabled | DisabledState::M
                    ))
                {
                    return Err(RegistryError::UnauthorizedDeployer);
                }
                let prev = state.disabled_state;
                state.disabled_state = new_state;
                Ok(prev)
            }
        }
    }

    /// Apply the already-admitted validator state operation (node #115
    /// 0x2913979 / 0x2913ad2 / 0x2913ea4). This is not an authorization API.
    /// The caller must establish the enclosing action's authority separately.
    ///
    /// `asset_count` projects the native clearinghouse word at +0x10. On
    /// disable, store ValidatorDisabled before collecting all asset IDs from
    /// the row's stored PDI, then invoke the downstream halt operation in order.
    /// Enable stores Na and does not enumerate or resume individual assets.
    /// Previous disabled state and the separate `m` flag do not gate this arm.
    ///
    /// Arithmetic panic leaves the new state installed and calls no halt
    /// operation. Native allocation failure and unwind cleanup are not modeled.
    pub fn apply_validator_disabled(
        &mut self,
        name: &str,
        disabled: bool,
        asset_count: impl FnOnce(&C) -> u64,
        mut halt: impl FnMut(&mut Self, u64),
    ) -> Result<(), RegistryError> {
        if name.len() > 100 {
            return Err(RegistryError::DexNameTooLong);
        }
        let index = self
            .pdi_by_name(name)
            .ok_or(RegistryError::DexRegistrationMismatch)?;
        let slot = self.get_mut(index)?;
        let DexMetadata::Hip3 { state, .. } = &mut slot.metadata else {
            return Err(RegistryError::DexRegistrationMismatch);
        };
        state.disabled_state = if disabled {
            DisabledState::ValidatorDisabled
        } else {
            DisabledState::Na
        };
        if disabled {
            let count = asset_count(&slot.clearinghouse);
            // The native helper materializes the complete vector before the
            // first halt. Do not fuse this into the callback loop.
            let assets: Vec<u64> = (0..count)
                .map(|i| {
                    (slot.pdi.0 as u64)
                        .checked_mul(10_000)
                        .and_then(|base| base.checked_add(i))
                        .expect("validator disable asset ID overflow")
                })
                .collect();
            for asset in assets {
                halt(self, asset);
            }
        }
        Ok(())
    }

    /// Scans across all registered DEX slots in PDI order (mirroring `0x2c774c0`
    /// `dex_registry.rs:37`), returning `true` as soon as `predicate` matches.
    pub fn any_slot<F>(&self, predicate: F) -> bool
    where
        F: FnMut(&PerpDexSlot<C>) -> bool,
    {
        self.slots.iter().any(predicate)
    }

    pub fn iter(&self) -> impl Iterator<Item = &PerpDexSlot<C>> {
        self.slots.iter()
    }
}

/// Target slot for clearinghouse mutation (`0x38b4700`).
///
/// `New` owns a heap-allocated `(PerpDex, Clearinghouse)` pair that has not
/// been appended yet; `Existing` borrows parallel slices and indexes by `Pdi`.
#[derive(Debug)]
pub enum ClearinghouseSlot<'a, P, C> {
    New {
        boxed: Box<(P, C)>,
    },
    Existing {
        pdi: Pdi,
        perps: &'a mut [P],
        houses: &'a mut [C],
    },
}

/// Failure modes of [`apply_clearinghouse_slot`] (`0x38b4700`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotApplyError<E> {
    /// `Existing` failed the clearinghouse bounds check first (`clearinghouses.rs:17`).
    ClearinghouseOutOfBounds { pdi: Pdi, len: usize },
    /// `Existing` passed clearinghouses but failed the perp dex bounds check (`perp_dex.rs:34`).
    PerpDexOutOfBounds { pdi: Pdi, len: usize },
    /// Either the prepare or apply step returned an error.
    Step(E),
}

/// Run the two-phase prepare/apply clearinghouse step observed at node #115 `0x38b4700`.
///
/// - For `Existing`: checks `houses` bounds before `perps` bounds (matching `0x38b4734`
///   and `0x38b475d`). On error, the borrowed slices remain intact.
/// - For `New`: skips registry bounds checks, passes `&mut boxed.1` as the clearinghouse,
///   and drops the boxed `(P, C)` in field order (`P` then `C`) if either step fails,
///   returning `Ok(slot)` intact when both succeed.
pub fn apply_clearinghouse_slot<'a, P, C, A, Prep, E>(
    mut slot: ClearinghouseSlot<'a, P, C>,
    arg: &A,
    house_word_58: impl FnOnce(&C) -> u64,
    prepare: impl FnOnce(&A, u64) -> Result<Prep, E>,
    apply: impl FnOnce(&mut C, Prep) -> Result<(), E>,
) -> Result<ClearinghouseSlot<'a, P, C>, SlotApplyError<E>> {
    let house: &mut C = match &mut slot {
        ClearinghouseSlot::New { boxed } => &mut boxed.1,
        ClearinghouseSlot::Existing { pdi, perps, houses } => {
            let hlen = houses.len();
            let house = houses
                .get_mut(pdi.0)
                .ok_or(SlotApplyError::ClearinghouseOutOfBounds {
                    pdi: *pdi,
                    len: hlen,
                })?;
            let plen = perps.len();
            if pdi.0 >= plen {
                return Err(SlotApplyError::PerpDexOutOfBounds {
                    pdi: *pdi,
                    len: plen,
                });
            }
            house
        }
    };
    let w58 = house_word_58(house);
    let prepared = match prepare(arg, w58) {
        Ok(p) => p,
        Err(e) => {
            drop(slot);
            return Err(SlotApplyError::Step(e));
        }
    };
    if let Err(e) = apply(house, prepared) {
        drop(slot);
        return Err(SlotApplyError::Step(e));
    }
    Ok(slot)
}
