//! Sub-account creation admission (`0x366a620`, `l1/src/sub_account.rs:75`)
//! and label guard (`0x366b350`).
//!
//! Anchored to node #115 evidence packets:
//! - `research/work-items/RE-001-node115-subaccount-admission-append`
//! - `research/work-items/RE-012-subaccount-label-guard-115`

use crate::Address;

/// Minimum raw volume required to create a sub-account (`0x366a63a`: `0x989680` = `10_000_000`).
pub const MIN_VOLUME_RAW: u64 = 10_000_000;

/// Divisor applied when formatting the volume error payload (`0x459498`: `100.0`).
pub const VOLUME_DISPLAY_DIVISOR: f64 = 100.0;

/// Reciprocal volume step per additional sub-account (`0x366a688`: `floor(v / 10_000_000_000)`).
pub const VOLUME_PER_EXTRA_SUB_ACCOUNT: u64 = 10_000_000_000;

/// Base sub-account allowance (`0x366a6a9`: `+ 10`).
pub const BASE_SUB_ACCOUNT_CAP: u64 = 10;

/// Maximum bonus sub-accounts above base (`0x366a69c`: `min(quot, 70)` -> max total 80).
pub const MAX_EXTRA_SUB_ACCOUNTS: u64 = 70;

/// Maximum byte length admitted by the outer caller before `0x366b350` (`len < 101`).
pub const OUTER_NAME_LEN_LIMIT: usize = 100;

/// Byte length range admitted by the inner label guard `0x366b350` (`1..=16`).
pub const LABEL_MIN_BYTES: usize = 1;
pub const LABEL_MAX_BYTES: usize = 16;

/// Observed node #115 result tags in `0x366a620` and `0x366b350`.
pub const TAG_SUCCESS: u16 = 0x1a2;
pub const TAG_ERR_LIMIT_REACHED: u16 = 0xe5;
pub const TAG_ERR_DUPLICATE_LABEL: u16 = 0xe6;
pub const TAG_ERR_DUPLICATE_ADDRESS: u16 = 0xe7;
pub const TAG_ERR_INVALID_LABEL_LEN: u16 = 0xe8;
pub const TAG_ERR_SUB_ACCOUNT_NOT_FOUND: u16 = 0xeb;
pub const TAG_ERR_VOLUME_TOO_LOW: u16 = 0xec;
pub const TAG_ERR_NAME_TOO_LONG: u16 = 0x158;

/// Rejection reason from sub-account admission (`0x366a620` / `0x366b0d0` / `0x366b350`).
#[derive(Clone, Debug, PartialEq)]
pub enum SubAccountReject {
    /// Raw volume below [`MIN_VOLUME_RAW`] (tag `0xec`, payload `volume as f64 / 100.0`).
    VolumeTooLow { volume_scaled: f64 },
    /// Existing sub-account count `>= max_sub_accounts_for_volume(volume)` (tag `0xe5`).
    LimitReached { current: usize, max: u64 },
    /// Derived sub-account address already exists (tag `0xe7`).
    DuplicateAddress,
    /// Target sub-account address is not registered under this master (`0x366b0d0`, tag `0xeb`).
    SubAccountNotFound,
    /// Raw name byte length `>= 101` before calling `0x366b350` (tag `0x158`).
    NameTooLong { len: usize },
    /// Raw label byte length outside `1..=16` in `0x366b350` (tag `0xe8`).
    InvalidLabelLength { len: usize },
    /// Case-folded label duplicates an existing sub-account label in `0x366b350` (tag `0xe6`).
    DuplicateLabel,
}

impl SubAccountReject {
    pub const fn tag(&self) -> u16 {
        match self {
            Self::VolumeTooLow { .. } => TAG_ERR_VOLUME_TOO_LOW,
            Self::LimitReached { .. } => TAG_ERR_LIMIT_REACHED,
            Self::DuplicateAddress => TAG_ERR_DUPLICATE_ADDRESS,
            Self::SubAccountNotFound => TAG_ERR_SUB_ACCOUNT_NOT_FOUND,
            Self::NameTooLong { .. } => TAG_ERR_NAME_TOO_LONG,
            Self::InvalidLabelLength { .. } => TAG_ERR_INVALID_LABEL_LEN,
            Self::DuplicateLabel => TAG_ERR_DUPLICATE_LABEL,
        }
    }
}

/// Computes the exact capped sub-account allowance from `0x366a688..0x366a6ad`.
///
/// Uses the same unsigned division (`mul 0xDBE6FECEBDEDD5BF; shr 33`, exact for
/// all `u64` as `floor(volume / 10_000_000_000)`), clamped to `70` and `+ 10`.
pub fn max_sub_accounts_for_volume(volume_raw: u64) -> u64 {
    let quot = volume_raw / VOLUME_PER_EXTRA_SUB_ACCOUNT;
    quot.min(MAX_EXTRA_SUB_ACCOUNTS) + BASE_SUB_ACCOUNT_CAP
}

/// Reconstructs the byte-length and transformed-duplicate guard at `0x366b350`.
///
/// Note: `0x366b350` checks `1 <= label.len() <= 16` on raw UTF-8 byte length
/// before transforming through `str::to_lowercase` (`0x141cc40`).
pub fn validate_sub_account_label(
    label: &str,
    existing_labels: &[&str],
) -> Result<(), SubAccountReject> {
    validate_label(label, existing_labels.iter().copied())
}

fn validate_label<'a>(
    label: &str,
    existing_labels: impl Iterator<Item = &'a str>,
) -> Result<(), SubAccountReject> {
    let len = label.len();
    if !(LABEL_MIN_BYTES..=LABEL_MAX_BYTES).contains(&len) {
        return Err(SubAccountReject::InvalidLabelLength { len });
    }
    let candidate = label.to_lowercase();
    for existing in existing_labels {
        if existing.to_lowercase() == candidate {
            return Err(SubAccountReject::DuplicateLabel);
        }
    }
    Ok(())
}

/// Existing sub-account record tracked for a master account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingSubAccount {
    pub address: Address,
    pub label: String,
}

/// Evaluates the ordered admission checks of `0x366a620` (`l1/src/sub_account.rs:75`)
/// up to record append, returning the admitted sub-account record on success.
pub fn admit_sub_account(
    volume_raw: u64,
    derived_address: Address,
    label: &str,
    existing_for_master: &[ExistingSubAccount],
    address_already_registered: bool,
) -> Result<ExistingSubAccount, SubAccountReject> {
    check_creation_capacity(volume_raw, existing_for_master)?;
    check_new_label(label, existing_for_master, address_already_registered)?;
    Ok(ExistingSubAccount {
        address: derived_address,
        label: label.to_owned(),
    })
}

fn check_creation_capacity(
    volume_raw: u64,
    existing_for_master: &[ExistingSubAccount],
) -> Result<(), SubAccountReject> {
    if volume_raw < MIN_VOLUME_RAW {
        return Err(SubAccountReject::VolumeTooLow {
            volume_scaled: (volume_raw as f64) / VOLUME_DISPLAY_DIVISOR,
        });
    }

    if !existing_for_master.is_empty() {
        let max = max_sub_accounts_for_volume(volume_raw);
        if (existing_for_master.len() as u64) >= max {
            return Err(SubAccountReject::LimitReached {
                current: existing_for_master.len(),
                max,
            });
        }
    }

    Ok(())
}

fn check_new_label(
    label: &str,
    existing_for_master: &[ExistingSubAccount],
    address_already_registered: bool,
) -> Result<(), SubAccountReject> {
    if address_already_registered {
        return Err(SubAccountReject::DuplicateAddress);
    }

    if label.len() > OUTER_NAME_LEN_LIMIT {
        return Err(SubAccountReject::NameTooLong { len: label.len() });
    }

    validate_label(label, existing_for_master.iter().map(|s| s.label.as_str()))
}

// Both paths enter the same forward scan at 0x366b120 after the master lookup.
fn child_index(rows: &[ExistingSubAccount], child: Address) -> Option<usize> {
    rows.iter().position(|row| row.address == child)
}

/// Action 31 with no replacement label (node #115, 0x366b0ef). Supply the
/// lookup result for this master, with None for an absent master. On failure
/// return only the initialized result prefix, not a serialized wire error.
pub fn check_sub_account_membership(
    master: Address,
    rows_for_master: Option<&[ExistingSubAccount]>,
    child: Address,
) -> Result<u16, [u8; 42]> {
    if rows_for_master
        .and_then(|rows| child_index(rows, child))
        .is_some()
    {
        return Ok(TAG_SUCCESS);
    }

    // Both 0x366b201 and 0x366b248 store master at +2 and child at +0x16.
    let mut prefix = [0; 42];
    prefix[..2].copy_from_slice(&TAG_ERR_SUB_ACCOUNT_NOT_FOUND.to_le_bytes());
    prefix[2..22].copy_from_slice(&master);
    prefix[22..].copy_from_slice(&child);
    Err(prefix)
}

/// Reconstructs `SubAccountTracker::modify_sub_account` (`0x366b0d0..0x366b350`).
///
/// Rejects labels longer than 100 bytes (`0x158`), delegates to the
/// inner label guard `0x366b350` (`1..=16` bytes -> `0xe8`, case-insensitive
/// uniqueness across the master's sub-accounts -> `0xe6`), then locates
/// `sub_account` in `sub_accounts` (returning `0xeb` if absent) and renames
/// it in place, returning `Ok(TAG_SUCCESS)`.
/// At 0x366b2fe the first matching row takes the incoming allocation.
/// Borrowed labels are copied only after validation and lookup succeed.
pub fn modify_sub_account<'a>(
    sub_accounts: &mut [ExistingSubAccount],
    sub_account: Address,
    new_label: impl Into<std::borrow::Cow<'a, str>>,
) -> Result<u16, SubAccountReject> {
    let new_label = new_label.into();
    if new_label.len() > OUTER_NAME_LEN_LIMIT {
        return Err(SubAccountReject::NameTooLong {
            len: new_label.len(),
        });
    }
    // Exclude the target's own current label from the uniqueness check, so a
    // case-only rename (or resubmitting the same label) is not rejected as a
    // duplicate of itself; renaming onto another entry's label still is.
    let target_index = child_index(sub_accounts, sub_account);
    let existing_labels: Vec<&str> = sub_accounts
        .iter()
        .enumerate()
        .filter(|(index, _)| Some(*index) != target_index)
        .map(|(_, s)| s.label.as_str())
        .collect();
    validate_sub_account_label(&new_label, &existing_labels)?;
    let Some(index) = target_index else {
        return Err(SubAccountReject::SubAccountNotFound);
    };
    sub_accounts[index].label = new_label.into_owned();
    Ok(TAG_SUCCESS)
}

/// Sub-account reverse-lookup tracker (`sub_account -> master`) matching
/// node #115's `SubAccountTracker::is_sub_account` (`0x366b040..0x366b0c6`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubAccountTracker {
    entries: Vec<(Address, Address)>,
}

impl SubAccountTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creation through the normal return of the derivation helper at 0x366a6e6.
    /// Supply this master's rows (empty if absent) and a valid chrono timestamp.
    /// The reverse index covers all masters. Admission does not append the row.
    pub fn admit_new_sub_account(
        &self,
        volume_raw: u64,
        master: Address,
        existing_for_master: &[ExistingSubAccount],
        timestamp: (i32, u32, u32, u32),
        label: &str,
    ) -> Result<ExistingSubAccount, SubAccountReject> {
        let address =
            self.check_creation(volume_raw, master, existing_for_master, timestamp, label)?;
        Ok(ExistingSubAccount {
            address,
            label: label.to_owned(),
        })
    }

    fn check_creation(
        &self,
        volume_raw: u64,
        master: Address,
        existing_for_master: &[ExistingSubAccount],
        timestamp: (i32, u32, u32, u32),
        label: &str,
    ) -> Result<Address, SubAccountReject> {
        check_creation_capacity(volume_raw, existing_for_master)?;
        let (year, ordinal, secs, nanos) = timestamp;
        let (_, address) = derive_sub_account_address(
            master,
            existing_for_master.len() as u64,
            year,
            ordinal,
            secs,
            nanos,
        );
        check_new_label(label, existing_for_master, self.is_sub_account(&address))?;
        Ok(address)
    }

    /// Node #115, 0x366a620. Supply the ordered rows for this master and
    /// a valid timestamp, as for `admit_new_sub_account`. The master is
    /// implicit in this vector and explicit in the reverse index.
    /// Returned errors leave both unchanged. The caller retains the original
    /// label allocation on success, while the stored row owns a separate copy.
    pub fn create_sub_account(
        &mut self,
        volume_raw: u64,
        master: Address,
        rows: &mut Vec<ExistingSubAccount>,
        timestamp: (i32, u32, u32, u32),
        label: String,
    ) -> Result<ExistingSubAccount, SubAccountReject> {
        let address = self.check_creation(volume_raw, master, rows, timestamp, &label)?;
        // The assertion at sub_account.rs:75 precedes the clone and Vec growth.
        assert!(self.insert(address, master).is_none());
        let created = ExistingSubAccount { address, label };
        rows.push(created.clone());
        Ok(created)
    }

    pub fn from_entries(entries: impl IntoIterator<Item = (Address, Address)>) -> Self {
        let mut tracker = Self::new();
        for (sub_account, master) in entries {
            tracker.insert(sub_account, master);
        }
        tracker
    }

    pub fn insert(&mut self, sub_account: Address, master: Address) -> Option<Address> {
        if let Some(entry) = self.entries.iter_mut().find(|(k, _)| *k == sub_account) {
            Some(std::mem::replace(&mut entry.1, master))
        } else {
            self.entries.push((sub_account, master));
            None
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Reconstructs `SubAccountTracker::is_sub_account` (`0x366b040..0x366b0c6`).
    ///
    /// Matches node #115's three-branch dispatch: `len == 0` returns `false`,
    /// `len == 1` compares the single 20-byte key directly, and `len >= 2`
    /// looks up `user` in the entry table.
    pub fn is_sub_account(&self, user: &Address) -> bool {
        match self.entries.as_slice() {
            [] => false,
            [(only, _)] => only == user,
            entries => entries.iter().any(|(k, _)| k == user),
        }
    }

    /// Reconstructs  ().
    ///
    /// Matches node #115:  returns ,  compares the
    /// single 20-byte key directly and returns  on match, and
    ///  looks up the entry index and returns its 20-byte master.
    pub fn master_lookup(&self, user: &Address) -> Option<Address> {
        match self.entries.as_slice() {
            [] => None,
            [(only, master)] => (only == user).then_some(*master),
            entries => entries.iter().find(|(k, _)| k == user).map(|(_, m)| *m),
        }
    }
}

/// Computes non-negative Unix milliseconds from a proleptic Gregorian
/// `(year, ordinal, secs, nanos)` tuple matching chrono's `NaiveDateTime`
/// conversion in node #115 `0x366aced..0x366ad9f` (clamping pre-1970
/// timestamps to `0`).
pub fn naive_datetime_to_unix_ms_clamped(year: i32, ordinal: u32, secs: u32, nanos: u32) -> u64 {
    let y = i128::from(year) - 1;
    let days_since_epoch = i128::from(ordinal)
        + y * 365
        + y.div_euclid(4)
        - y.div_euclid(100)
        + y.div_euclid(400)
        - 719_163;
    let total_secs = days_since_epoch * 86_400 + i128::from(secs);
    let total_ms = total_secs * 1_000 + i128::from(nanos / 1_000_000);
    if total_ms <= 0 {
        0
    } else {
        u64::try_from(total_ms).unwrap_or(u64::MAX)
    }
}

/// ABI-encodes `("createSubAccount", master, existing_count, time_ms)` as
/// Solidity `(string, address, uint256, uint256)` (`0x44e8140` -> `0x169e350`).
pub fn encode_create_sub_account_preimage(
    master: Address,
    existing_count: u64,
    time_ms: u64,
) -> [u8; 192] {
    let mut out = [0u8; 192];
    out[31] = 0x80;
    out[44..64].copy_from_slice(&master);
    out[88..96].copy_from_slice(&existing_count.to_be_bytes());
    out[120..128].copy_from_slice(&time_ms.to_be_bytes());
    out[159] = 16;
    out[160..176].copy_from_slice(b"createSubAccount");
    out
}

/// Reconstructs `SubAccountTracker::new_sub_account_user` (`0x366aca0..0x366af57`).
///
/// Derives a new 20-byte sub-account address as the first 20 bytes of
/// Keccak-256 over the Solidity ABI encoding of
/// `("createSubAccount", master, existing_count, time_ms)`.
pub fn derive_sub_account_address(
    master: Address,
    existing_count: u64,
    year: i32,
    ordinal: u32,
    secs: u32,
    nanos: u32,
) -> (u16, Address) {
    let time_ms = naive_datetime_to_unix_ms_clamped(year, ordinal, secs, nanos);
    let preimage = encode_create_sub_account_preimage(master, existing_count, time_ms);
    let digest = crate::address::keccak256(&preimage);
    let mut derived = [0u8; 20];
    derived.copy_from_slice(&digest[..20]);
    (TAG_SUCCESS, derived)
}
