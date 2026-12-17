//! Vault settings and relationship modification (`0x44ad030..0x44ad9d4`).
//!
//! Target binary: Linux x86-64 `hl-node` #115, SHA-256
//! `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
//!
//! Note on historical naming: `RE-007-node115-vaults-closure` labeled `0x44ad030`
//! as `Vault::margin_summary_helper` and pointed to `src/node115-quantity-source`
//! (which actually implements `0x446bdd0`/`0x3beb980`). Binary disassembly and
//! differential emulation of `0x44ad030..0x44ad9d4` establish that it is the vault
//! modification routine (`Vault::modify`), which invokes `0x3beb980` via slot
//! `0x64e6d20` when converting a normal vault to a parent vault.

use crate::Address;

/// Maximum accepted raw value for lockup seconds and commission bps (`0x44ad27a`, `0x44ad4fd`).
pub const MAX_MODIFY_RAW_U64: u64 = 0x0ccc_cccc_cccc_cccc;

/// Maximum accepted lockup duration in seconds (`0x44ad28d`: `0x3d0900` = 4,000,000 s).
pub const MAX_LOCKUP_SECONDS: u64 = 4_000_000;

/// Maximum accepted leader commission in basis points (`0x44ad510`: `0x3e8` = 1,000 bps = 10%).
pub const MAX_COMMISSION_BPS: u64 = 1_000;

/// Commission basis-point divisor (`.rodata` `0x459380`: `10000.0`).
pub const COMMISSION_BPS_DIVISOR: f64 = 10_000.0;

/// String length bounds matching `0x44ad2aa..0x44ad445`.
pub const MODIFY_NAME_OUTER_LIMIT: usize = 100;
pub const MODIFY_NAME_MIN_LEN: usize = 3;
pub const MODIFY_NAME_MAX_LEN: usize = 50;
pub const MODIFY_DESC_OUTER_LIMIT: usize = 250;
pub const MODIFY_DESC_MIN_LEN: usize = 10;

/// Observed `Result<(), Error>` discriminants written to `sret+0` by `0x44ad030`.
pub const TAG_OK: u16 = 0x1a2;
pub const TAG_ERR_NAME_TOO_SHORT: u16 = 0x03;
pub const TAG_ERR_NAME_TOO_LONG: u16 = 0x04;
pub const TAG_ERR_DESC_TOO_SHORT: u16 = 0x05;
pub const TAG_ERR_INVALID_AMOUNT: u16 = 0x154;
pub const TAG_ERR_STRING_TOO_LONG: u16 = 0x158;

/// Mutable vault fields observed and updated by `0x44ad030..0x44ad9d4`.
#[derive(Clone, Debug, PartialEq)]
pub struct VaultModifyState {
    /// `+0x00`: relationship tag (`0` = Normal, `1` = Child, `2` = Parent).
    pub relationship_tag: u64,
    /// `+0x20..+0x38`: vault name string.
    pub name: String,
    /// `+0x38..+0x50`: vault description string.
    pub description: String,
    /// `+0x70`: leader commission fraction (`bps / 10000.0`).
    pub leader_commission: f64,
    /// `+0x78`: lockup duration in seconds (`f64`).
    pub lockup_seconds: f64,
    /// `+0x8c..+0xa0`: 20-byte vault address.
    pub vault_address: Address,
    /// `+0xb5`: allow-deposits policy byte.
    pub allow_deposits: u8,
    /// `+0xb6`: always-close-on-withdraw policy byte.
    pub always_close_on_withdraw: u8,
    /// `+0xb7`: child-vault flag updated only when `relationship_tag as u32 == 1`
    /// and both perp positions and spot balances are empty.
    pub flag_b7: u8,
}

/// Action payload passed via `rdx` to `0x44ad030`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VaultModifyAction {
    pub vault_address: Address,
    pub convert_to_parent: bool,
    pub name: Option<String>,
    pub description: Option<String>,
    pub lockup_seconds: Option<u64>,
    pub leader_commission_bps: Option<u64>,
    pub allow_deposits: Option<u8>,
    pub always_close_on_withdraw: Option<u8>,
    pub flag_b7: Option<u8>,
}

/// External clearinghouse / position / balance observations queried by `0x44ad030`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultModifyChecks {
    /// Value read at `0xc0(%rsp)` after calling `*0x64e6d20` (`0x3beb980`).
    pub margin_summary_ntl_pos: u64,
    /// Signed sizes (`szi`) of open perp positions scanned via `*0x64e77f8` + `0x3c6d1b0`.
    pub perp_positions: Vec<i64>,
    /// `(total, hold)` pairs of spot balances scanned via `*0x64e6498` + `0x3c6d040`.
    pub spot_balances: Vec<(u64, u64)>,
}

/// Hard validation errors returned by `0x44ad030`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultModifyError {
    NameOuterTooLong { len: usize },
    NameTooShort,
    NameTooLong,
    DescriptionOuterTooLong { len: usize },
    DescriptionTooShort,
    InvalidAmount { value: u64 },
}

impl VaultModifyError {
    pub const fn tag(self) -> u16 {
        match self {
            Self::NameOuterTooLong { .. } | Self::DescriptionOuterTooLong { .. } => {
                TAG_ERR_STRING_TOO_LONG
            }
            Self::NameTooShort => TAG_ERR_NAME_TOO_SHORT,
            Self::NameTooLong => TAG_ERR_NAME_TOO_LONG,
            Self::DescriptionTooShort => TAG_ERR_DESC_TOO_SHORT,
            Self::InvalidAmount { .. } => TAG_ERR_INVALID_AMOUNT,
        }
    }
}

/// Reconstructs the ordered field validation and mutations of `0x44ad030..0x44ad9d4`.
///
/// Soft guard failures (vault address mismatch, converting a non-normal vault or a vault
/// with non-zero margin summary `0xc0(%rsp)`, `lockup_seconds > 4_000_000`,
/// `leader_commission_bps > 1_000`, or updating `flag_b7` when `relationship_tag as u32 != 1`
/// or perp/spot entries are non-zero) return `Ok(())` (`0x1a2`) immediately without
/// applying subsequent field updates, while retaining any earlier mutations already applied.
pub fn apply_vault_modify(
    state: &mut VaultModifyState,
    action: VaultModifyAction,
    checks: &VaultModifyChecks,
) -> Result<(), VaultModifyError> {
    if action.vault_address != state.vault_address {
        return Ok(());
    }

    if action.convert_to_parent {
        if state.relationship_tag != 0 || checks.margin_summary_ntl_pos != 0 {
            return Ok(());
        }
        state.relationship_tag = 2;
    }

    if let Some(name) = action.name {
        let len = name.len();
        if len > MODIFY_NAME_OUTER_LIMIT {
            return Err(VaultModifyError::NameOuterTooLong { len });
        }
        if len > MODIFY_NAME_MAX_LEN {
            return Err(VaultModifyError::NameTooLong);
        }
        if len < MODIFY_NAME_MIN_LEN {
            return Err(VaultModifyError::NameTooShort);
        }
        state.name = name;
    }

    if let Some(description) = action.description {
        let len = description.len();
        if len > MODIFY_DESC_OUTER_LIMIT {
            return Err(VaultModifyError::DescriptionOuterTooLong { len });
        }
        if len < MODIFY_DESC_MIN_LEN {
            return Err(VaultModifyError::DescriptionTooShort);
        }
        state.description = description;
    }

    if let Some(lockup) = action.lockup_seconds {
        if lockup >= MAX_MODIFY_RAW_U64 {
            return Err(VaultModifyError::InvalidAmount { value: lockup });
        }
        if lockup > MAX_LOCKUP_SECONDS {
            return Ok(());
        }
        state.lockup_seconds = lockup as f64;
    }

    if let Some(commission_bps) = action.leader_commission_bps {
        if commission_bps >= MAX_MODIFY_RAW_U64 {
            return Err(VaultModifyError::InvalidAmount {
                value: commission_bps,
            });
        }
        if commission_bps > MAX_COMMISSION_BPS {
            return Ok(());
        }
        state.leader_commission = (commission_bps as f64) / COMMISSION_BPS_DIVISOR;
    }

    if let Some(allow_deposits) = action.allow_deposits {
        state.allow_deposits = allow_deposits;
    }

    if let Some(always_close) = action.always_close_on_withdraw {
        state.always_close_on_withdraw = always_close;
    }

    if let Some(flag_b7) = action.flag_b7 {
        if state.relationship_tag as u32 != 1 {
            return Ok(());
        }
        if checks.perp_positions.iter().any(|&szi| szi != 0) {
            return Ok(());
        }
        if checks
            .spot_balances
            .iter()
            .any(|&(total, hold)| (total | hold) != 0)
        {
            return Ok(());
        }
        state.flag_b7 = flag_b7;
    }

    Ok(())
}
