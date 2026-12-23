//! Native MessagePack fields of a #115 Vault. See
//! RE-010-node115-vault-withdrawal/lockup-wire for the paired read/write probes.

use super::state_guards::{GuardError, read_duration};
use super::state_scalars::{Cursor, ScalarError, Token, Unexpected, refuse};

/// Append Vault field 8 (0x28b9bfa → 0x293d950). Both encodings preserve
/// the binary64 word at +0x78. Validation occurs on read.
pub fn append_lockup_duration(out: &mut Vec<u8>, named: bool, seconds: f64) {
    if named {
        out.extend_from_slice(b"\xaflockup_duration");
    }
    out.push(0xcb);
    out.extend_from_slice(&seconds.to_be_bytes());
}

/// Read the required lockup value after the map key or at sequence index 8.
/// Both paths reach 0x2787a20. The number reader accepts integer and float
/// markers. Negative nonzero and nonfinite seconds fail before any conversion
/// to a time interval. Returns the original precision and bytes consumed.
pub fn decode_lockup_duration(bytes: &[u8]) -> Result<(f64, usize), GuardError> {
    let mut cursor = Cursor { bytes, at: 0 };
    let bits = read_duration(&mut cursor, None)?;
    Ok((f64::from_bits(bits), cursor.at))
}

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::state_guards::{Guard, decode};
use super::state_maps::{UserMap, record};
use super::state_records::{User, Value};
use super::state_trackers::{Float, Seconds, UsdcNtl, amount, fields};

// The projection requires the enclosing fields but only interprets the
// selected values. Other fields are skipped as complete MessagePack values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Skipped;

impl Value for Skipped {
    fn read(cursor: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        if byte.is_none() {
            cursor.skip()?;
        }
        Ok(Self)
    }
}

/// Ownership at the start of a follower value (0x1c46fa0). The #115
/// reader preserves any fraction, including negative and nonfinite values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultOwnership {
    pub fraction: Float,
    pub basis: UsdcNtl,
}

fields!(VaultOwnership {
    "f" fraction: Float,
    "b" basis: UsdcNtl,
} aliases ["fraction" => 0, "basis" => 1]);

/// Signed ledger amount. The newtype reader at 0x17cb550 dispatches bare
/// numbers to 0x33f75a0, while arrays use a plain i64 at 0x3433aa0.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ntli(pub i64);

impl Value for Ntli {
    fn read(cursor: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        amount(
            cursor,
            byte,
            |token| match token {
                Token::Signed(v) => Ok(Self(v)),
                Token::Unsigned(v) => i64::try_from(v)
                    .map(Self)
                    .map_err(|_| GuardError::NtliOverflow(v)),
                _ => unreachable!("an integer token"),
            },
            |cursor| {
                let (marker, token) = cursor.token()?;
                match token {
                    Token::Signed(v) => Ok(Self(v)),
                    Token::Unsigned(v) => i64::try_from(v)
                        .map(Self)
                        .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(v)).into()),
                    _ => Err(refuse(marker, token).into()),
                }
            },
        )
    }
}

/// Follower value (0x1949fc0). Ownership occupies +0x00..+0x10, then
/// ledger change at +0x10 and packed clocks at +0x18 and +0x24.
/// See RE-010-node115-vault-withdrawal/follower-balances.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FollowerClocks {
    pub ownership: VaultOwnership,
    pub net_ledger_change: Ntli,
    pub vault_entry_time: DateTime,
    pub last_deposit_time: DateTime,
}

fields!(FollowerClocks {
    "o" ownership: VaultOwnership,
    "n" net_ledger_change: Ntli,
    "v" vault_entry_time: DateTime,
    "l" last_deposit_time: DateTime,
} aliases [
    "ownership" => 0, "net_ledger_change" => 1, "vault_entry_time" => 2, "last_deposit_time" => 3
]);

/// Lockup inputs from a single persisted Vault, including both user clocks
/// and the original binary64 seconds at +0x78.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultLockups {
    _name: Skipped,
    _description: Skipped,
    pub create_time: DateTime,
    pub vault_user: User,
    pub leader: User,
    pub user_states: UserMap<FollowerClocks>,
    _commission: Skipped,
    _closed: Skipped,
    pub lockup_duration: Seconds,
    _allowed: Skipped,
    _relationship: Skipped,
    _always_close: Skipped,
    _status: Skipped,
}

fields!(VaultLockups {
    "name" _name: Skipped,
    "description" _description: Skipped,
    "create_time" create_time: DateTime,
    "vault_user" vault_user: User,
    "leader" leader: User,
    "user_states" user_states: UserMap<FollowerClocks>,
    "leader_commission" _commission: Skipped,
    "is_closed" _closed: Skipped,
    "lockup_duration" lockup_duration: Seconds,
    "allow_deposits" _allowed: Skipped = Skipped,
    "relationship" _relationship: Skipped,
    "always_close_on_withdraw" _always_close: Skipped = Skipped,
    "s" _status: Skipped = Skipped,
} aliases ["pool_user" => 3]);

/// Read the lockup projection of one map or array followed by any trailing
/// bytes. This checks the selected fields only. Success does not establish
/// validity of the rest of the vault or checkpoint.
///
/// See RE-010-node115-vault-withdrawal/vault-rows for the #115 paths
/// 0x1aec430 → 0x195d050 → 0x1949fc0 and subsequent 0x44acdc0 lookup.
pub fn decode_vault_lockups(bytes: &[u8]) -> Result<(VaultLockups, usize), GuardError> {
    decode(bytes)
}

/// Project every vault's lockup inputs from a framed #115 checkpoint.
///
/// The Locus reader at 0x1ac918e dispatches field 12 (`vlt`) to 0x1972980.
/// Map and pair-array forms share the same duplicate check after reading
/// all values. Keep the outer key distinct from [`VaultLockups::vault_user`].
/// As with [`decode_vault_lockups`], unrelated values remain unvalidated.
/// See RE-010-node115-vault-withdrawal/locus-vlt.
pub fn read_vault_lockups(
    state: &super::state_file::StateFile<'_>,
) -> Result<UserMap<VaultLockups>, GuardError> {
    let bytes = state.locus.fields[12].ok_or(GuardError::MissingField("vlt"))?;
    let mut cursor = Cursor { bytes, at: 0 };
    let vaults = UserMap::read(&mut cursor, None)?;
    if cursor.at != bytes.len() {
        return Err(GuardError::Desync(bytes.len() - cursor.at));
    }
    Ok(vaults)
}
