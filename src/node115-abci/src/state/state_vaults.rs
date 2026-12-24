//! Native MessagePack fields of a #115 Vault. See
//! RE-010-node115-vault-withdrawal/lockup-wire for the paired read/write probes.

mod write;
pub use write::{VaultWriteError, encode_checkpoint_vaults, encode_vault};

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

use std::collections::BTreeSet;

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::state_guards::{Guard, body, decode};
use super::state_maps::{UserMap, record};
use super::state_records::{User, Value, read_ntl, refuse_byte, utf8};
use super::state_trackers::{Float, Seconds, amount, fields};

impl Value for bool {
    fn read(cursor: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let (marker, token) = cursor.token()?;
        match token {
            Token::Bool(b) => Ok(b),
            _ => Err(refuse(marker, token).into()),
        }
    }
}

/// The two literal variants of Vault.s at 0x2865780. Their meaning
/// outside the checkpoint format remains open.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum VaultStatus {
    #[default]
    D,
    U,
}

/// Vault.s and the relationship discriminant both accept an index or a
/// name, optionally wrapped in a one-entry map to nil.
pub(super) fn unit_variant(cursor: &mut Cursor<'_>, names: &[&[u8]]) -> Result<usize, GuardError> {
    let (mut marker, mut token) = cursor.token()?;
    let wrapped = matches!(token, Token::Map);
    if wrapped {
        let count = cursor.map_len(marker)?;
        if count != 1 {
            return Err(ScalarError::LengthMismatch(count as u32).into());
        }
        (marker, token) = cursor.token()?;
    }
    let index = match token {
        Token::Unsigned(n) if n < names.len() as u64 => n as usize,
        Token::Unsigned(n) => return Err(ScalarError::InvalidValue(Unexpected::Unsigned(n)).into()),
        Token::Str | Token::Bin => {
            let bytes = body(cursor, marker)?;
            if matches!(token, Token::Str) {
                utf8(bytes)?;
            }
            names
                .iter()
                .position(|&s| s == bytes)
                .ok_or(GuardError::UnknownVariant)?
        }
        _ => return super::state_records::refuse(cursor, marker, token),
    };
    if wrapped {
        match cursor.bytes.get(cursor.at) {
            Some(0xc0) => cursor.at += 1,
            Some(&other) => return Err(ScalarError::Marker(other).into()),
            None => return Err(ScalarError::MarkerEof.into()),
        }
    }
    Ok(index)
}

impl Value for VaultStatus {
    fn read(cursor: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        Ok([Self::D, Self::U][unit_variant(cursor, &[b"D", b"U"])?])
    }
}

/// Adjacently tagged Vault field 10 at 0x1994cc0. The native tag is
/// distinct from the status byte at +0xb7. See
/// RE-010-node115-vault-withdrawal/vault-relationship.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaultRelationship {
    Normal,
    Child,
    Parent { child_addresses: BTreeSet<User> },
}

fn field_index(cursor: &mut Cursor<'_>, names: &[&[u8]]) -> Result<Option<usize>, GuardError> {
    let (marker, token) = cursor.token()?;
    match token {
        Token::Unsigned(n) => Ok(usize::try_from(n).ok().filter(|i| *i < names.len())),
        Token::Str | Token::Bin => {
            let key = body(cursor, marker)?;
            Ok(names.iter().position(|&s| key == s))
        }
        _ => super::state_records::refuse(cursor, marker, token),
    }
}

/// Buffered strings with invalid UTF-8 were already classified as bytes
/// by 0x17fb80e. See RE-010-node115-vault-withdrawal/relationship-buffer.
fn refuse_payload<T>(
    cursor: &mut Cursor<'_>,
    marker: u8,
    token: Token,
    buffered: bool,
) -> Result<T, GuardError> {
    if buffered && matches!(token, Token::Str) {
        let kind = if std::str::from_utf8(body(cursor, marker)?).is_ok() {
            Unexpected::Str
        } else {
            Unexpected::Bytes
        };
        return Err(ScalarError::InvalidType(kind).into());
    }
    super::state_records::refuse(cursor, marker, token)
}

/// With data before type, 0x1fc9c30 reads a buffered sequence of
/// addresses. A bin cannot stand for the list, or an array for an address.
fn children(cursor: &mut Cursor<'_>, buffered: bool) -> Result<BTreeSet<User>, GuardError> {
    if !buffered {
        return BTreeSet::read(cursor, None);
    }
    let (marker, token) = cursor.token()?;
    if !matches!(token, Token::Array) {
        return refuse_payload(cursor, marker, token, buffered);
    }
    (0..cursor.array_len(marker)?)
        .map(|_| User::read_address(cursor, true))
        .collect()
}

impl VaultRelationship {
    const NAMES: &'static [&'static [u8]] = &[b"normal", b"child", b"parent"];

    fn without_data(tag: usize) -> Result<Self, GuardError> {
        match tag {
            0 => Ok(Self::Normal),
            1 => Ok(Self::Child),
            _ => Err(GuardError::MissingField("data")),
        }
    }

    fn data(cursor: &mut Cursor<'_>, tag: usize, buffered: bool) -> Result<Self, GuardError> {
        let (marker, token) = cursor.token()?;
        if tag != 2 && matches!(token, Token::Nil) {
            return Self::without_data(tag);
        }
        if tag != 2 || !matches!(token, Token::Map) {
            return refuse_payload(cursor, marker, token, buffered);
        }
        let mut addresses = None;
        for _ in 0..cursor.map_len(marker)? {
            if field_index(cursor, &[b"childAddresses"])?.is_none() {
                cursor.skip()?;
            } else if addresses.is_some() {
                return Err(GuardError::DuplicateField("childAddresses"));
            } else {
                addresses = Some(children(cursor, buffered)?);
            }
        }
        Ok(Self::Parent {
            child_addresses: addresses.ok_or(GuardError::MissingField("childAddresses"))?,
        })
    }

    fn map(cursor: &mut Cursor<'_>, n: u64) -> Result<Self, GuardError> {
        let mut tag = None;
        let mut pending = None;
        let mut result = None;
        for _ in 0..n {
            match field_index(cursor, &[b"type", b"data"])? {
                Some(0) => {
                    if tag.is_some() {
                        return Err(GuardError::DuplicateField("type"));
                    }
                    let index = unit_variant(cursor, Self::NAMES)?;
                    tag = Some(index);
                    if let Some(mut value) = pending.take() {
                        result = Some(Self::data(&mut value, index, true)?);
                    }
                }
                Some(1) => {
                    if result.is_some() || pending.is_some() {
                        return Err(GuardError::DuplicateField("data"));
                    }
                    if let Some(index) = tag {
                        result = Some(Self::data(cursor, index, false)?);
                    } else {
                        let start = cursor.at;
                        cursor.skip()?;
                        pending = Some(Cursor {
                            bytes: &cursor.bytes[start..cursor.at],
                            at: 0,
                        });
                    }
                }
                _ => cursor.skip()?,
            }
        }
        let index = tag.ok_or(GuardError::MissingField("type"))?;
        result.map_or_else(|| Self::without_data(index), Ok)
    }
}

impl Value for VaultRelationship {
    fn read(cursor: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let (marker, token) = cursor.token()?;
        match token {
            Token::Map => {
                let count = cursor.map_len(marker)?;
                Self::map(cursor, count)
            }
            Token::Array => {
                let count = cursor.array_len(marker)?;
                if count == 0 {
                    return Err(ScalarError::InvalidLength(0).into());
                }
                let tag = unit_variant(cursor, Self::NAMES)?;
                if count == 1 {
                    return Err(ScalarError::InvalidLength(1).into());
                }
                let item = Self::data(cursor, tag, false)?;
                if count > 2 {
                    return Err(ScalarError::LengthMismatch(2).into());
                }
                Ok(item)
            }
            Token::Bin => {
                let bytes = body(cursor, marker)?;
                let tag = *bytes.first().ok_or(ScalarError::InvalidLength(0))?;
                if usize::from(tag) >= Self::NAMES.len() {
                    return Err(ScalarError::InvalidValue(Unexpected::Unsigned(tag.into())).into());
                }
                let data = *bytes.get(1).ok_or(ScalarError::InvalidLength(1))?;
                Err(ScalarError::InvalidType(Unexpected::Unsigned(data.into())).into())
            }
            _ => super::state_records::refuse(cursor, marker, token),
        }
    }
}

/// Unsigned follower basis. The reader at 0x1c46fa0 names this newtype
/// at +0x273 and +0x10a6. Its bin visitor rejects a byte as "tuple struct
/// Ntl" via 0x25dec70. ParentVaultState names UsdcNtl on that path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ntl(pub u64);

impl Value for Ntl {
    fn read(cursor: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        read_ntl(cursor, byte).map(Self)
    }
}

/// Ownership at the start of a follower value (0x1c46fa0). The #115
/// reader preserves any fraction, including negative and nonfinite values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VaultOwnership {
    pub fraction: Float,
    pub basis: Ntl,
}

fields!(VaultOwnership {
    "f" fraction: Float,
    "b" basis: Ntl,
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

/// Persisted balances, clocks and policy fields from one Vault.
/// Bytes +0xb4..+0xb8 are the closed, allow, always-close and status
/// fields. See RE-010-node115-vault-withdrawal/vault-policy.
/// The relationship tag occupies the first word.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VaultLockups {
    pub name: String,
    pub description: String,
    pub create_time: DateTime,
    pub vault_user: User,
    pub leader: User,
    pub user_states: UserMap<FollowerClocks>,
    pub leader_commission: Float,
    pub is_closed: bool,
    pub lockup_duration: Seconds,
    pub allow_deposits: bool,
    pub relationship: VaultRelationship,
    pub always_close_on_withdraw: bool,
    pub status: VaultStatus,
}

fields!(VaultLockups {
    "name" name: String,
    "description" description: String,
    "create_time" create_time: DateTime,
    "vault_user" vault_user: User,
    "leader" leader: User,
    "user_states" user_states: UserMap<FollowerClocks>,
    "leader_commission" leader_commission: Float,
    "is_closed" is_closed: bool,
    "lockup_duration" lockup_duration: Seconds,
    "allow_deposits" allow_deposits: bool = true,
    "relationship" relationship: VaultRelationship,
    "always_close_on_withdraw" always_close_on_withdraw: bool = false,
    "s" status: VaultStatus = VaultStatus::D,
} aliases ["pool_user" => 3]);

/// Read one persisted Vault map or array and return its consumed length.
/// Unknown keys are skipped. This does not validate a complete checkpoint.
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

#[cfg(test)]
mod ownership_tests {
    use super::*;

    #[test]
    fn basis_is_ntl_in_maps_and_arrays() {
        // Ownership.f takes the first byte as a number. Ownership.b is a newtype.
        let expected = VaultOwnership {
            fraction: Float(3.0f64.to_bits()),
            basis: Ntl(u64::MAX),
        };
        for mut wire in [
            vec![0x92, 3, 0xcf],
            vec![0x82, 0xa1, b'f', 3, 0xa1, b'b', 0xcf],
        ] {
            wire.extend(u64::MAX.to_be_bytes());
            let end = wire.len();
            wire.push(0xc1);
            assert_eq!(decode::<VaultOwnership>(&wire), Ok((expected, end)));
        }
    }

    #[test]
    fn ownership_bin_checks_arity_before_basis_type() {
        for n in 0..=1 {
            let wire = [0xc4, n, 0xff];
            assert_eq!(
                decode::<VaultOwnership>(&wire[..2 + n as usize]),
                Err(ScalarError::InvalidLength(n.into()).into())
            );
        }
        for basis in 0..=u8::MAX {
            for wire in [
                &[0xc4, 2, 0xff, basis][..],
                &[0xc4, 3, 0xff, basis, 0xc1][..],
            ] {
                assert_eq!(
                    decode::<VaultOwnership>(wire),
                    Err(ScalarError::InvalidType(Unexpected::Unsigned(basis.into())).into())
                );
            }
        }
    }
}
