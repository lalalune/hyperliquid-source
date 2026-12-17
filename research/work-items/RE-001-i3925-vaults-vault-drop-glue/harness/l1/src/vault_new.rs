//! Vault creation (`0x44ae320`, lead `l1/src/vault/mod.rs`).
use chrono::NaiveDateTime;
use hl_i3925_b2_base::{
    err::L1Err,
    vault::{bounded_text, deposit, Context, Map, Relationship, Vault},
    User,
};
use std::hint::black_box;

/// Chain selector. Only the value 3 is distinguished here.
#[derive(Clone, Copy, PartialEq)]
#[repr(u8)]
pub enum Chain {
    C0,
    C1,
    C2,
    C3,
    C4,
}

/// Creation request, passed by value. The first 16 bytes are not read.
#[repr(C)]
pub struct CreateVault {
    unread: [u64; 2],
    name: String,
    description: String,
    initial_usd: u64,
}

/// Vault-local name error, widened to the shared error on return.
enum NameError {
    TooShort,
    TooLong,
}

impl From<NameError> for L1Err {
    fn from(err: NameError) -> Self {
        match err {
            NameError::TooShort => L1Err::VaultNameTooShort,
            NameError::TooLong => L1Err::VaultNameTooLong,
        }
    }
}

/// At least 3 and at most 50 bytes.
fn name_length(name: &str) -> Result<(), NameError> {
    if name.len() > 50 {
        Err(NameError::TooLong)
    } else if name.len() < 3 {
        Err(NameError::TooShort)
    } else {
        Ok(())
    }
}

fn validate_name(name: &str) -> Result<(), L1Err> {
    Ok(name_length(name)?)
}

/// Micro-USD as a signed amount below a tenth of the `i64` range.
fn signed_usd(usd: u64) -> Result<i64, L1Err> {
    let signed = i64::try_from(usd).map_err(|_| L1Err::UsdOutOfRange(usd))?;
    if signed < i64::MAX / 10 {
        Ok(signed)
    } else {
        Err(L1Err::UsdOutOfRange(usd))
    }
}

fn relationship(tagged: bool) -> Relationship {
    if tagged {
        Relationship::Tagged
    } else {
        Relationship::Normal
    }
}

/// `0x44ae320..0x44ae805`: validate the request, build the vault with no
/// followers, then run the leader's initial deposit through the deposit core.
#[inline(never)]
pub fn new_vault(
    vault_address: &User,
    chain: Chain,
    leader: &User,
    tagged: bool,
    request: CreateVault,
    time: &NaiveDateTime,
    context: &Context,
) -> Result<Vault, L1Err> {
    let CreateVault {
        name,
        description,
        initial_usd,
        ..
    } = request;
    let signed = signed_usd(initial_usd)?;
    if signed <= 0 || signed < 100_000_000 {
        return Err(L1Err::VaultDepositTooSmall);
    }
    let name = bounded_text(name, 100)?;
    validate_name(&name)?;
    let description = bounded_text(description, 250)?;
    if !(description.len() >= 10) {
        return Err(L1Err::VaultDescriptionTooShort);
    }
    let lockup_secs = if chain == Chain::C3 { 86400.0 } else { 20.0 };
    let mut vault = Vault {
        name,
        description,
        create_time: *time,
        vault_address: *vault_address,
        leader: *leader,
        followers: Map::default(),
        leader_commission: if tagged { 0.0 } else { 0.1 },
        lockup_secs,
        relationship: relationship(tagged),
        flag_b4: false,
        flag_b5: true,
        flag_b6: false,
        flag_b7: false,
    };
    deposit(&mut vault, leader, initial_usd, time, true, context)?;
    Ok(vault)
}

pub fn anchor() {
    black_box(
        new_vault
            as fn(
                &User,
                Chain,
                &User,
                bool,
                CreateVault,
                &NaiveDateTime,
                &Context,
            ) -> Result<Vault, L1Err>,
    );
}
