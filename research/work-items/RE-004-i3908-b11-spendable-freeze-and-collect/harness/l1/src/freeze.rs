#![forbid(unsafe_code)]
//! Freeze or unfreeze a user for a token.

use std::collections::BTreeSet;
use std::hint::black_box;

use crate::err::L1Err;
use crate::ledger::User;

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 2],
    pub freeze: Freeze,            // +0x10
    pub pad30: [u8; 0x158 - 0x30], // +0x30
}

#[repr(u32)]
pub enum Freeze {
    Never,
    Allowed(BTreeSet<User>), // set at +0x08
    Revoked,
}

#[repr(C)]
pub struct Meta {
    pub pad00: [u64; 3],
    pub token_infos: Vec<TokenInfo>, // +0x18
}

/// Target `0x3c4a580` (432 B).
#[inline(never)]
pub fn set_frozen_3c4a580(meta: &mut Meta, token: usize, user: &User, frozen: bool) -> Result<(), L1Err> {
    let info = meta.token_infos.get_mut(token).unwrap();
    let Freeze::Allowed(users) = &mut info.freeze else {
        return Err(L1Err::Static("already revoked token freeze privilege"));
    };
    if frozen {
        if users.len() >= 1_000 {
            return Err(L1Err::Static("exceeded user limit"));
        }
        users.insert(*user);
    } else {
        users.remove(user);
    }
    Ok(())
}

#[inline(never)]
pub fn remove_aux(users: &mut BTreeSet<User>, user: &User) -> bool {
    users.remove(user)
}

#[inline(never)]
pub fn anchor() {
    black_box(remove_aux as fn(&mut BTreeSet<User>, &User) -> bool);
    black_box(set_frozen_3c4a580 as fn(&mut Meta, usize, &User, bool) -> Result<(), L1Err>);
}
