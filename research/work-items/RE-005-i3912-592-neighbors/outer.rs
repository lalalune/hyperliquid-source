// SPDX-License-Identifier: MIT
//! Static #115 ABCI action precheck probe. The extern declarations are context
//! boundaries. Only synthetic tests supply their definitions.
#![allow(dead_code)]
#[cfg(test)]
mod cases;
#[cfg(test)]
use cases::*;

use std::collections::BTreeSet;

#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::L1Map;
include!("action.rs");
// Same public chain-specific constants as src/hl-node/src/vault_address.rs.
pub(crate) const HLP_TESTNET: [u8; 20] =
    *b"\xa1\x50\x99\xa3\x0b\xbf\x2e\x68\x94\x2d\x6f\x4c\x43\xd7\x0d\x04\xfa\xea\xb0\xa0";
pub(crate) const HLP_MAINNET: [u8; 20] =
    *b"\xdf\xc2\x4b\x07\x7b\xc1\x42\x5a\xd1\xde\xa7\x5b\xcb\x6f\x81\x58\xe1\x0d\xf3\x03";

#[derive(Eq, PartialEq, PartialOrd, Ord, Clone, Copy, Debug)]
pub struct Address([u8; 20]);
#[derive(Eq, PartialEq, PartialOrd, Ord, Clone, Copy, Debug)]
pub struct User(Address);
#[repr(C)]
pub struct Nested([u64; 3], Box<Action>);
#[repr(C)]
pub struct Envelope {
    expires: Option<u64>,
    action: Action,
    nonce: u64,
    named: Option<User>,
}
#[derive(Default)]
pub struct Lookup([u64; 9]);
#[repr(C)]
pub struct State<const N: usize> {
    // The context is opaque. Cell permits reloading fields across external calls.
    extra: [std::cell::Cell<u8>; N],
    pre: [u8; 0xb9a],
    chain: Chain,
    pre_agent: [u8; 0x3b80 - 0xb9b],
    agents: Lookup,
    pre_owners: [u8; 0x3c58 - 0x3bc8],
    owners: Lookup,
    sub: SubIndex,
    pre_tracker: [u8; 0x4018 - 0x3ce8],
    tracker: L1Map<User, [u64; 4]>,
}
#[derive(Debug, Copy, Clone)]
pub enum Chain {
    A,
    B,
    Testnet,
    Mainnet,
}
#[derive(Debug, Copy, Clone)]
pub enum Class {
    Trading,
    Vault,
    Other,
}
#[repr(u16, align(16))]
#[derive(Debug, PartialEq, Eq)]
// Sparse error witness. Only the seven constructed error cases and forwarding
// of opaque 112-byte results are in scope. Nested supplies a drop boundary.
pub enum Error {
    Detail([u64; 13]) = 0,
    Unknown(User) = 7,
    Invalid = 21,
    NotLeader(User, User) = 128,
    Forbidden = 129,
    Vault = 234,
    Owner(User, User) = 235,
    NeedsAgent = 292,
    Nested(Vec<Error>) = 417,
}
#[derive(Debug, PartialEq, Eq)]
pub struct Prepared {
    detail: Kind,
    owner: User,
    key: Address,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Normal(User),
    Vault(User),
}
type First = Result<User, Error>;
type Groups = Result<Option<BTreeSet<u64>>, Error>;
const _: () =
    assert!(std::mem::size_of::<First>() == 112 && std::mem::size_of::<Envelope>() == 360);
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Action>() == 0x138 && offset_of!(Envelope, action) == 16);
    assert!(offset_of!(Envelope, nonce) == 0x148 && offset_of!(Envelope, named) == 0x150);
    assert!(size_of::<SubRow>() == 48 && offset_of!(SubRow, name) == 8);
    assert!(size_of::<SubIndex>() == 72 && offset_of!(SubIndex, meta) == 0x38);
    assert!(size_of::<Groups>() == 112 && size_of::<Result<Prepared, Error>>() == 112);
    assert!(offset_of!(State<0>, chain) == 0xb9a && offset_of!(State<0>, agents) == 0x3b80);
    assert!(offset_of!(State<0>, owners) == 0x3c58 && offset_of!(State<0>, sub) == 0x3ca0);
    assert!(offset_of!(State<0>, tracker) == 0x4018);
    assert!(
        offset_of!(State<0xb70>, chain) == 0x170a && offset_of!(State<0xb70>, agents) == 0x46f0
    );
    assert!(offset_of!(State<0xb70>, owners) == 0x47c8 && offset_of!(State<0xb70>, sub) == 0x4810);
    assert!(offset_of!(State<0xb70>, tracker) == 0x4b88);
};
// The call boundaries are opaque. Separate names keep the four pairs of distinct
// destinations visible in the unlinked object. State pointers never escape a
// synthetic test. This source is never linked with the captured executable.
#[cfg(not(test))]
unsafe extern "Rust" {
    fn get_agent<'a>(agents: &'a Lookup, key: &Address) -> Option<&'a Address>;
    fn classify(a: &Action) -> Class;
    fn sub_owner(map: &Lookup, key: Address) -> Option<User>;
    fn multi_timed(
        a: &Nested,
        s: *const (),
        named: Option<User>,
        nonce: u64,
        expires: Option<u64>,
        key: Address,
    ) -> First;
    fn multi_recording(
        a: &Nested,
        s: *const (),
        named: Option<User>,
        nonce: u64,
        expires: Option<u64>,
        key: Address,
    ) -> First;
    fn first_timed(a: &Action, key: Address, s: *const ()) -> First;
    fn first_recording(a: &Action, key: Address, s: *const ()) -> First;
    fn resolve_timed(s: *const (), named: &User) -> Option<User>;
    fn resolve_recording(s: *const (), named: &User) -> Option<User>;
    fn scan_outer(s: *const (), account: &User) -> bool;
    fn group_timed(a: &Action, s: *const ()) -> Groups;
    fn group_recording(a: &Action, s: *const ()) -> Groups;
}
#[inline(never)]
fn multi<const N: usize>(
    a: &Nested,
    s: &State<N>,
    named: Option<User>,
    nonce: u64,
    expires: Option<u64>,
    key: Address,
) -> First {
    if N == 0 {
        unsafe { multi_timed(a, std::ptr::from_ref(s).cast(), named, nonce, expires, key) }
    } else {
        unsafe { multi_recording(a, std::ptr::from_ref(s).cast(), named, nonce, expires, key) }
    }
}
#[inline(never)]
fn admit<const N: usize>(a: &Action, key: Address, s: &State<N>) -> First {
    if N == 0 {
        unsafe { first_timed(a, key, std::ptr::from_ref(s).cast()) }
    } else {
        unsafe { first_recording(a, key, std::ptr::from_ref(s).cast()) }
    }
}
#[inline(never)]
fn resolve<const N: usize>(s: &State<N>, named: &User) -> Option<User> {
    if N == 0 {
        unsafe { resolve_timed(std::ptr::from_ref(s).cast(), named) }
    } else {
        unsafe { resolve_recording(std::ptr::from_ref(s).cast(), named) }
    }
}
#[inline(never)]
fn scan<const N: usize>(s: &State<N>, account: &User) -> bool {
    unsafe { scan_outer(std::ptr::from_ref(s).cast(), account) }
}
#[inline(never)]
fn groups<const N: usize>(a: &Action, s: &State<N>) -> Groups {
    if N == 0 {
        unsafe { group_timed(a, std::ptr::from_ref(s).cast()) }
    } else {
        unsafe { group_recording(a, std::ptr::from_ref(s).cast()) }
    }
}
// Construct the two caller-visible layouts without an extra inline wrapper.
macro_rules! route {
    ($name:ident, $size:expr) => {
        #[unsafe(no_mangle)]
        pub fn $name(env: &Envelope, s: &State<$size>, key: Address) -> Result<Prepared, Error> {
            let a = &env.action;
            let account = if let Action::MultiSig(inner) = a {
                multi(inner, s, env.named, env.nonce, env.expires, key)?
            } else {
                let user = admit(a, key, s)?;
                if tracked(&s.tracker, &User(user.0)) && {
                    let query = key;
                    lookup_agent(&s.agents, &query).is_none()
                } {
                    return Err(Error::NeedsAgent);
                }
                user
            };
            if scan(s, &account) {
                return Err(Error::Forbidden);
            }
            // Off mainnet, the first group result is discarded before classification.
            if !matches!(s.chain, Chain::Mainnet) {
                if let Ok(ids) = groups(a, s) {
                    drop(ids)
                };
                unsafe { classify(a) };
            }
            if let Some(named) = env.named {
                if matches!(unsafe { classify(a) }, Class::Other) {
                    return Err(Error::Invalid);
                }
                if Some(named)
                    == match s.chain {
                        Chain::A | Chain::B => None,
                        Chain::Testnet => Some(User(Address(HLP_TESTNET))),
                        Chain::Mainnet => Some(User(Address(HLP_MAINNET))),
                    }
                    && !matches!(
                        a,
                        Action::CreateVault
                            | Action::NetChildVaultPositions
                            | Action::VaultTransfer
                    )
                {
                    return Err(Error::Invalid);
                }
                if let Some(leader) = resolve(s, &named) {
                    {
                        let Some(mut set) = groups(a, s)? else {
                            return Err(Error::Invalid);
                        };
                        remove_first(&mut set, &0);
                        if !set.is_empty() {
                            return Err(Error::Invalid);
                        }
                    }
                    return vault_result(leader == account, account, named, key);
                } else {
                    if !is_sub(&s.sub, &named) {
                        return Err(Error::Unknown(named));
                    }
                    if unsafe { sub_owner(&s.owners, named.0) } != Some(account) {
                        return Err(Error::Owner(account, named));
                    }
                    if !matches!(unsafe { classify(a) }, Class::Trading) {
                        return Err(Error::Vault);
                    }
                    return Ok(Prepared {
                        detail: Kind::Normal(named),
                        owner: account,
                        key,
                    });
                }
            }
            Ok(Prepared {
                detail: Kind::Normal(account),
                owner: account,
                key,
            })
        }
    };
}
route!(timed, 0);
route!(recording, 0xb70);
#[inline(always)]
fn tracked(m: &L1Map<User, [u64; 4]>, u: &User) -> bool {
    match m {
        L1Map::Small(d) => locate(d, u).ok().and_then(|idx| d.get(idx)).is_some(),
        L1Map::Large(b) => b.get(u).is_some(),
    }
}
// Additional roots keep the generic drop and remove instantiations available.
#[unsafe(no_mangle)]
pub fn expose() -> (
    unsafe fn(*mut Error),
    unsafe fn(*mut BTreeSet<u64>),
    fn(&mut BTreeSet<u64>, &u64) -> bool,
) {
    (
        std::ptr::drop_in_place::<Error>,
        std::ptr::drop_in_place::<BTreeSet<u64>>,
        BTreeSet::remove,
    )
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn remove_first(set: &mut BTreeSet<u64>, key: &u64) -> bool {
    set.remove(key)
}
#[repr(C)]
pub struct SubRow {
    handle: u64,
    name: User,
    value: Address,
}
#[repr(C)]
#[derive(Default)]
pub struct SubIndex {
    rows: Vec<SubRow>,
    // The lookup helpers own this table and its final two metadata words.
    table: [u64; 4],
    meta: [u64; 2],
}
#[cfg(not(test))]
unsafe extern "Rust" {
    fn lookup_token_outer(a: u64, b: u64, user: &User) -> usize;
    fn lookup_index_outer(index: &SubIndex, token: usize, user: &User) -> Option<usize>;
}
#[inline(never)]
fn lookup_token(a: u64, b: u64, user: &User) -> usize {
    unsafe { lookup_token_outer(a, b, user) }
}
#[inline(never)]
fn lookup_index(index: &SubIndex, token: usize, user: &User) -> Option<usize> {
    unsafe { lookup_index_outer(index, token, user) }
}
#[inline(always)]
fn is_sub(sub: &SubIndex, user: &User) -> bool {
    // Keep the one-row comparison in query-first order. The opposite order
    // changes the two trailing-word loads in both optimized bodies.
    let query = User(user.0);
    match sub.rows.as_slice() {
        [] => false,
        [row] => query == row.name,
        _ => {
            let token = lookup_token(sub.meta[0], sub.meta[1], user);
            lookup_index(sub, token, &query).is_some()
        }
    }
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn lookup_agent<'a>(agents: &'a Lookup, key: &Address) -> Option<&'a Address> {
    unsafe { get_agent(agents, key) }
}

pub fn vault_result(
    same: bool,
    account: User,
    named: User,
    key: Address,
) -> Result<Prepared, Error> {
    if !same {
        Err(Error::NotLeader(account, named))
    } else {
        Ok(Prepared {
            detail: Kind::Vault(named),
            owner: account,
            key,
        })
    }
}

#[cfg(not(test))]
unsafe extern "Rust" {
    fn lookup_row(
        d: &std::collections::VecDeque<(User, [u64; 4])>,
        u: &User,
    ) -> Result<usize, usize>;
}

#[inline(never)]
#[unsafe(no_mangle)]
pub fn locate(d: &std::collections::VecDeque<(User, [u64; 4])>, u: &User) -> Result<usize, usize> {
    unsafe { lookup_row(d, u) }
}
