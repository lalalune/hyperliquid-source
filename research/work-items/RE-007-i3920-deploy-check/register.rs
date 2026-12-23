// SPDX-License-Identifier: MIT
//! Node #115 spot-token deployment check, VA 0x3c48b40..0x3c49212.
//! Field projections are limited to this caller, its operands and its outputs.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod l1_map;
use l1_map::{Entry, L1Map as Map, OccupiedEntry as Occupied, VacantEntry as Vacant};
#[cfg(comparison)]
mod alloc;
use std::collections::BTreeSet;
use std::slice::Iter;
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy, Debug)]
pub struct Time([u32; 3]);
#[derive(PartialEq)]
pub struct Spec {
    pub name: String,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}
pub struct EvmContract {
    pub address: User,
    pub evm_extra_wei_decimals: i8,
}
pub struct Annotation {
    pub last_update_time: Time,
    pub category: String,
    pub description: String,
    pub display_name: Option<String>,
    pub keywords: Vec<String>,
}
#[repr(u8)]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum Deployer {
    Absent,
    Present(User),
}
impl Deployer {
    #[inline(always)]
    fn is_some(self) -> bool {
        matches!(self, Self::Present(_))
    }
    #[inline(always)]
    fn as_user(self) -> Option<User> {
        match self {
            Self::Present(u) => Some(u),
            Self::Absent => None,
        }
    }

    #[inline(always)]
    fn tag(&self) -> u8 {
        // SAFETY: repr(u8) puts a valid, initialized discriminant at offset zero.
        // The absent case never reads the bytes reserved for the payload.
        unsafe { std::ptr::from_ref(self).cast::<u8>().read() }
    }
}
pub struct TokenInfo {
    pub deployer: Deployer,
    pub spec: Spec,
    pub spots: Vec<usize>,
    pub deploy_time: Time,
    pub deploy_gas_wei: u64,
    pub deploy_gas_token: u64,
    pub evm_contract: Option<EvmContract>,
    pub full_name: Option<String>,
    pub seeded_usdc: Option<u64>,
    pub non_circulating_users: BTreeSet<User>,
    pub deployer_trading_fee_share: u64,
    pub frozen_users: Option<BTreeSet<User>>,
    pub annotation: Option<Annotation>,
}
#[repr(C)]
pub struct Perp {
    assets: Vec<(String, u64)>,
    rest: [u64; 7],
    pdi: usize,
}
#[repr(C)]
pub struct Request<'a> {
    spec: Spec,
    perp: &'a Perp,
    gas_wei: u64,
    gas_token: u64,
    full_name: Option<&'a str>,
    fee_share: u64,
    time: Time,
    deployer: Deployer,
}
#[repr(C)]
pub struct Meta {
    // Only fields accessed by the function are typed. Keep intervening storage opaque.
    before_tokens: [u64; 3],
    tokens: Vec<TokenInfo>,
    pre_ids: [u64; 71],
    ids: Map<[u8; 16], usize>,
    before_names: [u64; 4],
    reservations: Map<String, User>,
    before_flags: [u64; 18],
    allow_duplicates: bool,
}
// Only the asset miss and static variants are exchanged here. The remaining
// shapes describe the shared error ABI and the drop glue. See the independently
// compared model in RE-001-i3925-vaults-error-drop/src/tags.rs.
#[derive(Debug)]
pub enum Nested {
    U0,
    U1,
    A(String),
    U3,
}
#[repr(u16)]
#[derive(Debug)]
pub enum L1Err {
    Opaque([u64; 13]) = 0,
    E61(Nested) = 61,
    E62(String) = 62,
    E82(String) = 82,
    UnknownAssetName(String) = 104,
    E134(String) = 134,
    E135(String) = 135,
    E189(String) = 189,
    E199(String) = 199,
    E200(Nested) = 200,
    E215(u64, String) = 215,
    E216(u64, String) = 216,
    Static(&'static str) = 238,
    E240(String) = 240,
    E263(String) = 263,
    E265(String) = 265,
    E367(String) = 367,
    E381(String) = 381,
    E392(Nested) = 392,
    Last = 0x1a1,
}

// These two out-of-unit interfaces are indirect calls in the #115 object.
// Use the Rust implementations below in executable builds.
#[cfg(comparison)]
unsafe extern "Rust" {
    safe fn asset_by_name(name: &str, perp: &Perp) -> Result<usize, L1Err>;
    safe fn first_token_name() -> String;
}
#[cfg(not(comparison))]
fn asset_by_name(name: &str, perp: &Perp) -> Result<usize, L1Err> {
    for (index, (asset, _)) in perp.assets.iter().enumerate() {
        let id = perp.pdi * 10_000 + index;
        if asset == name {
            return Ok(id);
        }
    }
    Err(L1Err::UnknownAssetName(name.to_owned()))
}
#[cfg(not(comparison))]
fn first_token_name() -> String {
    "USDC".to_owned()
}

#[inline(never)]
fn get_owner<'a>(m: &'a Map<String, User>, s: &String) -> Option<&'a User> {
    m.get(s)
}
#[inline(never)]
fn any_name(it: &mut Iter<TokenInfo>, s: &str) -> bool {
    it.any(|row| row.spec.name == s)
}
#[inline(never)]
fn entry<'a>(m: &'a mut Map<[u8; 16], usize>, key: &[u8; 16]) -> Entry<'a, [u8; 16], usize> {
    m.entry(*key)
}
#[inline(never)]
fn insert_entry(e: Vacant<'_, [u8; 16], usize>, value: usize) -> Occupied<'_, [u8; 16], usize> {
    e.insert_entry(value)
}
#[inline(never)]
fn occupied_value<'a>(e: &'a Occupied<'_, [u8; 16], usize>) -> &'a usize {
    e.get()
}
#[inline(never)]
fn remove(m: &mut Map<String, User>, s: &String) -> Option<User> {
    m.remove(s)
}
#[inline(never)]
fn push(v: &mut Vec<TokenInfo>, x: TokenInfo) {
    v.push(x)
}
#[inline(never)]
fn digest_pair(pair: &(&Spec, usize)) -> [u8; 32] {
    let (spec, index) = *pair;
    let spec = node115_token_id::TokenSpec {
        name: &spec.name,
        sz_decimals: spec.sz_decimals,
        wei_decimals: spec.wei_decimals,
    };
    node115_token_id::digest(&spec, index as u64).expect("MessagePack string length")
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn register(m: &mut Meta, r: Request) -> Result<usize, L1Err> {
    let Request {
        time,
        deployer,
        gas_wei,
        gas_token,
        spec,
        full_name,
        ..
    } = r;
    if let Some(name) = full_name {
        if name.is_empty() || name.len() > 50 {
            return Err(L1Err::Static(
                "token full name must be between 1 and 50 characters long",
            ));
        }
    }
    let fee_share = r.fee_share;
    if fee_share > 100_000 {
        return Err(L1Err::Static(
            "deployer trading fee share cannot be more than 100%",
        ));
    }
    let perp = r.perp;
    if asset_by_name(&spec.name, perp).ok().is_some() {
        return Err(L1Err::Static("cannot use name of existing perp asset"));
    }
    if !m.tokens.is_empty() {
        if spec.sz_decimals > 5 {
            return Err(L1Err::Static("szDecimals too large"));
        }
        if spec.wei_decimals < spec.sz_decimals + 5 {
            return Err(L1Err::Static("weiDecimals must be at least szDecimals + 5"));
        }
    }
    let name = spec.name.as_str();
    let is_hype = name == "HYPE";
    if is_hype && deployer.is_some() {
        return Err(L1Err::Static("unexpected deployer"));
    }
    match m.tokens.len() {
        0 => {
            if spec
                != (Spec {
                    name: first_token_name(),
                    sz_decimals: 8,
                    wei_decimals: 8,
                })
            {
                return Err(L1Err::Static("unexpected first token"));
            }
        }
        1 => {
            if name != "PURR" {
                return Err(L1Err::Static("unexpected second token"));
            }
        }
        _ => {
            if name == "PURR"
                || name == "USDC"
                || name == "USDT"
                || name == "USDH"
                || name == "USD"
                || name.starts_with("HL")
                || (name.starts_with("HYP") && !is_hype)
            {
                let Some(&owner) = get_owner(&m.reservations, &spec.name) else {
                    return Err(L1Err::Static("cannot use canonical name"));
                };
                if deployer.tag() != 1 || owner != deployer.as_user().unwrap() {
                    return Err(L1Err::Static("cannot use canonical name"));
                }
            }
        }
    }
    if !m.allow_duplicates && any_name(&mut m.tokens.iter(), &spec.name) {
        return Err(L1Err::Static("duplicate token names not currently allowed"));
    }
    let idx = m.tokens.len();
    if idx > 99_998 {
        return Err(L1Err::Static("too many tokens"));
    }
    let mut key = [0; 16];
    key.copy_from_slice(&digest_pair(&(&spec, idx))[..16]);
    match entry(&mut m.ids, &key) {
        Entry::Occupied(_) => return Err(L1Err::Static("token_id already exists")),
        Entry::Vacant(v) => {
            occupied_value(&insert_entry(v, idx));
        }
    }
    remove(&mut m.reservations, &spec.name);
    push(
        &mut m.tokens,
        TokenInfo {
            deployer,
            spec,
            spots: Vec::new(),
            deploy_time: time,
            deploy_gas_wei: gas_wei,
            deploy_gas_token: gas_token,
            evm_contract: None,
            full_name: full_name.map(str::to_string),
            seeded_usdc: None,
            non_circulating_users: BTreeSet::new(),
            deployer_trading_fee_share: fee_share,
            frozen_users: None,
            annotation: None,
        },
    );
    Ok(idx)
}

// Retain the helper interfaces even when this object's only caller discards
// a return value. In the complete program these routines have other users.
fn main() {
    std::hint::black_box((
        register as *const (),
        std::ptr::drop_in_place::<L1Err> as *const (),
        get_owner as *const (),
        remove as *const (),
        entry as *const (),
        occupied_value as *const (),
        digest_pair as *const (),
    ));
}

#[cfg(test)]
mod tests;
