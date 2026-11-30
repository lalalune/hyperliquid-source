//! `l1/src/spot_meta.rs` spot-pair helpers.
use std::hint::black_box;

/// Spot pair row (32 B): base token at +0.
#[repr(C)]
pub struct SpotPair {
    pub token: u64,
    pub rest: [u64; 3],
}

/// Token-index side table (opaque here; queried through an exported lookup).
#[repr(C)]
pub struct TokenIndex(pub [u64; 0x20]);

#[repr(C)]
pub struct SpotMetaA {
    pub spots: Vec<SpotPair>,
    pub pad: [u64; 6],
    pub index: TokenIndex,
}

/// Lookup result: `Ok(Some((a, b)))`, `Ok(None)`, or a small error code.
pub type TokenLookup = Result<Option<(u64, bool)>, u8>;

impl TokenIndex {
    /// Exported (GOT-called in node #115) token lookup; body not modelled.
    #[inline(never)]
    pub fn lookup(&self, token: u64) -> TokenLookup {
        black_box((self as *const _ as usize, token));
        black_box(Ok(None))
    }
}

/// `spot_name(asset)` (0x46aa470; body not modelled).
#[inline(never)]
pub(crate) fn spot_name(asset: u64) -> String {
    black_box(asset);
    String::new()
}

#[inline]
fn offset_add(x: u64, off: u64) -> u64 {
    match x.checked_add(off) {
        Some(s) => s,
        None => x.saturating_add(off),
    }
}

#[inline(never)]
pub fn pair_name_t45274c0(idx: usize, meta: &SpotMetaA) -> String {
    let token = meta.spots[idx].token;
    let asset = match meta.index.lookup(token) {
        Ok(Some((a, b))) => offset_add(a.saturating_mul(10).saturating_add(b as u64), 100_000_000),
        _ => idx as u64,
    };
    spot_name(asset)
}

#[inline(never)]
pub fn pair_name_t45274c0_b(idx: usize, meta: &SpotMetaA) -> String {
    let token = meta.spots[idx].token;
    let asset = match meta.index.lookup(token) {
        Ok(Some((a, b))) => hl_w20_fpl1_ext::spot_asset_offset(a.saturating_mul(10).saturating_add(b as u64)),
        _ => idx as u64,
    };
    spot_name(asset)
}

#[inline(never)]
pub fn pair_name_t45274c0_c(idx: usize, meta: &SpotMetaA) -> String {
    let token = meta.spots[idx].token;
    let asset = match meta.index.lookup(token) {
        Ok(Some((a, b))) => hl_w20_fpl1_ext::spot_asset_offset(hl_w20_fpl1_ext::tenfold_plus(a, b)),
        _ => idx as u64,
    };
    spot_name(asset)
}

/// `TokenInfo` (0x158 B): optional frozen-user set at +0x10, name at +0x30.
#[repr(C)]
pub struct TokenInfoF {
    pub head: [u64; 2],
    pub freeze: Option<std::collections::BTreeSet<[u8; 20]>>,
    pub name: String,
    pub tail: [u8; 0x158 - 0x48],
}

#[repr(C)]
pub struct SpotMetaB {
    pub head: [u8; 0xa8],
    pub token_infos: Vec<TokenInfoF>,
}

impl SpotMetaB {
    /// spot_meta.rs:125 — revoke a token's freeze privilege.
    #[inline(never)]
    pub(crate) fn revoke_freeze_t2c579f0(&mut self, token: usize) -> Result<(), crate::err::L1Err> {
        let info = self.token_infos.get_mut(token).unwrap();
        if let Some(frozen) = &info.freeze {
            if !frozen.is_empty() {
                return Err(crate::err::L1Err::Msg("cannot revoke token freeze privilege when there are frozen users"));
            }
        }
        info.freeze = None;
        Ok(())
    }
}

/// Other owners of frozen-user sets (node #115 drops `BTreeSet<Address>` from
/// many sites, so its `IntoIter::dying_next` stays out of line).
#[inline(never)]
pub fn consume_set(s: std::collections::BTreeSet<[u8; 20]>) -> usize {
    s.into_iter().filter(|a| a[0] == 1).count()
}

#[inline(never)]
pub fn consume_set2(s: std::collections::BTreeSet<[u8; 20]>) -> Vec<[u8; 20]> {
    s.into_iter().collect()
}

#[inline(never)]
pub fn drop_sets(a: std::collections::BTreeSet<[u8; 20]>, b: std::collections::BTreeSet<[u8; 20]>) {
    drop(a);
    black_box(0);
    drop(b);
}

#[inline(never)]
pub fn drop_set_opt(a: &mut TokenInfoF) {
    a.freeze = None;
    black_box(0);
    a.freeze = black_box(None);
}

#[inline(never)]
pub fn anchor() {
    black_box(consume_set as fn(std::collections::BTreeSet<[u8; 20]>) -> usize);
    black_box(consume_set2 as fn(std::collections::BTreeSet<[u8; 20]>) -> Vec<[u8; 20]>);
    black_box(drop_sets as fn(std::collections::BTreeSet<[u8; 20]>, std::collections::BTreeSet<[u8; 20]>));
    black_box(drop_set_opt as fn(&mut TokenInfoF));
    black_box(SpotMetaB::revoke_freeze_t2c579f0 as fn(&mut SpotMetaB, usize) -> Result<(), crate::err::L1Err>);
    black_box(pair_name_t45274c0_b as fn(usize, &SpotMetaA) -> String);
    black_box(pair_name_t45274c0_c as fn(usize, &SpotMetaA) -> String);
    black_box(spot_name as fn(u64) -> String);
    black_box(pair_name_t45274c0 as fn(usize, &SpotMetaA) -> String);
}

/// Spot meta variant carrying a token-keyed `IndexMap` at +0x48.
#[repr(C)]
pub struct SpotMetaC {
    pub spots: Vec<SpotPair>,
    pub pad: [u64; 6],
    pub listed: indexmap::IndexMap<u64, u64>,
}

impl SpotMetaC {
    /// spot_meta.rs:590 — 1000 when the pair's base token is in the keyed map, else 0.
    #[inline(never)]
    pub fn listed_bonus_t3d1a200(&self, idx: usize) -> u64 {
        let token = self.spots[idx].token;
        if self.listed.get(&token).is_some() { 1000 } else { 0 }
    }
}

/// Other users of the token-keyed map (node #115 queries it from many sites,
/// so `IndexMap::hash` / `IndexMapCore::get_index_of` stay out of line).
#[inline(never)]
pub fn listed_users(m: &mut indexmap::IndexMap<u64, u64>, a: u64, b: u64) -> u64 {
    let x = m.get(&a).copied().unwrap_or(0);
    let y = m.get_index_of(&b).unwrap_or(0) as u64;
    m.insert(a ^ b, 3);
    let z = m.swap_remove(&b).unwrap_or(0);
    x + y + z + m.contains_key(&(a + 1)) as u64
}

#[inline(never)]
pub fn anchor_c() {
    black_box(listed_users as fn(&mut indexmap::IndexMap<u64, u64>, u64, u64) -> u64);
    black_box(SpotMetaC::listed_bonus_t3d1a200 as fn(&SpotMetaC, usize) -> u64);
}
