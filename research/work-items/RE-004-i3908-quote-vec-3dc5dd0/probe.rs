// SPDX-License-Identifier: MIT
//! Based on token_set in RE-001-i3917-bridge-selection-sets/probe/pairl/src/lib.rs.
//! Compile-only model of the intermediate vector and separate search step.
#[global_allocator]
static J: jem_shim::JemShim = jem_shim::JemShim;
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}
// Use the 0x158 stride from RE-004-i3908-b2-asset-lookups.
#[repr(C)]
pub struct TokenInfo {
    pub a: [u64; 6],
    pub name: String,
    pub b: [u64; 34],
}
#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,
    pub token_infos: Vec<TokenInfo>,
}
impl SpotMeta {
    pub fn spot(&self, spot: usize) -> &SpotInfo {
        &self.spot_infos[spot]
    }
    pub fn token(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }
}
fn is_other_quote(meta: &SpotMeta, quote: usize, chain: &u8) -> bool {
    !(quote == 0 || (quote <= 0x56e && *chain == 2) || meta.token(quote).name == "USDT0")
}
#[repr(C)]
pub struct Params<'a> {
    meta: &'a SpotMeta,
    chain: &'a u8,
}
#[repr(C)]
pub struct Quotes<'a> {
    p: Params<'a>,
    range: std::ops::Range<usize>,
}
const _: () = {
    assert!(std::mem::size_of::<Quotes<'static>>() == 32);
    assert!(std::mem::offset_of!(Quotes<'static>, range) == 16);
    assert!(std::mem::size_of::<SpotInfo>() == 32);
    assert!(std::mem::size_of::<TokenInfo>() == 344);
    assert!(std::mem::offset_of!(TokenInfo, name) == 48);
};
#[inline(never)]
#[no_mangle]
pub fn pull(range: &mut std::ops::Range<usize>, p: &mut Params) -> (bool, usize) {
    range
        .find_map(|i| {
            let q = p.meta.spot(i).tokens[1];
            is_other_quote(p.meta, q, p.chain).then_some(q)
        })
        .map_or((false, 0), |q| (true, q))
}
impl Iterator for Quotes<'_> {
    type Item = usize;
    #[inline(always)]
    fn next(&mut self) -> Option<usize> {
        let (f, q) = pull(&mut self.range, &mut self.p);
        f.then_some(q)
    }
}
#[no_mangle]
pub fn collect_tokens(it: Quotes) -> Vec<usize> {
    it.collect()
}

// Keep reserve shared between 4-byte and 8-byte elements.
#[no_mangle]
pub fn more(v: &mut Vec<u32>, n: usize) {
    v.reserve(n)
}
