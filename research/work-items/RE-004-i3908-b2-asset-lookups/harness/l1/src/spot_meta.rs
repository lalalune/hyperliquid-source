#![forbid(unsafe_code)]
//! `l1/src/spot_meta.rs` token-decimals conversion, quote scan and quote flag.

use std::hint::black_box;
use std::ops::Range;

use crate::map::Map;
use crate::quote_rule;

/// Spot pair row (32 B): `[base_token, quote_token]` at `+0x00..+0x10`.
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

/// Token row (0x158 B stride).
#[repr(C)]
pub struct TokenInfo {
    pub pad00: [u64; 6],             // +0x00..+0x30
    pub name: String,                // +0x30
    pub sz_decimals: u8,             // +0x48
    pub wei_decimals: u8,            // +0x49
    pub pad4a: [u8; 0x158 - 0x4a],   // +0x4a..+0x158
}

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,             // +0x00
    pub token_infos: Vec<TokenInfo>,           // +0x18
    pub pad30: [u8; 0x268 - 0x30],             // +0x30..+0x268
    pub token_id_to_token: Map<[u8; 16], usize>, // +0x268
    pub pad288: [u8; 0x2e8 - 0x288],           // +0x288..+0x2e8
    pub token_flags: Map<usize, bool>,         // +0x2e8
}

/// Owner whose `SpotMeta` starts at `+0x10`.
#[repr(C)]
pub struct SpotState {
    pub pad00: [u64; 2],
    pub meta: SpotMeta,
}

impl TokenInfo {
    /// `10^(wei_decimals - sz_decimals)`, `None` on underflow or overflow.
    /// Deliberately without `#[inline]`: the hint makes MIR inlining fold the
    /// final overflow and exponent tests together (225 B instead of 220 B).
    fn wei_per_sz(&self) -> Option<u64> {
        let decimals = self.wei_decimals.checked_sub(self.sz_decimals)?;
        10u64.checked_pow(decimals as u32)
    }
}

impl SpotMeta {
    #[inline]
    pub fn spot(&self, spot: usize) -> &SpotInfo {
        &self.spot_infos[spot]
    }

    #[inline]
    pub fn token(&self, token: usize) -> &TokenInfo {
        self.token_infos.get(token).unwrap()
    }

    /// Caller of the 16-byte-key `VecDeque::binary_search_by` (`0x4553d60`).
    #[inline(never)]
    pub fn token_id_lookup(&self, id: &[u8; 16]) -> Option<usize> {
        self.token_id_to_token.get(id).copied()
    }

    /// Second caller keeping that search out of line, as in the target.
    #[inline(never)]
    pub fn has_token_id(&self, id: &[u8; 16]) -> bool {
        self.token_id_to_token.get(id).is_some()
    }

    /// Second user of the `token_flags` search, keeping it out of line.
    #[inline(never)]
    pub fn token_flag(&self, token: usize) -> Option<bool> {
        self.token_flags.get(&token).copied()
    }
}

/// Target `0x434f580` (220 B): truncating wei-to-size conversion.
#[inline(never)]
pub fn wei_to_sz_434f580(wei: u64, token: usize, meta: &SpotMeta) -> u64 {
    wei / meta.token(token).wei_per_sz().unwrap()
}

/// Target `0x37c18f0` (257 B): advance a spot-index range to the next pair
/// whose quote token satisfies `quote_rule::is_other_quote`.
#[inline(never)]
pub fn next_other_quote_37c18f0(spots: &mut Range<usize>, env: &(&SpotMeta, &u8)) -> Option<usize> {
    spots
        .map(|spot| env.0.spot(spot).tokens[1])
        .find(|&quote| quote_rule::is_other_quote(env.0, quote, env.1))
}

/// Target `0x3c11a70` (278 B): flag of the pair's quote token, default `true`.
#[inline(never)]
pub fn quote_token_flag_3c11a70(state: &SpotState, spot: usize) -> bool {
    let quote = state.meta.spot(spot).tokens[1];
    state.meta.token_flags.get(&quote).map_or(true, |flag| *flag)
}

#[inline(never)]
pub fn anchor() {
    black_box(SpotMeta::token_id_lookup as fn(&SpotMeta, &[u8; 16]) -> Option<usize>);
    black_box(SpotMeta::has_token_id as fn(&SpotMeta, &[u8; 16]) -> bool);
    black_box(SpotMeta::token_flag as fn(&SpotMeta, usize) -> Option<bool>);
    black_box(wei_to_sz_434f580 as fn(u64, usize, &SpotMeta) -> u64);
    black_box(next_other_quote_37c18f0 as fn(&mut Range<usize>, &(&SpotMeta, &u8)) -> Option<usize>);
    black_box(quote_token_flag_3c11a70 as fn(&SpotState, usize) -> bool);
}
