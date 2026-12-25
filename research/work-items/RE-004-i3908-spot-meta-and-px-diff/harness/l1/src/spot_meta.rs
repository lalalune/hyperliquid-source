#![forbid(unsafe_code)]
//! `l1/src/spot_meta.rs` token lookup, quote-token conversion, token-ID
//! resolution, and base-token classification methods.

use std::hint::black_box;

use crate::err::L1Err;
use crate::map::{Map, Set};

/// Spot pair row (32 B): `[base_token, quote_token]` at `+0x00..+0x10`.
#[repr(C)]
pub struct SpotInfo {
    pub tokens: [usize; 2],
    pub rest: [u64; 2],
}

/// Opaque 72-byte side-table field at `SpotMeta + 0x48`.
#[repr(C)]
pub struct TokenSideTable(pub [u64; 9]);

#[repr(C)]
pub struct SpotMeta {
    pub spot_infos: Vec<SpotInfo>,               // +0x00 (24 B)
    pub pad18: [u64; 6],                         // +0x18..+0x48
    pub side_table: TokenSideTable,              // +0x48 (72 B -> +0x90)
    pub pad90: [u8; 0x268 - 0x90],               // +0x90..+0x268
    pub token_id_to_token: Map<[u8; 16], usize>, // +0x268 (32 B)
    pub token_scale_map: Map<usize, u64>,        // +0x288 (32 B)
    pub pad2a8: [u8; 0x40],                      // +0x2a8..+0x2e8
    pub token_class_set: Set<usize>,             // +0x2e8 (32 B)
}

/// Local same-crate callee boundary for `0x434f660` (body not modelled).
#[inline(never)]
pub(crate) fn scale_with_token_param(qty: u64, token: usize, val: u64, meta: &SpotMeta) -> Option<u64> {
    black_box((qty, token, val, meta as *const _ as usize));
    black_box(Some(qty))
}

/// Local same-crate callee boundary for `0x3c201e0` (body not modelled).
#[inline(never)]
pub(crate) fn apply_quote_param(val: u64, qty: u64, spot: usize, meta: &SpotMeta) -> u64 {
    black_box((val, qty, spot, meta as *const _ as usize));
    black_box(qty)
}

/// Exported (GOT-called) fallback token parameter lookup (body not modelled).
#[inline(never)]
pub fn fallback_token_param(meta: &SpotMeta, token: usize) -> u64 {
    black_box((meta as *const _ as usize, token));
    black_box(0)
}

/// Exported (GOT-called) fallback token flag lookup (body not modelled).
#[inline(never)]
pub fn fallback_token_flag(table: &TokenSideTable, token: usize) -> u8 {
    black_box((table as *const _ as usize, token));
    black_box(0)
}

impl SpotMeta {
    /// Target `0x3c49220` (305 B): token parameter lookup in `Map<Token, u64>`
    /// at `+0x288` with fallback, scaled helper call, and `< u64::MAX / 100`
    /// acceptance guard.
    #[inline(never)]
    pub fn token_scale_clamped_3c49220(&self, token: usize, qty: u64) -> u64 {
        let val = self
            .token_scale_map
            .get(&token)
            .copied()
            .unwrap_or_else(|| fallback_token_param(self, token));
        if let Some(res) = scale_with_token_param(qty, token, val, self) {
            if res < u64::MAX / 100 {
                return res;
            }
        }
        qty
    }

    /// Target `0x3c4a040` (331 B): quote-token (`spot_infos[spot].tokens[1]`)
    /// parameter lookup in `Map<Token, u64>` at `+0x288` with fallback and
    /// local helper dispatch.
    #[inline(never)]
    pub fn quote_token_scale_3c4a040(&self, qty: u64, spot: usize) -> u64 {
        let quote = self.spot(spot).tokens[1];
        let val = self
            .token_scale_map
            .get(&quote)
            .copied()
            .unwrap_or_else(|| fallback_token_param(self, quote));
        apply_quote_param(val, qty, spot, self)
    }

    /// Target `0x3c49540` (446 B): 16-byte token-ID (`H128`) resolution via
    /// `Map<[u8; 16], Token>` at `+0x268` returning `Result<Token, L1Err>`
    /// (`Ok` niche `0x1a2`, `Err` discriminant `0xfa`).
    #[inline(never)]
    #[allow(private_interfaces)]
    pub fn token_id_to_token_3c49540(&self, id: &[u8; 16]) -> Result<usize, L1Err> {
        self.token_id_to_token
            .get(id)
            .copied()
            .ok_or(L1Err::UnknownTokenId)
    }

    /// Second caller keeping `VecDeque::binary_search_by` out of line, matching
    /// node #115's multi-caller CGU layout.
    #[inline(never)]
    pub fn token_id_lookup_aux(&self, id: &[u8; 16]) -> Option<usize> {
        self.token_id_to_token.get(id).copied()
    }

    /// Target `0x3d4e450` (264 B): base-token (`spot_infos[spot].tokens[0]`)
    /// classification returning `1` if in `Set<Token>` at `+0x2e8`, `2` if the
    /// exported fallback check is non-zero, or `0`.
    #[inline(never)]
    pub fn base_token_class_3d4e450(&self, spot: usize) -> u8 {
        let base = self.spot(spot).tokens[0];
        if self.token_class_set.contains(&base) {
            1
        } else if fallback_token_flag(&self.side_table, base) != 0 {
            2
        } else {
            0
        }
    }

    /// Second caller keeping `VecDeque::binary_search` out of line.
    #[inline(never)]
    pub fn token_set_contains_aux(&self, token: usize) -> bool {
        self.token_class_set.contains(&token)
    }
}

/// Second caller in this CGU keeping `drop_in_place::<L1Err>` out of line.
#[inline(never)]
pub(crate) fn drop_err_in_spot_cgu(e: L1Err) {
    drop(e);
}

#[inline(never)]
pub fn anchor() {
    black_box(drop_err_in_spot_cgu as fn(L1Err));
    black_box(SpotMeta::token_scale_clamped_3c49220 as fn(&SpotMeta, usize, u64) -> u64);
    black_box(SpotMeta::quote_token_scale_3c4a040 as fn(&SpotMeta, u64, usize) -> u64);
    black_box(SpotMeta::token_id_to_token_3c49540 as fn(&SpotMeta, &[u8; 16]) -> Result<usize, L1Err>);
    black_box(SpotMeta::token_id_lookup_aux as fn(&SpotMeta, &[u8; 16]) -> Option<usize>);
    black_box(SpotMeta::base_token_class_3d4e450 as fn(&SpotMeta, usize) -> u8);
    black_box(SpotMeta::token_set_contains_aux as fn(&SpotMeta, usize) -> bool);
    black_box(scale_with_token_param as fn(u64, usize, u64, &SpotMeta) -> Option<u64>);
    black_box(apply_quote_param as fn(u64, u64, usize, &SpotMeta) -> u64);
    black_box(fallback_token_param as fn(&SpotMeta, usize) -> u64);
    black_box(fallback_token_flag as fn(&TokenSideTable, usize) -> u8);
}

// Node 115 reports the spot index at l1/src/spot_meta.rs:590:25; SpotMeta::spot below sits on that line.
// The lines between are not recovered.













































































































































































































































































































































































































































impl SpotMeta {
    #[inline]
    pub fn spot(&self, spot: usize) -> &SpotInfo {
        &self.spot_infos[spot]
    }
}
