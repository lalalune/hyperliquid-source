//! `l1/src/perp_meta.rs` / `l1/src/asset/pdi.rs`: perp universe name lookup.
//!
//! Target `0x421a8b0..0x421a9cc` (284 B). Observed: argument order
//! `(name.ptr, name.len, &meta)`; the dex base `pdi * 10_000` is computed once
//! (multiply-overflow panic, `asset/pdi.rs:32`) and `base + i` is checked for
//! overflow before each row's name is compared (`name == row.name`: length
//! first, then `bcmp(name, row.name)`); a hit returns the global asset id under
//! the `Ok` niche tag 0x1a2, a miss returns error tag 0x68 with an owned copy
//! of the name.
use crate::err::L1Err;
use crate::meta::PerpMeta;
use std::hint::black_box;

#[inline(never)]
pub(crate) fn name_to_asset(name: &str, meta: &PerpMeta) -> Result<usize, L1Err> {
    for (i, row) in meta.universe.iter().enumerate() {
        let asset = meta.asset(i);
        if name == row.name {
            return Ok(asset);
        }
    }
    Err(L1Err::UnknownName(name.to_string()))
}

#[inline(never)]
pub fn anchor() {
    black_box(name_to_asset as fn(&str, &PerpMeta) -> Result<usize, L1Err>);
}
