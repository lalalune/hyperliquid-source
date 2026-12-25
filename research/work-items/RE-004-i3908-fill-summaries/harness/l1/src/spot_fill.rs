//! Total size, size decimals and price of a spot; the size is divided by the caller.
use crate::aggregate::Total;
use crate::fills::{Numbers, pow10};
use crate::spot_meta::SpotMeta;

pub fn numbers(total: Option<Total>, meta: &SpotMeta, oid: u64) -> Numbers {
    match total {
        Some(t) => {
            let px = t.per.get() as f64 / pow10(meta.px_decimals(t.id));
            Ok((t.size, meta.sz_decimals(t.id), px))
        }
        None => Err(oid),
    }
}
