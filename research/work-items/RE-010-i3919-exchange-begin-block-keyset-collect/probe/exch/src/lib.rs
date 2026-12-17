//! RE-010 probe (MIT) for the exchange begin-block key-set collect 0x22c06b0 in node #115 and the
//! filter step 0x294c650 it calls. L1Map is the foundation lane's src/node115-base/src/l1_map.rs,
//! included verbatim. The u64 key and value, and the u8 mode, are stand-ins of the same layout.
#[path = "../../../../../../src/node115-base/src/l1_map.rs"]
#[allow(dead_code)]
pub mod l1_map;
use l1_map::L1Map;
use std::collections::BTreeSet;
pub mod inner {
use super::*;
#[unsafe(no_mangle)]
pub fn zz_keys<'a>(m: &'a L1Map<u64, u64>, mode: &u8) -> BTreeSet<&'a u64> {
    m.iter().map(|(k, _)| k).filter(|k| *mode != 2 || (**k != 125 && **k != 135)).collect()
}
}
#[unsafe(no_mangle)]
pub fn zz_keep() -> fn(Vec<&'static u64>) -> BTreeSet<&'static u64> { base::upstream_ref_set }
