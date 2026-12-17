#![forbid(unsafe_code)]
use dex_registry::registry::{DexRegistry, Pdi};
#[inline(never)]
pub fn by_name(out: &mut Option<Pdi>, reg: &DexRegistry<()>, name: &str) {
    *out = reg.pdi_by_name(name);
}
