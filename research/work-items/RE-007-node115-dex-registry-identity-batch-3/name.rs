#![forbid(unsafe_code)]
use dex_registry::registry::{DexRegistry, Pdi};
#[inline(never)]
fn resolve(out: &mut Option<Pdi>, reg: &DexRegistry<()>, symbol: &str) {
    let dex = dex_registry::registry::dex_name_from_symbol(symbol);
    names::by_name(out, reg, dex);
}
fn main() {
    std::hint::black_box(search_delimiter as *const ());
    std::hint::black_box(resolve as *const ());
}
#[inline(never)]
fn search_delimiter(symbol: &str, needle: char) -> Option<usize> {
    symbol.find(needle)
}
