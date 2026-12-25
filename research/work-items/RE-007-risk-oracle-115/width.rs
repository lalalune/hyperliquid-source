// SPDX-License-Identifier: MIT
#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn resolve(m: &Meta, id: u32) -> View<'_>;
}
#[unsafe(no_mangle)]
pub fn margin(state: &State, key: usize) -> f64 {
    if matches!(state.selector, L1Map::Large(_)) && state.meta.asset(key).2 != 0 {
        return state.special.get(&key).copied().unwrap_or(0.5);
    }
    if let Some(&v) = state.ordinary.get(&key) {
        return v;
    }
    let id = state.meta.asset(key).1;
    let lev = resolve(&state.meta, id).max_leverage();
    if lev < 6 { 0.2 } else { 1. / lev as f64 }
}

impl View<'_> {
    fn max_leverage(&self) -> u8 {
        // Empty and low-leverage tiers take the same 0.2 branch. The
        // specific empty case value is unobservable in this computation.
        let tiers = self.1;
        tiers.first().map(|tier| tier.1).unwrap_or(1)
    }
}
