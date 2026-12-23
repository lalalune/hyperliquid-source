#![forbid(unsafe_code)]
//! Node #115 0x2f175e0: remaining outcome deploy limits of one deployer (issue 3920). MIT.
use od_state::{Address, OutcomeDeployState};
use std::hint::black_box;

/// Reply serialized by node 0x2f170f0 (keys nDailyOutcomesRemaining, nActiveOutcomesRemaining).
pub struct OutcomeDeployerLimits {
    pub n_daily_outcomes_remaining: u64,
    pub n_active_outcomes_remaining: u64,
}

/// Called through GOT slot 0x64e7080 from two info-api call sites (0x2a3f9ef, 0x2a3fa66), which pass the address
/// by value (a copied Ok payload). Order matters: the per-day limit is computed after the lookup, and the active
/// limit field is read before the rayon count (receiver before argument).
#[inline(never)]
pub fn deployer_limits(deployer: Address, st: &OutcomeDeployState) -> OutcomeDeployerLimits {
    let used = st.deployed_today_by(deployer);
    let n_daily_outcomes_remaining = st.max_per_deployer_per_day.saturating_sub(used);
    OutcomeDeployerLimits {
        n_daily_outcomes_remaining,
        n_active_outcomes_remaining: st.max_active_per_deployer.saturating_sub(st.active_for(&deployer) as u64),
    }
}

fn main() {
    black_box(od_state::too_many_active as fn(&OutcomeDeployState, &Address, u64) -> _);
    black_box(od_state::has_active as fn(&OutcomeDeployState, &Address) -> _);
    black_box(od_state::record_deploy as fn(&mut OutcomeDeployState, &Address, u64));
    black_box(deployer_limits as fn(Address, &OutcomeDeployState) -> _);
}
