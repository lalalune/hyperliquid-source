//! Fourth crate copy: L1Map rows whose key and value types the #115 tuple and value readers name, read through
//! state_map_b in a crate of its own: Address -> trackers::Vault and User -> exch::ReferrerState.
use alt_state_decode::*;
use serde::Deserialize;
use state_map_b::L1Map;

fn use_it<'a, T: Deserialize<'a>>(b: &'a [u8]) { let _ = std::hint::black_box(rmp_serde::from_slice::<T>(b)); }

#[inline(never)]
pub fn exercise_all(b: &[u8]) {
    use_it::<L1Map<User, exch::ReferrerState>>(b);
    use_it::<L1Map<Address, trackers::Vault>>(b);
}
