//! Independently authored reconstruction (MIT) of node #115 0x3ec0260 and 0x3ec0cf0, rayon 1.10.0
//! bridge_producer_consumer::helper for the deficit collection: a Vec of user keys, into_par_iter,
//! filter_map to the user's state through IndexMap::get, flat_map_iter to UserState::margin_deficits,
//! collect into Vec<Deficit>. Compared by research/work-items/RE-007-i3912-risk-deficit-bridge.
//! Derived from src/node115-risk-deficit-consume (RE-007-node115-risk-deficit-consume): the map is an
//! IndexMap (#115 calls IndexMap::get 0x4716be0) and the users come as a Vec (#115 reaches the helpers
//! from rayon vec::IntoIter::with_producer 0x457dbb0 and 0x457d810).
//! Devices (build shapes, not claims about the node's source): module extra adds two callers of
//! margin_deficits so it stays out of line, as in #115. deficits2 is a second pipeline over the map
//! that shares LinkedList<Vec<Deficit>>::push_back, which keeps push_back out of line (#115 calls
//! 0x4545a30 from both helpers) so that ListVecFolder::complete inlines into the helper.
//! Key type, Params and the second pipeline are placeholders (names and types inferred).
#[path = "../../../../src/clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
#[path = "../../../../src/clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;
#[path = "../../../../src/clearinghouse/src/margin_user_state.rs"]
pub mod margin_user_state;
#[path = "../../../../src/clearinghouse/src/position_summary.rs"]
pub mod position_summary;
#[path = "../../../../src/node115-risk-available-margin/src/am.rs"]
pub mod am;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod scan {
    use crate::am::{Deficit, Oracle, UserState};
    use crate::margin_resolver::Store;
    use crate::margin_user_state::MarginRequirement;
    use rayon::prelude::*;
    use indexmap::IndexMap;
    use std::num::NonZeroU8;

    pub struct Params {
        pub req: MarginRequirement,
        pub cap: NonZeroU8,
    }

    pub fn deficits(
        users: Vec<&[u8; 20]>,
        states: &IndexMap<[u8; 20], UserState>,
        p: &Params,
        o: &Oracle,
        st: &Store,
    ) -> Vec<Deficit> {
        users
            .into_par_iter()
            .filter_map(|u| states.get(u).map(|s| (u, s)))
            .flat_map_iter(|(u, s)| s.margin_deficits(u, p.req, p.cap, o, st))
            .collect()
    }

    pub fn deficits2(
        states: &IndexMap<[u8; 20], UserState>,
        p: &Params,
        o: &Oracle,
        st: &Store,
    ) -> Vec<Deficit> {
        states
            .par_iter()
            .flat_map_iter(|(u, s)| s.margin_deficits(u, p.req, p.cap, o, st))
            .collect()
    }
}

pub mod extra {
    use crate::am::{Deficit, Oracle, UserState};
    use crate::margin_resolver::Store;
    use crate::scan::Params;
    #[inline(never)]
    pub fn one(s: &UserState, u: &[u8; 20], p: &Params, o: &Oracle, st: &Store) -> usize {
        s.margin_deficits(u, p.req, p.cap, o, st).len()
    }
    #[inline(never)]
    pub fn first(s: &UserState, u: &[u8; 20], p: &Params, o: &Oracle, st: &Store) -> Option<Deficit> {
        s.margin_deficits(u, p.req, p.cap, o, st).into_iter().next()
    }
}

use std::hint::black_box;
fn main() {
    let args: Option<(
        &[&[u8; 20]],
        &indexmap::IndexMap<[u8; 20], am::UserState>,
        &scan::Params,
        &am::Oracle,
        &margin_resolver::Store,
    )> = black_box(None);
    if let Some((u, s, p, o, st)) = args {
        println!("{} {}", scan::deficits(u.to_vec(), s, p, o, st).len(), scan::deficits2(s, p, o, st).len());
        if let Some(x) = s.get(u[0]) {
            println!("{} {}", extra::one(x, u[0], p, o, st), extra::first(x, u[0], p, o, st).is_some());
        }
    }
}
