//! Independently authored reconstruction (MIT) of node #115 0x442db80, rayon 1.10.0
//! FlatMapIterFolder<ListVecFolder<Deficit>, F>::consume for the deficit collection
//! (users par_iter, filter_map to the user's state, flat_map_iter to UserState::margin_deficits).
//! Compared by research/work-items/RE-007-node115-risk-deficit-consume.
//! Device: module extra adds two more callers of margin_deficits (#115 0x3beb390 has three direct
//! callers: 0x3914420, 0x442db80, 0x4473d10) so that it stays out of line, as in #115. Their
//! bodies are not compared. margin_deficits, Deficit and the margin modules are the existing
//! sources of src/node115-risk-available-margin and src/clearinghouse, included unchanged by path.
//! The HashMap lookup and the Params pair are placeholders (names and types inferred).
#[path = "../clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;
#[path = "../clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;
#[path = "../clearinghouse/src/margin_user_state.rs"]
pub mod margin_user_state;
#[path = "../clearinghouse/src/position_summary.rs"]
pub mod position_summary;
#[path = "../node115-risk-available-margin/src/am.rs"]
pub mod am;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod scan {
    use crate::am::{Deficit, Oracle, UserState};
    use crate::margin_resolver::Store;
    use crate::margin_user_state::MarginRequirement;
    use rayon::prelude::*;
    use std::collections::HashMap;
    use std::num::NonZeroU8;

    pub struct Params {
        pub req: MarginRequirement,
        pub cap: NonZeroU8,
    }

    pub fn deficits(
        users: &[&[u8; 20]],
        states: &HashMap<[u8; 20], UserState>,
        p: &Params,
        o: &Oracle,
        st: &Store,
    ) -> Vec<Deficit> {
        users
            .par_iter()
            .filter_map(|u| states.get(*u).map(|s| (*u, s)))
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
        &std::collections::HashMap<[u8; 20], am::UserState>,
        &scan::Params,
        &am::Oracle,
        &margin_resolver::Store,
    )> = black_box(None);
    if let Some((u, s, p, o, st)) = args {
        println!("{}", scan::deficits(u, s, p, o, st).len());
        if let Some(x) = s.get(u[0]) {
            println!("{} {}", extra::one(x, u[0], p, o, st), extra::first(x, u[0], p, o, st).is_some());
        }
    }
}
